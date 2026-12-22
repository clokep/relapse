# Copyright 2014-2016 OpenMarket Ltd
# Copyright 2018 New Vector Ltd
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import logging
import ssl
import urllib.parse
from collections.abc import Callable, Mapping
from http import HTTPStatus
from ipaddress import IPv4Address, IPv6Address
from typing import TYPE_CHECKING, Any, BinaryIO, Protocol

import httpx
from canonicaljson import encode_canonical_json
from httpx import ConnectTimeout, TimeoutException
from httpx._config import DEFAULT_LIMITS
from httpx_secure import httpx_ssrf_protection
from netaddr import IPAddress, IPSet
from prometheus_client import Counter

from twisted.internet.interfaces import IDelayedCall, IReactorTime

from relapse.api.errors import Codes, HttpResponseException, RelapseError
from relapse.http import RequestTimedOutError, redact_uri
from relapse.http.replication_transport import ReplicationTransport
from relapse.http.types import QueryParams
from relapse.logging.opentracing import set_tag, start_active_span, tags
from relapse.types import JsonMapping
from relapse.util.async_helpers import schedule_coro

if TYPE_CHECKING:
    from relapse.server import HomeServer

logger = logging.getLogger(__name__)

outgoing_requests_counter = Counter("relapse_http_client_requests", "", ["method"])
incoming_responses_counter = Counter(
    "relapse_http_client_responses", "", ["method", "code"]
)


def _is_ip_blocked(
    ip_address: IPAddress, allowlist: IPSet | None, blocklist: IPSet
) -> bool:
    """
    Compares an IP address to allowed and disallowed IP sets.

    Args:
        ip_address: The IP address to check
        allowlist: Allowed IP addresses.
        blocklist: Disallowed IP addresses.

    Returns:
        True if the IP address is in the blocklist and not in the allowlist.
    """
    if ip_address in blocklist:
        if allowlist is None or ip_address not in allowlist:
            return True
    return False


_EPSILON = 0.00000001


def _make_scheduler(
    reactor: IReactorTime,
) -> Callable[[Callable[[], object]], IDelayedCall]:
    """Makes a schedular suitable for a Cooperator using the given reactor.

    (This is effectively just a copy from `twisted.internet.task`)
    """

    def _scheduler(x: Callable[[], object]) -> IDelayedCall:
        return reactor.callLater(_EPSILON, x)

    return _scheduler


class BlocklistValidator:
    """
    An Agent wrapper which will prevent access to IP addresses being accessed
    directly (without an IP address lookup).
    """

    def __init__(self, ip_blocklist: IPSet, ip_allowlist: IPSet | None = None):
        """
        Args:
            ip_allowlist: IP addresses to allow.
            ip_blocklist: IP addresses to disallow.
        """
        self._ip_allowlist = ip_allowlist
        self._ip_blocklist = ip_blocklist

    def validate_ip(
        self, hostname: str, ip: IPv4Address | IPv6Address, port: int
    ) -> bool:
        ip_address = IPAddress(str(ip))
        return not _is_ip_blocked(ip_address, self._ip_allowlist, self._ip_blocklist)


class BaseHttpClient:
    """
    A simple, no-frills HTTP client with methods that wrap up common ways of
    using HTTP in Matrix. Does not come with a default Agent, subclasses will need to
    define their own.

    Args:
        hs: The HomeServer instance to pass in
    """

    def __init__(
        self,
        hs: "HomeServer",
        verify: ssl.SSLContext | str | bool = True,
        mounts: None | Mapping[str, httpx.AsyncBaseTransport | None] = None,
        limits: httpx.Limits | None = None,
        follow_redirects: bool = False,
        # By default disable proxies from the environment.
        trust_env: bool = False,
    ):
        user_agent = hs.version_string
        if hs.config.server.user_agent_suffix:
            user_agent = f"{user_agent} {hs.config.server.user_agent_suffix}"

        self.client = httpx.AsyncClient(
            headers={"User-Agent": user_agent},
            verify=verify,
            mounts=mounts,
            limits=limits or DEFAULT_LIMITS,
            follow_redirects=follow_redirects,
            trust_env=trust_env,
        )

    async def request(
        self,
        method: str,
        uri: str,
        params: Mapping[str, str | list[str]] | None = None,
        content: bytes | None = None,
        json: JsonMapping | None = None,
        data: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | httpx.Headers | None = None,
    ) -> httpx.Response:
        """
        Args:
            method: HTTP method to use.
            uri: URI to query.
            params: Query parameters to include in the URL
            data: Data to send in the request body, if applicable.
            headers: Request headers.

        Returns:
            Response object, once the headers have been read.

        Raises:
            RequestTimedOutError if the request times out before the headers are read

        """
        outgoing_requests_counter.labels(method).inc()

        # log request but strip `access_token` (AS requests for example include this)
        logger.debug("Sending request %s %s", method, redact_uri(uri))

        with start_active_span(
            "outgoing-client-request",
            tags={
                tags.SPAN_KIND: tags.SPAN_KIND_RPC_CLIENT,
                tags.HTTP_METHOD: method,
                tags.HTTP_URL: uri,
            },
            finish_on_close=True,
        ):
            try:
                response = await schedule_coro(
                    self.client.request(
                        method,
                        uri,
                        params=params,
                        content=content,
                        data=data,
                        json=json,
                        headers=headers,
                        timeout=60,
                    )
                )

                incoming_responses_counter.labels(method, response.status_code).inc()
                logger.info(
                    "Received response to %s %s: %s",
                    method,
                    redact_uri(uri),
                    response.status_code,
                )
                return response

            except ConnectTimeout:
                raise RequestTimedOutError("Timeout connecting to remote server")

            except TimeoutException:
                raise RequestTimedOutError(
                    "Timeout waiting for response from remote server"
                )

            except Exception as e:
                incoming_responses_counter.labels(method, "ERR").inc()
                logger.info(
                    "Error sending request to  %s %s: %s %s",
                    method,
                    redact_uri(uri),
                    type(e).__name__,
                    e.args[0],
                )
                set_tag(tags.ERROR, True)
                set_tag("error_reason", e.args[0])
                raise

    async def post_urlencoded_get_json(
        self,
        uri: str,
        args: Mapping[str, str | list[str]] | None = None,
        headers: Mapping[str, str] | httpx.Headers | None = None,
    ) -> Any:
        """
        Args:
            uri: uri to query
            args: parameters to be url-encoded in the body
            headers: a map from header name to value

        Returns:
            parsed json

        Raises:
            RequestTimedOutError: if there is a timeout before the response headers
               are received. Note there is currently no timeout on reading the response
               body.

            HttpResponseException: On a non-2xx HTTP response.

            ValueError: if the response was not JSON
        """

        # TODO: Do we ever want to log message contents?
        logger.debug("post_urlencoded_get_json args: %s", args)

        actual_headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }
        if headers:
            actual_headers.update(headers)

        response = await self.request("POST", uri, headers=actual_headers, data=args)

        if 200 <= response.status_code < 300:
            return response.json()
        else:
            raise HttpResponseException(
                response.status_code, response.reason_phrase, response.content
            )

    async def post_json_get_json(
        self,
        uri: str,
        post_json: Any,
        headers: Mapping[str, str] | httpx.Headers | None = None,
    ) -> Any:
        """

        Args:
            uri: URI to query.
            post_json: request body, to be encoded as json
            headers: a map from header name to value

        Returns:
            parsed json

        Raises:
            RequestTimedOutError: if there is a timeout before the response headers
               are received. Note there is currently no timeout on reading the response
               body.

            HttpResponseException: On a non-2xx HTTP response.

            ValueError: if the response was not JSON
        """
        # TODO Why is this canonical JSON?
        json_str = encode_canonical_json(post_json)

        logger.debug("HTTP POST %s -> %s", json_str, uri)

        actual_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if headers:
            actual_headers.update(headers)

        response = await self.request(
            "POST", uri, headers=actual_headers, content=json_str
        )

        if 200 <= response.status_code < 300:
            return response.json()
        else:
            raise HttpResponseException(
                response.status_code,
                response.reason_phrase,
                response.content,
            )

    async def get_json(
        self,
        uri: str,
        args: Mapping[str, str | list[str]] | None = None,
        headers: Mapping[str, str] | httpx.Headers | None = None,
    ) -> Any:
        """Gets some json from the given URI.

        Args:
            uri: The URI to request, not including query parameters
            args: A dictionary used to create query string
            headers: a map from header name to value
        Returns:
            Succeeds when we get a 2xx HTTP response, with the HTTP body as JSON.
        Raises:
            RequestTimedOutError: if there is a timeout before the response headers
               are received. Note there is currently no timeout on reading the response
               body.

            HttpResponseException On a non-2xx HTTP response.

            ValueError: if the response was not JSON
        """
        actual_headers = {"Accept": "application/json"}
        if headers:
            actual_headers.update(headers)

        response = await self.request("GET", uri, headers=actual_headers, params=args)

        if 200 <= response.status_code < 300:
            return response.json()
        else:
            raise HttpResponseException(
                response.status_code,
                response.reason_phrase,
                response.content,
            )

    async def put_json(
        self,
        uri: str,
        json_body: Any,
        args: Mapping[str, str | list[str]] | None = None,
        headers: Mapping[str, str] | httpx.Headers | None = None,
    ) -> Any:
        """Puts some json to the given URI.

        Args:
            uri: The URI to request, not including query parameters
            json_body: The JSON to put in the HTTP body,
            args: A dictionary used to create query strings
            headers: a map from header name to value
        Returns:
            Succeeds when we get a 2xx HTTP response, with the HTTP body as JSON.
        Raises:
             RequestTimedOutError: if there is a timeout before the response headers
               are received. Note there is currently no timeout on reading the response
               body.

            HttpResponseException On a non-2xx HTTP response.

            ValueError: if the response was not JSON
        """
        # TODO Why is this canonical JSON?
        json_str = encode_canonical_json(json_body)

        actual_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if headers:
            actual_headers.update(headers)

        response = await self.request(
            "PUT", uri, params=args, headers=actual_headers, content=json_str
        )

        if 200 <= response.status_code < 300:
            return response.json()
        else:
            raise HttpResponseException(
                response.status_code, response.reason_phrase, response.content
            )

    async def get_raw(
        self,
        uri: str,
        args: Mapping[str, str | list[str]] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> bytes:
        """Gets raw text from the given URI.

        Args:
            uri: The URI to request, not including query parameters
            args: A dictionary used to create query strings
            headers: a map from header name to value
        Returns:
            Succeeds when we get a 2xx HTTP response, with the
            HTTP body as bytes.
        Raises:
            RequestTimedOutError: if there is a timeout before the response headers
               are received. Note there is currently no timeout on reading the response
               body.

            HttpResponseException on a non-2xx HTTP response.
        """
        response = await self.request("GET", uri, params=args, headers=headers)

        if 200 <= response.status_code < 300:
            return response.content
        else:
            raise HttpResponseException(
                response.status_code,
                response.reason_phrase,
                response.content,
            )

    # XXX: FIXME: This is horribly copy-pasted from matrixfederationclient.
    # The two should be factored out.

    async def get_file(
        self,
        url: str,
        output_stream: BinaryIO,
        max_size: int | None = None,
        headers: Mapping[str, str] | httpx.Headers | None = None,
        is_allowed_content_type: Callable[[str], bool] | None = None,
    ) -> tuple[int, httpx.Headers, str, int]:
        """GETs a file from a given URL
        Args:
            url: The URL to GET
            output_stream: File to write the response body to.
            headers: a map from header name to value
            is_allowed_content_type: A predicate to determine whether the
                content type of the file we're downloading is allowed. If set and
                it evaluates to False when called with the content type, the
                request will be terminated before completing the download by
                raising RelapseError.
        Returns:
            A tuple of the file length, dict of the response
            headers, absolute URI of the response and HTTP response code.

        Raises:
            RequestTimedOutError: if there is a timeout before the response headers
               are received. Note there is currently no timeout on reading the response
               body.

            RelapseError: if the response is not a 2xx, the remote file is too large, or
               another exception happens during the download.
        """
        return await schedule_coro(
            self._get_file(
                url, output_stream, max_size, headers, is_allowed_content_type
            )
        )

    async def _get_file(
        self,
        url: str,
        output_stream: BinaryIO,
        max_size: int | None = None,
        headers: Mapping[str, str] | httpx.Headers | None = None,
        is_allowed_content_type: Callable[[str], bool] | None = None,
    ) -> tuple[int, httpx.Headers, str, int]:

        async with self.client.stream(
            "GET", url, headers=headers, timeout=30
        ) as response:
            if response.status_code > 299:
                logger.warning("Got %d when downloading %s", response.status_code, url)
                raise RelapseError(
                    HTTPStatus.BAD_GATEWAY,
                    f"Got error {response.status_code}",
                    Codes.UNKNOWN,
                )

            content_type_list = response.headers.get_list("Content-Type")
            if is_allowed_content_type and content_type_list:
                content_type = content_type_list[0]
                if not is_allowed_content_type(content_type):
                    raise RelapseError(
                        HTTPStatus.BAD_GATEWAY,
                        (
                            f"Requested file's content type not allowed for this operation: {content_type}"
                        ),
                    )

            # TODO: if our Content-Type is HTML or something, just read the first
            # N bytes into RAM rather than saving it all to disk only to read it
            # straight back in again

            try:
                length = await read_body_with_max_size(
                    response, output_stream, max_size
                )
            except BodyExceededMaxSize:
                raise RelapseError(
                    HTTPStatus.BAD_GATEWAY,
                    f"Requested file is too large > {max_size!r} bytes",
                    Codes.TOO_LARGE,
                )
            except TimeoutException:
                raise RelapseError(
                    HTTPStatus.BAD_GATEWAY,
                    "Requested file took too long to download",
                    Codes.TOO_LARGE,
                )
            except Exception as e:
                raise RelapseError(
                    HTTPStatus.BAD_GATEWAY, (f"Failed to download remote body: {e}")
                ) from e

        return (length, response.headers, str(response.url), response.status_code)


class SimpleHttpClient(BaseHttpClient):
    """
    An HTTP client capable of crossing a proxy and respecting a block/allow list.

    This also configures a larger / longer lasting HTTP connection pool.

    Args:
        hs: The HomeServer instance to pass in
        httpx_args: Extra keyword arguments to be given to treq.request.
        ip_blocklist: The IP addresses that we may not request.
        ip_allowlist: The allowed IP addresses, that we can
           request if it were otherwise caught in a blocklist.
        use_proxy: Whether proxy settings should be discovered and used
            from conventional environment variables.
    """

    def __init__(
        self,
        hs: "HomeServer",
        follow_redirects: bool = False,
        ip_allowlist: IPSet | None = None,
        ip_blocklist: IPSet | None = None,
        use_proxy: bool = False,
    ):
        # the pusher makes lots of concurrent SSL connections to Sygnal, and tends to
        # do so in batches, so we need to allow the pool to keep lots of idle
        # connections around.
        limits = httpx.Limits(
            # XXX: The justification for using the cache factor here is that larger
            # instances will need both more cache and more connections.
            # Still, this should probably be a separate dial
            max_keepalive_connections=max(int(100 * hs.config.caches.global_factor), 5),
            keepalive_expiry=2 * 60,
        )

        super().__init__(
            hs,
            limits=limits,
            verify=hs.get_ssl_context(),
            trust_env=use_proxy,
            follow_redirects=follow_redirects,
        )

        if ip_blocklist:
            # If we have an IP blocklist, we then install the SSRF protection.
            validator = BlocklistValidator(
                ip_blocklist=ip_blocklist,
                ip_allowlist=ip_allowlist,
            )
            # XXX Should we enable check_globally_reachable?
            self.client = httpx_ssrf_protection(
                self.client,
                check_globally_reachable=False,
                custom_validator=validator.validate_ip,
            )


class ReplicationClient(BaseHttpClient):
    """Client for connecting to replication endpoints via HTTP and HTTPS.

    Attributes:
        agent: The custom Twisted Agent used for constructing the connection.
    """

    def __init__(
        self,
        hs: "HomeServer",
    ):
        """
        Args:
            hs: The HomeServer instance to pass in
        """
        # Use a pool, but a very small one.
        limits = httpx.Limits(
            max_keepalive_connections=5,
            keepalive_expiry=2 * 60,
        )

        mounts = {
            "relapse-replication://": ReplicationTransport(
                hs.config.worker.instance_map
            )
        }

        super().__init__(hs, limits=limits, mounts=mounts, verify=hs.get_ssl_context())


class ByteWriteable(Protocol):
    """The type of object which must be passed into read_body_with_max_size.

    Typically this is a file object.
    """

    def write(self, data: bytes) -> int:
        pass


class BodyExceededMaxSize(Exception):
    """The maximum allowed size of the HTTP body was exceeded."""


async def read_body_with_max_size(
    response: httpx.Response, stream: ByteWriteable, max_size: int | None
) -> int:
    """
    Read a HTTP response body to a file-object. Optionally enforcing a maximum file size.

    If the maximum file size is reached, the returned Deferred will resolve to a
    Failure with a BodyExceededMaxSize exception.

    Args:
        response: The HTTP response to read from.
        stream: The file-object to write to.
        max_size: The maximum file size to allow.

    Returns:
        A Deferred which resolves to the length of the read body.
    """
    response_length = response.headers.get("Content-Length")

    # If the Content-Length header gives a size larger than the maximum allowed
    # size, do not bother downloading the body.
    if max_size is not None and response_length:
        length = int(response_length)
        if length > max_size:
            raise BodyExceededMaxSize()

    # Download the body in chunks.
    downloaded_length = 0
    async for chunk in response.aiter_bytes():
        downloaded_length += len(chunk)

        if max_size is not None and downloaded_length > max_size:
            raise BodyExceededMaxSize()

        stream.write(chunk)

    return downloaded_length


def encode_query_args(args: QueryParams | None) -> bytes:
    """
    Encodes a map of query arguments to bytes which can be appended to a URL.

    Args:
        args: The query arguments, a mapping of string to string or list of strings.

    Returns:
        The query arguments encoded as bytes.
    """
    if args is None:
        return b""

    query_str = urllib.parse.urlencode(args, True)

    return query_str.encode("utf8")


def is_unknown_endpoint(
    e: HttpResponseException, relapse_error: RelapseError | None = None
) -> bool:
    """
    Returns true if the response was due to an endpoint being unimplemented.

    Args:
        e: The error response received from the remote server.
        relapse_error: The above error converted to a RelapseError. This is
            automatically generated if not provided.

    """
    if relapse_error is None:
        relapse_error = e.to_relapse_error()

    # Matrix v1.6 specifies that servers should return a 404 or 405 with an errcode
    # of M_UNRECOGNIZED when they receive a request to an unknown endpoint or
    # to an unknown method, respectively.
    #
    # Older versions of servers don't return proper errors, so be graceful. But,
    # also handle that some endpoints truly do return 404 errors.
    return (
        # 404 is an unknown endpoint, 405 is a known endpoint, but unknown method.
        (e.code == 404 or e.code == 405)
        and (
            # Consider empty body or non-JSON bodies to be unrecognised (matches
            # older Dendrites & Conduits).
            not e.response
            or not e.response.startswith(b"{")
            # The proper response JSON with M_UNRECOGNIZED errcode.
            or relapse_error.errcode == Codes.UNRECOGNIZED
        )
    ) or (
        # Older Relapses returned a 400 error.
        e.code == 400 and relapse_error.errcode == Codes.UNRECOGNIZED
    )
