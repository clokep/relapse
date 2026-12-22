# Copyright 2019 New Vector Ltd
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

import httpx
from netaddr import AddrFormatError, IPAddress

from relapse.http.federation.srv_resolver import Server, SrvResolver
from relapse.http.federation.well_known_resolver import WellKnownResolver

logger = logging.getLogger(__name__)


class FederationTransport(httpx.AsyncBaseTransport):
    """
    Transport that handles federation traffic.
    """

    def __init__(
        self,
        srv_resolver: SrvResolver,
        well_known_resolver: WellKnownResolver,
        client: httpx.AsyncClient,
    ):
        self._inner = client

        self._srv_resolver = srv_resolver
        self._well_known_resolver = well_known_resolver

    async def _get_dns_srv(self, parsed_uri: httpx.URL) -> list[Server]:
        host = parsed_uri.host

        # Check _matrix-fed._tcp SRV record.
        logger.debug("Looking up SRV record for %s", host)
        server_list = await self._srv_resolver.resolve_service(
            "_matrix-fed._tcp." + host
        )

        if server_list:
            if logger.isEnabledFor(logging.DEBUG):
                logger.debug(
                    "Got %s from SRV lookup for %s",
                    ", ".join(map(str, server_list)),
                    host,
                )
            return server_list

        # No _matrix-fed._tcp SRV record, fallback to legacy _matrix._tcp SRV record.
        logger.debug("Looking up deprecated SRV record for %s", host)
        server_list = await self._srv_resolver.resolve_service("_matrix._tcp." + host)

        if server_list:
            if logger.isEnabledFor(logging.DEBUG):
                logger.debug(
                    "Got %s from deprecated SRV lookup for %s",
                    ", ".join(map(str, server_list)),
                    host,
                )
            return server_list

        # No SRV records found.
        return []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        # See https://spec.matrix.org/v1.17/server-server-api/#resolving-server-names

        if request.url.scheme != "matrix-federation":
            raise httpx.UnsupportedProtocol(f"Unsupported scheme: {request.url.scheme}")
        request.url = request.url.copy_with(scheme="https")

        # 1 & 2.
        #
        # If the host is an IP address or there is an explicit port, connect to the given
        # host/port using the host header of the host (including the explicit port) and
        # valid certificate for the original host.
        request.headers["Host"] = request.url.netloc.decode("ascii")
        if request.url.port or _is_ip_literal(request.url.host):
            # Set the host header before setting an explicit port.
            if not request.url.port:
                request.url = request.url.copy_with(port=8448)
            request.url = request.url
            return await self._inner.send(request)

        # 3. Check if the server has delegated matrix traffic using well-known delegation.
        delegated_server = await self._well_known_resolver.get_well_known(
            request.url.host
        )
        if delegated_server:
            # 3.1 & 3.2:
            #
            # If the delegated host is an IP address or there is an explicit port, connect
            # to the given host/port using the host header of the delegated host (including
            # the explicit port).
            delegated_url = httpx.URL("matrix-federation://" + delegated_server)

            # If the delegated host is an IP address or there is an explicit port, connect
            # to the given host/port using the host header of the host (including the
            # explicit port) and valid certificate for the delegated host.
            request.url = request.url.copy_with(
                host=delegated_url.host, port=delegated_url.port
            )
            request.headers["Host"] = request.url.netloc.decode("ascii")

            if delegated_url.port or _is_ip_literal(delegated_url.host):
                if not request.url.port:
                    request.url = request.url.copy_with(port=8448)
                return await self._inner.send(request)

        # 3.3, 3.4, 4, 5.
        #
        # Resolve the DNS SRV records for _matrix-fed._tcp and _matrix._tcp. The host
        # header was already set to the proper host/port of the original (or delegated)
        # host. A valid certificate for the original (or delegated) host must be presented.

        first_exception = None
        server_list = await self._get_dns_srv(request.url)

        # 3.5 & 6.
        #
        # No SRV record found, connect to the given host at port 8448.
        if not server_list:
            logger.debug("No SRV records for %s", request.url.host)
            request.url = request.url.copy_with(port=8448)
            return await self._inner.send(request)

        # Ensure the proper SNI hostname is set, this will be either the original or
        # delegated URL as set above for the Host header.
        #
        # Note that httpx properly sets the SNI in other situations.
        request.extensions["sni_hostname"] = request.url.host

        for server in server_list:
            host = server.host
            port = server.port

            try:
                request.url = request.url.copy_with(host=host, port=port)
                return await self._inner.send(request)
            except Exception as e:
                logger.info("Failed to connect to %s:%i: %s", host, port, e)
                if not first_exception:
                    first_exception = e

        # Return the first failure because that's probably the most interesting.
        assert isinstance(first_exception, Exception)
        raise first_exception


def _is_ip_literal(host: str) -> bool:
    """Test if the given host name is either an IPv4 or IPv6 literal.

    Args:
        host: The host name to check

    Returns:
        True if the hostname is an IP address literal.
    """
    try:
        IPAddress(host)
        return True
    except AddrFormatError:
        return False
