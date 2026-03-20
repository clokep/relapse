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
from collections.abc import AsyncGenerator
from ipaddress import IPv4Address
from unittest.mock import ANY, Mock, patch

import httpx
from httpx_secure import SSRFProtectionError
from parameterized import parameterized

from twisted.internet import defer
from twisted.internet.testing import MemoryReactor

from relapse.api.errors import RequestSendFailed
from relapse.http.federation_client import (
    ByteParser,
    MatrixFederationHttpClient,
    MatrixFederationRequest,
)
from relapse.logging.context import (
    LoggingContextOrSentinel,
    current_context,
)
from relapse.server import HomeServer
from relapse.util import Clock

from tests.unittest import HomeserverTestCase, override_config


def check_logcontext(context: LoggingContextOrSentinel) -> None:
    current = current_context()
    if current is not context:
        raise AssertionError(f"Expected logcontext {context} but was {current}")


class FederationClientTests(HomeserverTestCase):
    def make_homeserver(self, reactor: MemoryReactor, clock: Clock) -> HomeServer:
        hs = self.setup_test_homeserver(reactor=reactor, clock=clock)
        return hs

    def prepare(
        self, reactor: MemoryReactor, clock: Clock, homeserver: HomeServer
    ) -> None:
        self.fed_client = MatrixFederationHttpClient(self.hs, False)
        self.client = Mock(spec=httpx.AsyncClient)
        patch.object(self.fed_client, "client", self.client).start()

    def test_client_get(self) -> None:
        """
        happy-path test of a GET request
        """

        # Create the HTTP response.
        res_json = b'{ "a": 1 }'
        self.client.request.return_value = httpx.Response(
            status_code=200,
            headers={
                "Server": "Fake",
                "Content-Type": "application/json",
                "Content-Length": str(len(res_json)),
            },
            content=res_json,
        )

        test_d = defer.ensureDeferred(
            self.fed_client.get_json("testserv:8008", "foo/bar")
        )
        self.pump()

        # that should have made it send the request to the transport
        self.client.request.assert_called_once_with(
            "GET",
            "matrix-federation://testserv:8008/foo/bar",
            headers=ANY,
            content=None,
            follow_redirects=False,
            timeout=60,
        )

        # check the response is as expected
        res = self.successResultOf(test_d)
        self.assertEqual(res, {"a": 1})

    def test_dns_error(self) -> None:
        """
        If the DNS lookup returns an error, it will bubble up.
        """
        self.client.request.side_effect = httpx.ConnectTimeout("Domain not found")

        d = defer.ensureDeferred(
            self.fed_client.get_json("testserv2:8008", "foo/bar", timeout=10000)
        )
        self.pump()

        f = self.failureResultOf(d)
        self.assertIsInstance(f.value, RequestSendFailed)
        self.assertIsInstance(f.value.inner_exception, httpx.ConnectTimeout)
        self.assertTrue(f.value.can_retry)

    def test_client_connection_refused(self) -> None:
        # Create the HTTP response.
        e = Exception("go away")
        self.client.request.side_effect = e

        d = defer.ensureDeferred(
            self.fed_client.get_json("testserv:8008", "foo/bar", timeout=10000)
        )
        self.pump()

        f = self.failureResultOf(d)

        self.assertIsInstance(f.value, RequestSendFailed)
        self.assertIs(f.value.inner_exception, e)
        self.assertTrue(f.value.can_retry, True)

    def test_client_never_connect(self) -> None:
        """
        If the HTTP request is not connected and is timed out, it'll give a ConnectTimeout.
        """
        self.client.request.side_effect = httpx.ConnectTimeout("Could not connect")

        d = defer.ensureDeferred(
            self.fed_client.get_json("testserv:8008", "foo/bar", timeout=10000)
        )

        self.pump()

        f = self.failureResultOf(d)

        self.assertIsInstance(f.value, RequestSendFailed)
        self.assertIsInstance(f.value.inner_exception, httpx.ConnectTimeout)

    def test_client_ip_range_blocklist(self) -> None:
        """Ensure that Relapse does not try to connect to blocked IPs"""

        self.client.request.side_effect = SSRFProtectionError(
            "Blocked", hostname="example.com", ip_addr=IPv4Address("1.2.3.4"), port=80
        )

        # Try making a GET request to a blocked IPv4 address
        # ------------------------------------------------------
        # Make the request
        d = defer.ensureDeferred(
            self.fed_client.get_json("internal:8008", "foo/bar", timeout=10000)
        )
        self.pump()

        # Check that it was unable to resolve the address
        clients = self.reactor.tcpClients
        self.assertEqual(len(clients), 0)

        f = self.failureResultOf(d)
        self.assertIsInstance(f.value, RequestSendFailed)
        self.assertIsInstance(f.value.inner_exception, SSRFProtectionError)
        self.assertFalse(f.value.can_retry)

    def test_client_gets_headers(self) -> None:
        """
        Once the client gets the headers, _request returns successfully.
        """
        # Create the HTTP response
        self.client.request.return_value = httpx.Response(
            status_code=200, headers={"Server": "Fake"}, content=None
        )

        request = MatrixFederationRequest(
            method="GET", destination="testserv:8008", path="foo/bar"
        )
        d = defer.ensureDeferred(self.fed_client._send_request(request, timeout=10000))

        self.pump()

        # We should get a successful response
        r = self.successResultOf(d)
        self.assertEqual(r.status_code, 200)
        self.client.request.assert_called_with(
            "GET",
            "matrix-federation://testserv:8008/foo/bar",
            headers=ANY,
            content=None,
            follow_redirects=False,
            timeout=10.0,
        )
        args, kwargs = self.client.request.call_args
        headers = dict(kwargs["headers"])
        self.assertIn("Authorization", headers)

    @parameterized.expand(["get_json", "post_json", "delete_json", "put_json"])
    def test_timeout_reading_body(self, method_name: str) -> None:
        """
        If the HTTP request is connected, but gets no response before being
        timed out, it'll give a RequestSendFailed with can_retry.
        """
        self.client.request.side_effect = httpx.ReadTimeout("No data")

        method = getattr(self.fed_client, method_name)
        d = defer.ensureDeferred(method("testserv:8008", "foo/bar", timeout=10000))
        self.pump()

        f = self.failureResultOf(d)

        self.assertIsInstance(f.value, RequestSendFailed)
        self.assertTrue(f.value.can_retry)
        self.assertIsInstance(f.value.inner_exception, httpx.ReadTimeout)

    def test_client_requires_trailing_slashes(self) -> None:
        """
        If a connection is made to a client but the client rejects it due to
        requiring a trailing slash. We need to retry the request with a
        trailing slash. Workaround for Relapse <= v0.99.3, explained in
        https://github.com/matrix-org/synapse/issues/3622.
        """
        # An error response followed by a happy response this time
        self.client.request.side_effect = [
            httpx.Response(
                status_code=400,
                headers={"Content-Type": "application/json", "Content-Length": "59"},
                content=b'{"errcode":"M_UNRECOGNIZED","error":"Unrecognized request"}',
            ),
            httpx.Response(
                status_code=200,
                headers={"Content-Type": "application/json", "Content-Length": "2"},
                content=b"{}",
            ),
        ]

        d = defer.ensureDeferred(
            self.fed_client.get_json(
                "testserv:8008", "foo/bar", try_trailing_slash_on_400=True
            )
        )
        self.pump()

        self.assertEqual(2, self.client.request.call_count)

        # that should have made it send the request to the connection
        self.client.request.assert_any_call(
            "GET",
            "matrix-federation://testserv:8008/foo/bar",
            headers=ANY,
            content=None,
            follow_redirects=False,
            timeout=60.0,
        )

        # We should get another request with a trailing slash
        self.client.request.assert_called_with(
            "GET",
            "matrix-federation://testserv:8008/foo/bar/",
            headers=ANY,
            content=None,
            follow_redirects=False,
            timeout=60.0,
        )

        # We should get a successful response
        r = self.successResultOf(d)
        self.assertEqual(r, {})

    def test_client_does_not_retry_on_400_plus(self) -> None:
        """
        Another test for trailing slashes but now test that we don't retry on
        trailing slashes on a non-400/M_UNRECOGNIZED response.

        See test_client_requires_trailing_slashes() for context.
        """
        self.client.request.return_value = httpx.Response(
            status_code=404,
            headers={"Content-Type": "application/json", "Content-Length": "2"},
            content=b"{}",
        )

        d = defer.ensureDeferred(
            self.fed_client.get_json(
                "testserv:8008", "foo/bar", try_trailing_slash_on_400=True
            )
        )
        self.pump()

        # that should have made it send a single request to the connection
        self.client.request.assert_called_once_with(
            "GET",
            "matrix-federation://testserv:8008/foo/bar",
            headers=ANY,
            content=None,
            follow_redirects=False,
            timeout=60.0,
        )

        # We should get a 404 failure response
        self.failureResultOf(d)

    def test_client_sends_body(self) -> None:
        self.client.request.return_value = httpx.Response(
            status_code=200, headers={"Content-Type": "application/json"}, json={}
        )

        defer.ensureDeferred(
            self.fed_client.post_json(
                "testserv:8008", "foo/bar", timeout=10000, data={"a": "b"}
            )
        )
        self.pump()

        self.client.request.assert_called_once_with(
            "POST",
            "matrix-federation://testserv:8008/foo/bar",
            headers=ANY,
            content=b'{"a":"b"}',
            follow_redirects=False,
            timeout=10.0,
        )

    @parameterized.expand([(b"",), (b"foo",), (b'{"a": Infinity}',)])
    def test_json_error(self, return_value: bytes) -> None:
        """
        Test what happens if invalid JSON is returned from the remote endpoint.
        """
        self.client.request.return_value = httpx.Response(
            status_code=200,
            headers={
                "Server": "Fake",
                "Content-Type": "application/json",
                "Content-Length": str(len(return_value)),
            },
            content=return_value,
        )

        test_d = defer.ensureDeferred(
            self.fed_client.get_json("testserv:8008", "foo/bar")
        )

        self.pump()

        # that should have made it send the request to the transport
        self.client.request.assert_called_once_with(
            "GET",
            "matrix-federation://testserv:8008/foo/bar",
            headers=ANY,
            content=None,
            follow_redirects=False,
            timeout=60.0,
        )

        self.pump()

        f = self.failureResultOf(test_d)
        self.assertIsInstance(f.value, RequestSendFailed)

    def test_too_big(self) -> None:
        """
        Test what happens if a huge response is returned from the remote endpoint.
        """
        sent = 0

        async def stream() -> AsyncGenerator[bytes]:
            nonlocal sent
            chunk_size = 1024 * 512
            while True:
                yield b"a" * chunk_size
                sent += chunk_size
                self.assertLessEqual(sent, ByteParser.MAX_RESPONSE_SIZE)

        self.client.request.return_value = httpx.Response(
            status_code=200,
            headers={"Server": "Fake", "Content-Type": "application/json"},
            content=stream(),
        )

        test_d = defer.ensureDeferred(
            self.fed_client.get_json("testserv:8008", "foo/bar")
        )
        self.pump()

        # that should have made it send the request to the transport
        self.client.request.assert_called_once_with(
            "GET",
            "matrix-federation://testserv:8008/foo/bar",
            headers=ANY,
            content=None,
            follow_redirects=False,
            timeout=60.0,
        )

        f = self.failureResultOf(test_d)
        self.assertIsInstance(f.value, RequestSendFailed)

        self.assertEqual(sent, ByteParser.MAX_RESPONSE_SIZE)

    def test_build_auth_headers_rejects_falsey_destinations(self) -> None:
        with self.assertRaises(ValueError):
            self.fed_client.build_auth_headers(None, b"GET", b"https://example.com")
        with self.assertRaises(ValueError):
            self.fed_client.build_auth_headers(b"", b"GET", b"https://example.com")
        with self.assertRaises(ValueError):
            self.fed_client.build_auth_headers(
                None, b"GET", b"https://example.com", destination_is=b""
            )
        with self.assertRaises(ValueError):
            self.fed_client.build_auth_headers(
                b"", b"GET", b"https://example.com", destination_is=b""
            )

    @override_config(
        {
            "federation": {
                "client_timeout": "180s",
                "max_long_retry_delay": "100s",
                "max_short_retry_delay": "7s",
                "max_long_retries": 20,
                "max_short_retries": 5,
            }
        }
    )
    def test_configurable_retry_and_delay_values(self) -> None:
        self.assertEqual(self.fed_client.default_timeout_seconds, 180)
        self.assertEqual(self.fed_client.max_long_retry_delay_seconds, 100)
        self.assertEqual(self.fed_client.max_short_retry_delay_seconds, 7)
        self.assertEqual(self.fed_client.max_long_retries, 20)
        self.assertEqual(self.fed_client.max_short_retries, 5)
