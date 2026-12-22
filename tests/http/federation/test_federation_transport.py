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
import base64
import logging
import os
from unittest.mock import AsyncMock, Mock, call, patch

import httpcore
import httpx
import respx
from httpx import Headers
from parameterized import parameterized

from twisted.internet import defer

from relapse.config.homeserver import HomeServerConfig
from relapse.http.federation.federation_transport import FederationTransport
from relapse.http.federation.srv_resolver import Server, SrvResolver
from relapse.http.federation.well_known_resolver import (
    WELL_KNOWN_MAX_SIZE,
    WellKnownResolver,
    _cache_period_from_headers,
)
from relapse.util.caches.ttlcache import TTLCache

from tests import unittest
from tests.http import get_test_ca_cert_file
from tests.server import ThreadedMemoryReactorClock
from tests.utils import default_config

logger = logging.getLogger(__name__)


class FederationTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.reactor = ThreadedMemoryReactorClock()

        self.mock_srv_resolver = AsyncMock(spec=SrvResolver)
        # By default return no SRV records.
        self.mock_srv_resolver.resolve_service.return_value = []

        config_dict = default_config("test", parse=False)
        config_dict["federation_custom_ca_list"] = [get_test_ca_cert_file()]

        self._config = config = HomeServerConfig()
        config.parse_config_dict(config_dict, "", "")

        self.well_known_cache: TTLCache[str, str | None] = TTLCache(
            "test_cache", timer=self.reactor.seconds
        )
        self.had_well_known_cache: TTLCache[str, bool] = TTLCache(
            "test_cache", timer=self.reactor.seconds
        )
        self.well_known_resolver = WellKnownResolver(
            self.reactor,
            "test-agent",
            well_known_cache=self.well_known_cache,
            had_well_known_cache=self.had_well_known_cache,
        )

        self.transport = FederationTransport(
            self.mock_srv_resolver, self.well_known_resolver, httpx.AsyncClient()
        )

    @parameterized.expand(
        [
            ("explicit_port", "testserv:80", "testserv:80", "testserv:80"),
            ("ip_address", "1.2.3.4", "1.2.3.4:8448", "1.2.3.4"),
            ("ip_address_with_port", "1.2.3.4:80", "1.2.3.4:80", "1.2.3.4:80"),
            ("ipv6_address", "[::1]", "[::1]:8448", "[::1]"),
            ("ipv6_address_with_port", "[::1]:80", "[::1]:80", "[::1]:80"),
        ]
    )
    async def test_get(
        self, _: str, server_name: str, resolved_name: str, host: str
    ) -> None:
        """happy-path test of a GET request"""
        with respx.mock() as respx_mock:
            respx_mock.request(
                "GET",
                f"https://{resolved_name}/foo/bar",
                headers={"Host": host},
            ).mock(return_value=httpx.Response(status_code=200))

            await self.transport.handle_async_request(
                httpx.Request("GET", f"matrix-federation://{server_name}/foo/bar")
            )

        self.mock_srv_resolver.resolve_service.assert_not_called()

    @patch.dict(
        os.environ,
        {"https_proxy": "proxy", "no_proxy": "testserv"},
    )
    @respx.mock
    async def test_get_bypass_proxy(self, respx_mock: respx.MockRouter) -> None:
        """test of a GET request with an explicit port and bypass proxy"""
        await self._do_get(
            expect_proxy=False,
            # The other parameters are ignored.
            expect_proxy_http=False,
            expect_proxy_ssl=False,
            expect_auth_credentials=None,
        )

    @patch.dict(os.environ, {"https_proxy": "http://proxy", "no_proxy": "unused.com"})
    async def test_get_via_http_proxy(self) -> None:
        """test for federation request through a http proxy"""
        await self._do_get(
            expect_proxy=True,
            # The other parameters are ignored.
            expect_proxy_http=True,
            expect_proxy_ssl=False,
            expect_auth_credentials=None,
        )

    @patch.dict(
        os.environ,
        {"https_proxy": "http://user:pass@proxy", "no_proxy": "unused.com"},
    )
    async def test_get_via_http_proxy_with_auth(self) -> None:
        """test for federation request through a http proxy with authentication"""
        await self._do_get(
            expect_proxy=True,
            expect_proxy_http=True,
            expect_proxy_ssl=False,
            expect_auth_credentials=("user", "pass"),
        )

    @patch.dict(os.environ, {"https_proxy": "https://proxy", "no_proxy": "unused.com"})
    async def test_get_via_https_proxy(self) -> None:
        """test for federation request through a https proxy"""
        await self._do_get(
            expect_proxy=True,
            expect_proxy_http=True,
            expect_proxy_ssl=True,
            expect_auth_credentials=None,
        )

    @patch.dict(
        os.environ,
        {"https_proxy": "https://user:pass@proxy", "no_proxy": "unused.com"},
    )
    async def test_get_via_https_proxy_with_auth(self) -> None:
        """test for federation request through a https proxy with authentication"""
        await self._do_get(
            expect_proxy=True,
            expect_proxy_http=True,
            expect_proxy_ssl=True,
            expect_auth_credentials=("user", "pass"),
        )

    @patch.dict(os.environ, {"https_proxy": "socks5://proxy", "no_proxy": "unused.com"})
    async def test_get_via_socks_proxy(self) -> None:
        """test for federation request through a https proxy"""
        await self._do_get(
            expect_proxy=True,
            expect_proxy_http=False,
            expect_proxy_ssl=True,
            expect_auth_credentials=None,
        )

    @patch.dict(
        os.environ,
        {"https_proxy": "socks5://user:pass@proxy", "no_proxy": "unused.com"},
    )
    async def test_get_via_socks_proxy_with_auth(self) -> None:
        """test for federation request through a https proxy with authentication"""
        await self._do_get(
            expect_proxy=True,
            expect_proxy_http=False,
            expect_proxy_ssl=True,
            expect_auth_credentials=("user", "pass"),
        )

    @respx.mock
    async def _do_get(
        self,
        respx_mock: Mock,
        expect_proxy: bool,
        expect_proxy_http: bool,
        expect_proxy_ssl: bool,
        expect_auth_credentials: tuple[str, str] | None = None,
    ) -> None:
        """
        Send a https federation request via an agent and check that it is correctly
        received at the proxy and client. The proxy can use either http or https.

        Args:
            expect_proxy: True if we expect a proxy to be used.
            expect_proxy_http: True if we expect a HTTP proxy to be used, false if a SOCKS
                proxy is expected.
            expect_proxy_ssl: True if we expect the request to connect to the proxy via https.
            expect_auth_credentials: credentials we expect to be presented to authenticate at the proxy
        """
        route = respx_mock.request(
            "GET",
            "https://testserv:8448/foo/bar",
            headers={"Host": "testserv:8448"},
        )
        route.mock(
            return_value=httpx.Response(
                status_code=200,
                headers={"Content-Type": "application/json"},
                json={"a": 1},
            )
        )

        # Need to make a new client which abides by the new environment, which is only
        # inspected during initialization.
        inner_client = httpx.AsyncClient()
        transport = FederationTransport(
            self.mock_srv_resolver, self.well_known_resolver, inner_client
        )

        # This will hit the inner client to actually send the request, but the proxy
        # request is done at a lower level than respx lets us see.
        response = await transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv:8448/foo/bar")
        )

        request = route.calls[0][0]
        self.assertNotIn("sni_hostname", request.extensions)

        # Check that the proper proxy type was used, don't check that httpx/httpcore knows
        # how to properly implement a proxy though.
        #
        # Yank the actual connection pool from the transport that was used. This is gross.
        pool = transport._inner._transport_for_url(response.url)._pool  # type: ignore[attr-defined]

        if not expect_proxy:
            self.assertIsInstance(pool, httpcore.AsyncConnectionPool)
            return

        if expect_proxy_http:
            scheme = "https" if expect_proxy_ssl else "http"
            self.assertIsInstance(pool, httpcore.AsyncHTTPProxy)

            if expect_auth_credentials is not None:
                # Compute the correct header value for Proxy-Authorization
                encoded_credentials = base64.b64encode(
                    ":".join(expect_auth_credentials).encode()
                )
                expected_header_value = b"Basic " + encoded_credentials

                # Validate the header's value
                self.assertEqual(
                    [(b"Proxy-Authorization", expected_header_value)],
                    pool._proxy_headers,
                )
            else:
                # Check that the Proxy-Authorization header has not been supplied to the proxy
                self.assertEqual([], pool._proxy_headers)
        else:
            scheme = "socks5"
            self.assertIsInstance(pool, httpcore.AsyncSOCKSProxy)

            if expect_auth_credentials is not None:
                self.assertEqual(
                    tuple(c.encode() for c in expect_auth_credentials), pool._proxy_auth
                )
            else:
                self.assertIsNone(pool._proxy_auth)

        # Check the proxy URL is being used.
        self.assertEqual(
            httpcore.URL(scheme=scheme, host="proxy", target="/"), pool._proxy_url
        )

        # check it can be read
        await response.aread()
        self.assertEqual(response.json(), {"a": 1})

    @respx.mock
    async def test_get_bad_cert(self, respx_mock: respx.MockRouter) -> None:
        """
        Test the behaviour when the certificate on the server doesn't match the hostname
        """
        route = respx_mock.request(
            "GET",
            "https://testserv:8448/foo/bar",
            headers={"Host": "testserv"},
        ).mock(side_effect=httpx.ConnectError("Invalid certificate"))

        with self.assertRaises(httpx.ConnectError):
            await self.transport.handle_async_request(
                httpx.Request("GET", "matrix-federation://testserv/foo/bar")
            )

        request = route.calls[0][0]
        self.assertNotIn("sni_hostname", request.extensions)

        # now there should be two SRV lookups
        self.mock_srv_resolver.resolve_service.assert_has_calls(
            [call("_matrix-fed._tcp.testserv"), call("_matrix._tcp.testserv")]
        )

    @respx.mock
    async def test_get_no_srv_no_well_known(self, respx_mock: respx.MockRouter) -> None:
        """
        Test the behaviour when the server name has no port, no SRV, and no well-known
        """
        respx_mock.request(
            "GET",
            "https://testserv/.well-known/matrix/server",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        ).mock(side_effect=httpx.ConnectError("nope"))

        route = respx_mock.request(
            "GET",
            "https://testserv:8448/foo/bar",
            headers={"Host": "testserv"},
        ).mock(return_value=httpx.Response(status_code=200))

        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv/foo/bar")
        )

        request = route.calls[0][0]
        self.assertNotIn("sni_hostname", request.extensions)

        # now there should be two SRV lookups
        self.mock_srv_resolver.resolve_service.assert_has_calls(
            [call("_matrix-fed._tcp.testserv"), call("_matrix._tcp.testserv")]
        )

    @respx.mock
    async def test_get_well_known(self, respx_mock: respx.MockRouter) -> None:
        """Test the behaviour when the .well-known delegates elsewhere"""
        respx_mock.request(
            "GET",
            "https://testserv/.well-known/matrix/server",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        ).mock(
            return_value=httpx.Response(
                status_code=200,
                headers={"Content-Type": "application/json"},
                json={"m.server": "target-server"},
            )
        )

        route = respx_mock.request(
            "GET",
            "https://target-server:8448/foo/bar",
            headers={"Host": "target-server"},
        ).mock(return_value=httpx.Response(status_code=200))

        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv/foo/bar")
        )

        request = route.calls[0][0]
        self.assertNotIn("sni_hostname", request.extensions)

        # there should be two SRV lookups
        self.mock_srv_resolver.resolve_service.assert_has_calls(
            [call("_matrix-fed._tcp.target-server"), call("_matrix._tcp.target-server")]
        )

        self.assertEqual(self.well_known_cache["testserv"], "target-server")

        # check the cache expires
        self.reactor.pump((48 * 3600,))
        self.well_known_cache.expire()
        self.assertNotIn("testserv", self.well_known_cache)

    @parameterized.expand(
        [
            (
                "explicit_port",
                "target-server:80",
                "target-server:80",
                "target-server:80",
                "target-server",
            ),
            ("ip_address", "1.2.3.4", "1.2.3.4:8448", "1.2.3.4", None),
            ("ip_address_with_port", "1.2.3.4:80", "1.2.3.4:80", "1.2.3.4:80", None),
            ("ipv6_address", "[::1]", "[::1]:8448", "[::1]", None),
            ("ipv6_address_with_port", "[::1]:80", "[::1]:80", "[::1]:80", None),
        ]
    )
    async def test_get_well_known_(
        self,
        _: str,
        delegated_server: str,
        resolved_name: str,
        host: str,
        sni_host: str | None,
    ) -> None:
        """Test the behaviour when the .well-known delegates elsewhere"""
        with respx.mock as respx_mock:
            respx_mock.request(
                "GET",
                "https://testserv/.well-known/matrix/server",
                headers={"User-Agent": "test-agent", "Host": "testserv"},
            ).mock(
                return_value=httpx.Response(
                    status_code=200,
                    headers={"Content-Type": "application/json"},
                    json={"m.server": delegated_server},
                )
            )

            route = respx_mock.request(
                "GET",
                f"https://{resolved_name}/foo/bar",
                headers={"Host": host},
            ).mock(return_value=httpx.Response(status_code=200))

            await self.transport.handle_async_request(
                httpx.Request("GET", "matrix-federation://testserv/foo/bar")
            )

            request = route.calls[0][0]
            self.assertNotIn("sni_hostname", request.extensions)

        # there should be two SRV lookups
        self.mock_srv_resolver.resolve_service.assert_not_called()

        self.assertEqual(self.well_known_cache["testserv"], host)

        # check the cache expires
        self.reactor.pump((48 * 3600,))
        self.well_known_cache.expire()
        self.assertNotIn("testserv", self.well_known_cache)

    @respx.mock
    async def test_get_well_known_redirect(self, respx_mock: respx.MockRouter) -> None:
        """Test the behaviour when the server name has no port and no SRV record, but
        the .well-known has a 300 redirect
        """
        # The first request is a redirect.
        respx_mock.request(
            "GET",
            "https://testserv/.well-known/matrix/server",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        ).mock(
            return_value=httpx.Response(
                status_code=302,
                headers={"Location": "https://testserv/even_better_known"},
            )
        )

        respx_mock.request(
            "GET",
            "https://testserv/even_better_known",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        ).mock(
            return_value=httpx.Response(
                status_code=200,
                headers={"Content-Type": "application/json"},
                json={"m.server": "target-server"},
            )
        )

        route = respx_mock.request(
            "GET",
            "https://target-server:8448/foo/bar",
            headers={"Host": "target-server"},
        ).mock(return_value=httpx.Response(status_code=200))

        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv/foo/bar")
        )

        request = route.calls[0][0]
        self.assertNotIn("sni_hostname", request.extensions)

        # there should be two SRV lookups
        self.mock_srv_resolver.resolve_service.assert_has_calls(
            [call("_matrix-fed._tcp.target-server"), call("_matrix._tcp.target-server")]
        )

        self.assertEqual(self.well_known_cache["testserv"], "target-server")

        # check the cache expires
        self.reactor.pump((48 * 3600,))
        self.well_known_cache.expire()
        self.assertNotIn(b"testserv", self.well_known_cache)

    @respx.mock
    async def test_get_invalid_well_known(self, respx_mock: respx.MockRouter) -> None:
        """
        Test the behaviour when the server name has an *invalid* well-known (and no SRV)
        """
        respx_mock.request(
            "GET",
            "https://testserv/.well-known/matrix/server",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        ).mock(
            return_value=httpx.Response(
                status_code=200,
                headers={"Content-Type": "application/json"},
                content=b"NOT JSON",
            )
        )

        route = respx_mock.request(
            "GET",
            "https://testserv:8448/foo/bar",
            headers={"Host": "testserv"},
        ).mock(return_value=httpx.Response(status_code=200))

        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv/foo/bar")
        )

        request = route.calls[0][0]
        self.assertNotIn("sni_hostname", request.extensions)

        # now there should be two SRV lookups
        self.mock_srv_resolver.resolve_service.assert_has_calls(
            [call("_matrix-fed._tcp.testserv"), call("_matrix._tcp.testserv")]
        )

    @respx.mock
    async def test_get_well_known_unsigned_cert(
        self, respx_mock: respx.MockRouter
    ) -> None:
        """Test the behaviour when the .well-known server presents a cert
        not signed by a CA
        """
        respx_mock.request(
            "GET",
            "https://testserv/.well-known/matrix/server",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        ).mock(side_effect=httpx.ConnectError("Invalid certificate"))

        route = respx_mock.request(
            "GET",
            "https://testserv:8448/foo/bar",
            headers={"Host": "testserv"},
        ).mock(return_value=httpx.Response(status_code=200))

        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv/foo/bar")
        )

        request = route.calls[0][0]
        self.assertNotIn("sni_hostname", request.extensions)

        # and there should be two SRV lookups instead
        self.mock_srv_resolver.resolve_service.assert_has_calls(
            [call("_matrix-fed._tcp.testserv"), call("_matrix._tcp.testserv")]
        )

    @respx.mock
    async def test_get_hostname_srv(self, respx_mock: respx.MockRouter) -> None:
        """
        Test the behaviour when there is a single SRV record for _matrix-fed.
        """

        route = respx_mock.request(
            "GET",
            "https://srvtarget:8443/foo/bar",
            headers={"Host": "testserv"},
        ).mock(return_value=httpx.Response(status_code=200))

        self.mock_srv_resolver.resolve_service.return_value = [
            Server(host="srvtarget", port=8443)
        ]

        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv/foo/bar")
        )

        request = route.calls[0][0]
        self.assertIn("sni_hostname", request.extensions)
        self.assertEqual("testserv", request.extensions["sni_hostname"])

        # the request for a .well-known will have failed with a DNS lookup error.
        self.mock_srv_resolver.resolve_service.assert_called_once_with(
            "_matrix-fed._tcp.testserv"
        )

    @respx.mock
    async def test_get_hostname_srv_legacy(self, respx_mock: respx.MockRouter) -> None:
        """
        Test the behaviour when there is a single SRV record for _matrix.
        """
        route = respx_mock.request(
            "GET",
            "https://srvtarget:8443/foo/bar",
            headers={"Host": "testserv"},
        ).mock(return_value=httpx.Response(status_code=200))

        # Return no entries for the _matrix-fed lookup, and a response for _matrix.
        self.mock_srv_resolver.resolve_service.side_effect = [
            [],
            [Server(host="srvtarget", port=8443)],
        ]

        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv/foo/bar")
        )

        request = route.calls[0][0]
        self.assertIn("sni_hostname", request.extensions)
        self.assertEqual("testserv", request.extensions["sni_hostname"])

        # the request for a .well-known will have failed with a DNS lookup error.
        self.mock_srv_resolver.resolve_service.assert_has_calls(
            [call("_matrix-fed._tcp.testserv"), call("_matrix._tcp.testserv")]
        )

    @respx.mock
    async def test_get_well_known_srv(self, respx_mock: respx.MockRouter) -> None:
        """Test the behaviour when the .well-known redirects to a place where there
        is a _matrix-fed SRV record.
        """
        respx_mock.request(
            "GET",
            "https://testserv/.well-known/matrix/server",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        ).mock(
            return_value=httpx.Response(
                status_code=200,
                headers={"Content-Type": "application/json"},
                json={"m.server": "target-server"},
            )
        )

        route = respx_mock.request(
            "GET",
            "https://srvtarget:8443/foo/bar",
            headers={"Host": "target-server"},
        ).mock(return_value=httpx.Response(status_code=200))

        self.mock_srv_resolver.resolve_service.return_value = [
            Server(host="srvtarget", port=8443)
        ]

        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv/foo/bar")
        )

        request = route.calls[0][0]
        self.assertIn("sni_hostname", request.extensions)
        self.assertEqual("target-server", request.extensions["sni_hostname"])

        # there should be a SRV lookup
        self.mock_srv_resolver.resolve_service.assert_called_once_with(
            "_matrix-fed._tcp.target-server"
        )

    @respx.mock
    async def test_get_well_known_srv_legacy(
        self, respx_mock: respx.MockRouter
    ) -> None:
        """Test the behaviour when the .well-known redirects to a place where there
        is a _matrix SRV record.
        """
        respx_mock.request(
            "GET",
            "https://testserv/.well-known/matrix/server",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        ).mock(
            return_value=httpx.Response(
                status_code=200,
                headers={"Content-Type": "application/json"},
                json={"m.server": "target-server"},
            )
        )

        route = respx_mock.request(
            "GET",
            "https://srvtarget:8443/foo/bar",
            headers={"Host": "target-server"},
        ).mock(return_value=httpx.Response(status_code=200))

        # Return no entries for the _matrix-fed lookup, and a response for _matrix.
        self.mock_srv_resolver.resolve_service.side_effect = [
            [],
            [Server(host="srvtarget", port=8443)],
        ]

        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv/foo/bar")
        )

        request = route.calls[0][0]
        self.assertIn("sni_hostname", request.extensions)
        self.assertEqual("target-server", request.extensions["sni_hostname"])

        # there should be two SRV lookups
        self.mock_srv_resolver.resolve_service.assert_has_calls(
            [call("_matrix-fed._tcp.target-server"), call("_matrix._tcp.target-server")]
        )

    @respx.mock
    async def test_idna_servername(self, respx_mock: respx.MockRouter) -> None:
        """test the behaviour when the server name has idna chars in"""
        respx_mock.request(
            "GET",
            "https://xn--bcher-kva.com/.well-known/matrix/server",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        ).mock(side_effect=httpx.ConnectError("nope"))

        route = respx_mock.request(
            "GET",
            "https://xn--bcher-kva.com:8448/foo/bar",
            headers={"Host": "xn--bcher-kva.com"},
        ).mock(return_value=httpx.Response(status_code=200))

        # this is idna for bücher.com
        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://xn--bcher-kva.com/foo/bar")
        )

        request = route.calls[0][0]
        self.assertNotIn("sni_hostname", request.extensions)

        # now there should have been a SRV lookup
        self.mock_srv_resolver.resolve_service.assert_has_calls(
            [
                call("_matrix-fed._tcp.bücher.com"),
                call("_matrix._tcp.bücher.com"),
            ]
        )

    @respx.mock
    async def test_idna_srv_target(self, respx_mock: respx.MockRouter) -> None:
        """test the behaviour when the target of a _matrix-fed SRV record has idna chars"""
        route = respx_mock.request(
            "GET",
            "https://xn--trget-3qa.com:8443/foo/bar",
            headers={"Host": "xn--bcher-kva.com"},
        ).mock(return_value=httpx.Response(status_code=200))

        self.mock_srv_resolver.resolve_service.return_value = [
            Server(host="xn--trget-3qa.com", port=8443)
        ]  # târget.com

        # this is idna for bücher.com
        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://xn--bcher-kva.com/foo/bar")
        )

        request = route.calls[0][0]
        self.assertIn("sni_hostname", request.extensions)
        self.assertEqual("bücher.com", request.extensions["sni_hostname"])

        self.mock_srv_resolver.resolve_service.assert_called_once_with(
            "_matrix-fed._tcp.bücher.com"
        )

    @respx.mock
    async def test_idna_srv_target_legacy(self, respx_mock: respx.MockRouter) -> None:
        """test the behaviour when the target of a _matrix SRV record has idna chars"""
        route = respx_mock.request(
            "GET",
            "https://xn--trget-3qa.com:8443/foo/bar",
            headers={"Host": "xn--bcher-kva.com"},
        ).mock(return_value=httpx.Response(status_code=200))

        # Return no entries for the _matrix-fed lookup, and a response for _matrix.
        self.mock_srv_resolver.resolve_service.side_effect = [
            [],
            [Server(host="xn--trget-3qa.com", port=8443)],
        ]  # târget.com

        # this is idna for bücher.com
        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://xn--bcher-kva.com/foo/bar")
        )

        request = route.calls[0][0]
        self.assertIn("sni_hostname", request.extensions)
        self.assertEqual("bücher.com", request.extensions["sni_hostname"])

        self.mock_srv_resolver.resolve_service.assert_has_calls(
            [call("_matrix-fed._tcp.bücher.com"), call("_matrix._tcp.bücher.com")]
        )

    @respx.mock
    async def test_well_known_cache(self, respx_mock: respx.MockRouter) -> None:
        route = respx_mock.request(
            "GET",
            "https://testserv/.well-known/matrix/server",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        )
        route.mock(
            return_value=httpx.Response(
                status_code=200,
                headers={
                    "Content-Type": "application/json",
                    "Cache-Control": "max-age=1000",
                },
                json={"m.server": "target-server"},
            )
        )

        await self.well_known_resolver.get_well_known("testserv")
        self.assertEqual(1, route.call_count)

        # repeat the request: it should hit the cache
        await self.well_known_resolver.get_well_known("testserv")
        self.assertEqual(1, route.call_count)

        # expire the cache
        self.reactor.pump((1000.0,))

        # now it should connect again
        await self.well_known_resolver.get_well_known("testserv")
        self.assertEqual(2, route.call_count)

    @respx.mock
    async def test_well_known_cache_with_temp_failure(
        self, respx_mock: respx.MockRouter
    ) -> None:
        """Test that we refetch well-known before the cache expires, and that
        it ignores transient errors.
        """

        route = respx_mock.request(
            "GET",
            "https://testserv/.well-known/matrix/server",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        )
        route.mock(
            return_value=httpx.Response(
                status_code=200,
                headers={
                    "Content-Type": "application/json",
                    "Cache-Control": "max-age=1000",
                },
                json={"m.server": "target-server"},
            )
        )

        delegated_server = await self.well_known_resolver.get_well_known("testserv")
        self.assertEqual(delegated_server, "target-server")

        # Get close to the cache expiry, this will cause the resolver to do
        # another lookup.
        self.reactor.pump((900.0,))

        # fonx the connection attempt, this will be treated as a temporary
        # failure.
        route.reset()
        route.side_effect = httpx.ConnectError("nope")

        d = defer.ensureDeferred(self.well_known_resolver.get_well_known("testserv"))

        # There's a few sleeps involved, so we have to pump the reactor a
        # bit.
        self.reactor.pump(
            (
                5000.0,
                5000.0,
            )
        )

        # Retries if there's a cached value.
        self.assertEqual(3, route.call_count)

        # Resolver should return cached value, despite the lookup failing.
        delegated_server = await d
        self.assertEqual(delegated_server, "target-server")

        # Expire both caches and repeat the request
        route.reset()
        self.reactor.pump((10000.0,))

        # Repeat the request, this time it should fail if the lookup fails.
        d = defer.ensureDeferred(self.well_known_resolver.get_well_known("testserv"))

        # There's a few sleeps involved, so we have to pump the reactor a
        # bit.
        self.reactor.pump(
            (
                5000.0,
                5000.0,
            )
        )

        # Don't retry when there's nothing cached.
        self.assertEqual(1, route.call_count)

        delegated_server = await d
        self.assertIsNone(delegated_server)

    @respx.mock
    async def test_well_known_too_large(self, respx_mock: respx.MockRouter) -> None:
        """A well-known query that returns a result which is too large should be rejected."""
        route = respx_mock.request(
            "GET",
            "https://testserv/.well-known/matrix/server",
            headers={"User-Agent": "test-agent", "Host": "testserv"},
        )
        route.mock(
            return_value=httpx.Response(
                status_code=200,
                headers={
                    "Content-Type": "application/json",
                    "Cache-Control": "max-age=10000",
                },
                content=b'{ "m.server": "' + (b"a" * WELL_KNOWN_MAX_SIZE) + b'" }',
            )
        )

        delegated_server = await self.well_known_resolver.get_well_known("testserv")

        # The result is successful, but disabled delegation.
        self.assertIsNone(delegated_server)

    @respx.mock
    async def test_srv_fallbacks(self, respx_mock: respx.MockRouter) -> None:
        """Test that other SRV results are tried if the first one fails for _matrix-fed SRV."""
        respx_mock.request(
            "GET",
            "https://srvtarget:8443/foo/bar",
            headers={"Host": "testserv"},
        ).mock(side_effect=httpx.ConnectError("nope"))

        route = respx_mock.request(
            "GET",
            "https://srvtarget:8444/foo/bar",
            headers={"Host": "testserv"},
        ).mock(return_value=httpx.Response(status_code=200))

        self.mock_srv_resolver.resolve_service.return_value = [
            Server(host="srvtarget", port=8443),
            Server(host="srvtarget", port=8444),
        ]

        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv/foo/bar")
        )

        request = route.calls[0][0]
        self.assertIn("sni_hostname", request.extensions)
        self.assertEqual("testserv", request.extensions["sni_hostname"])

        self.mock_srv_resolver.resolve_service.assert_called_once_with(
            "_matrix-fed._tcp.testserv"
        )

    @respx.mock
    async def test_srv_fallbacks_legacy(self, respx_mock: respx.MockRouter) -> None:
        """Test that other SRV results are tried if the first one fails for _matrix SRV."""
        respx_mock.request(
            "GET",
            "https://srvtarget:8443/foo/bar",
            headers={"Host": "testserv"},
        ).mock(side_effect=httpx.ConnectError("nope"))

        route = respx_mock.request(
            "GET",
            "https://srvtarget:8444/foo/bar",
            headers={"Host": "testserv"},
        ).mock(return_value=httpx.Response(status_code=200))

        # Return no entries for the _matrix-fed lookup, and a response for _matrix.
        self.mock_srv_resolver.resolve_service.side_effect = [
            [],
            [
                Server(host="srvtarget", port=8443),
                Server(host="srvtarget", port=8444),
            ],
        ]

        await self.transport.handle_async_request(
            httpx.Request("GET", "matrix-federation://testserv/foo/bar")
        )

        request = route.calls[0][0]
        self.assertIn("sni_hostname", request.extensions)
        self.assertEqual("testserv", request.extensions["sni_hostname"])

        self.mock_srv_resolver.resolve_service.assert_has_calls(
            [call("_matrix-fed._tcp.testserv"), call("_matrix._tcp.testserv")]
        )

    @respx.mock
    async def test_srv_no_fallback_to_legacy(
        self, respx_mock: respx.MockRouter
    ) -> None:
        """Test that _matrix SRV results are not tried if the _matrix-fed one fails."""
        route = respx_mock.request(
            "GET",
            "https://srvtarget:8443/foo/bar",
            headers={"Host": "testserv"},
        ).mock(side_effect=httpx.ConnectError("nope"))

        # Return a failing entry for _matrix-fed.
        self.mock_srv_resolver.resolve_service.side_effect = [
            [Server(host="srvtarget", port=8443)],
            [],
        ]

        with self.assertRaises(httpx.ConnectError):
            await self.transport.handle_async_request(
                httpx.Request("GET", "matrix-federation://testserv/foo/bar")
            )

        request = route.calls[0][0]
        self.assertIn("sni_hostname", request.extensions)
        self.assertEqual("testserv", request.extensions["sni_hostname"])

        # Only the _matrix-fed is checked, _matrix is ignored.
        self.mock_srv_resolver.resolve_service.assert_called_once_with(
            "_matrix-fed._tcp.testserv"
        )


class TestCachePeriodFromHeaders(unittest.TestCase):
    def test_cache_control(self) -> None:
        # uppercase
        self.assertEqual(
            _cache_period_from_headers(
                Headers({"Cache-Control": "foo, Max-Age = 100, bar"})
            ),
            100,
        )

        # missing value
        self.assertIsNone(
            _cache_period_from_headers(Headers({"Cache-Control": "max-age=, bar"}))
        )

        # hackernews: bogus due to semicolon
        self.assertIsNone(
            _cache_period_from_headers(Headers({"Cache-Control": "private; max-age=0"}))
        )

        # github
        self.assertEqual(
            _cache_period_from_headers(
                Headers({"Cache-Control": "max-age=0, private, must-revalidate"})
            ),
            0,
        )

        # google
        self.assertEqual(
            _cache_period_from_headers(
                Headers({"cache-control": "private, max-age=0"})
            ),
            0,
        )

    def test_expires(self) -> None:
        self.assertEqual(
            _cache_period_from_headers(
                Headers({"Expires": "Wed, 30 Jan 2019 07:35:33 GMT"}),
                time_now=lambda: 1548833700,
            ),
            33,
        )

        # cache-control overrides expires
        self.assertEqual(
            _cache_period_from_headers(
                Headers(
                    {
                        "cache-control": "max-age=10",
                        "Expires": "Wed, 30 Jan 2019 07:35:33 GMT",
                    }
                ),
                time_now=lambda: 1548833700,
            ),
            10,
        )

        # invalid expires means immediate expiry
        self.assertEqual(_cache_period_from_headers(Headers({"Expires": "0"})), 0)
