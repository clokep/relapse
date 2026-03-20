# Copyright 2020 The Matrix.org Foundation C.I.C.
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
from ipaddress import IPv4Address
from unittest.mock import Mock, patch

import httpx
from httpx_secure import SSRFProtectionError

from twisted.internet import defer
from twisted.internet.testing import MemoryReactor

from relapse.http import RequestTimedOutError
from relapse.server import HomeServer
from relapse.util import Clock

from tests.unittest import HomeserverTestCase


class SimpleHttpClientTests(HomeserverTestCase):
    def prepare(self, reactor: MemoryReactor, clock: Clock, hs: "HomeServer") -> None:
        self.simple_client = hs.get_simple_http_client()

        self.client = Mock(spec=httpx.AsyncClient)
        patch.object(self.simple_client, "client", self.client).start()

    async def test_dns_error(self) -> None:
        """
        If the DNS lookup returns an error, it will bubble up.
        """
        self.client.request.side_effect = httpx.ConnectTimeout("Domain not found")

        d = defer.ensureDeferred(
            self.simple_client.get_json("http://testserv2:8008/foo/bar")
        )
        self.pump()

        with self.assertRaises(RequestTimedOutError):
            await d

    async def test_client_connection_refused(self) -> None:
        e = Exception("go away")
        self.client.request.side_effect = e

        d = defer.ensureDeferred(
            self.simple_client.get_json("http://testserv:8008/foo/bar")
        )
        self.pump()
        with self.assertRaises(Exception) as exc:
            await d

        self.assertIs(exc.exception, e)

    async def test_client_never_connect(self) -> None:
        """
        If the HTTP request is not connected and is timed out, it'll give a ConnectTimeout.
        """
        self.client.request.side_effect = httpx.ConnectTimeout("Could not connect")

        d = defer.ensureDeferred(
            self.simple_client.get_json("http://testserv:8008/foo/bar")
        )
        self.pump()

        with self.assertRaises(RequestTimedOutError):
            await d

    async def test_client_connect_no_response(self) -> None:
        """
        If the HTTP request is connected, but gets no response before being
        timed out, it'll give a ResponseNeverReceived.
        """
        self.client.request.side_effect = httpx.ReadTimeout("No data")

        d = defer.ensureDeferred(
            self.simple_client.get_json("http://testserv:8008/foo/bar")
        )
        self.pump()

        with self.assertRaises(RequestTimedOutError):
            await d

    async def test_client_ip_range_blocklist(self) -> None:
        """Ensure that Relapse does not try to connect to blocked IPs"""
        self.client.request.side_effect = SSRFProtectionError(
            "Blocked", hostname="example.com", ip_addr=IPv4Address("1.2.3.4"), port=80
        )

        d = defer.ensureDeferred(
            self.simple_client.get_json("http://internal:8008/foo/bar")
        )
        self.pump()

        # Connection will still fail as this IP address does not resolve to anything
        with self.assertRaises(SSRFProtectionError):
            await d
