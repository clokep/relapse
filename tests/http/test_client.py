#  Copyright 2021 The Matrix.org Foundation C.I.C.
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.

from collections.abc import AsyncIterator, Awaitable
from io import BytesIO
from ipaddress import IPv4Address, IPv6Address

import httpx
from netaddr import IPSet

from relapse.http.client import (
    BlocklistValidator,
    BodyExceededMaxSize,
    read_body_with_max_size,
)

from tests.unittest import TestCase


class ReadBodyWithMaxSizeTests(TestCase):
    def _build_response(
        self, content: list[bytes], length: int | None = None
    ) -> tuple[BytesIO, Awaitable[int]]:
        """Start reading the body, returns the response, result and proto"""
        headers = {}
        if length is not None:
            headers["Content-Length"] = str(length)

        async def stream() -> AsyncIterator[bytes]:
            while content:
                yield content.pop(0)

        response = httpx.Response(status_code=200, headers=headers, content=stream())
        result = BytesIO()
        awaitable = read_body_with_max_size(response, result, 6)

        return result, awaitable

    async def test_no_error(self) -> None:
        """A response that is NOT too large."""
        result, awaitable = self._build_response([b"12345"])
        length = await awaitable

        self.assertEqual(result.getvalue(), b"12345")
        self.assertEqual(length, 5)

    async def test_multiple(self) -> None:
        """Data should be accumulated through multiple packets."""
        result, awaitable = self._build_response([b"12", b"34"])

        length = await awaitable

        self.assertEqual(result.getvalue(), b"1234")
        self.assertEqual(length, 4)

    async def test_too_large(self) -> None:
        """A response which is too large raises an exception."""
        result, awaitable = self._build_response([b"1234567890"])

        with self.assertRaises(BodyExceededMaxSize):
            await awaitable

        # The data is never consumed.
        self.assertEqual(b"", result.getvalue())

    async def test_multiple_too_large(self) -> None:
        """Data should be accumulated through multiple packets and fail if too large."""
        result, awaitable = self._build_response([b"12", b"34", b"56", b"78"])

        with self.assertRaises(BodyExceededMaxSize):
            await awaitable

        # The data was partially read.
        self.assertEqual(result.getvalue(), b"123456")

    async def test_content_length(self) -> None:
        """The body shouldn't be read (at all) if the Content-Length header is too large."""
        result, awaitable = self._build_response([b"12345"], length=10)

        with self.assertRaises(BodyExceededMaxSize):
            await awaitable

        # The data is never consumed.
        self.assertEqual(b"", result.getvalue())


class BlocklistValidatorTest(TestCase):
    def setUp(self) -> None:
        self.validator = BlocklistValidator(
            ip_allowlist=IPSet(("1.1.1.1",)),
            ip_blocklist=IPSet(
                (
                    "192.168.1.1",
                    "1.0.0.0/8",
                    "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                    "2001:800::/21",
                )
            ),
        )

    def test_blocked_ip_specific(self) -> None:
        self.assertFalse(
            self.validator.validate_ip("", IPv4Address("192.168.1.1"), 1000)
        )

    def test_blocked_ip_range(self) -> None:
        self.assertFalse(self.validator.validate_ip("", IPv4Address("1.1.1.2"), 1000))

    def test_blocked_ip_range_whitelisted_ip(self) -> None:
        self.assertTrue(self.validator.validate_ip("", IPv4Address("1.1.1.1"), 1000))

    def test_blocked_ipv6_specific(self) -> None:
        self.assertFalse(
            self.validator.validate_ip(
                "", IPv6Address("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), 1000
            )
        )

    def test_blocked_ipv6_range(self) -> None:
        self.assertFalse(
            self.validator.validate_ip("", IPv6Address("2001:800::1"), 1000)
        )
