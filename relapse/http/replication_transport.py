# Copyright 2023 The Matrix.org Foundation C.I.C.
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

from relapse.config.workers import InstanceLocationConfig, InstanceTcpLocationConfig

logger = logging.getLogger(__name__)


class ReplicationTransport(httpx.AsyncBaseTransport):
    """
    A transport that handles replication endpoints.
    """

    def __init__(self, instance_map: dict[str, InstanceLocationConfig]):
        self.instance_map = instance_map
        http_transport = httpx.AsyncHTTPTransport()
        self.transport_map = {
            worker_name: (
                http_transport
                if isinstance(location_config, InstanceTcpLocationConfig)
                else httpx.AsyncHTTPTransport(uds=location_config.path)
            )
            for worker_name, location_config in instance_map.items()
        }

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        # The given URI has a special scheme and includes the worker name. The
        # actual connection details are pulled from the instance map.
        worker_name = request.url.host
        location_config = self.instance_map[worker_name]
        if isinstance(location_config, InstanceTcpLocationConfig):
            scheme = "https" if location_config.tls else "http"
            request.url = request.url.copy_with(
                scheme=scheme,
                host=location_config.host,
                port=location_config.port,
            )
        else:
            # For Unix sockets, httpx connects via the UDS configured in
            # self.transport_map, so host/port don't matter for the connection.
            request.url = request.url.copy_with(scheme="http")

        transport = self.transport_map[worker_name]
        return await transport.handle_async_request(request)
