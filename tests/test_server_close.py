import asyncio
import ssl
from collections.abc import AsyncIterator

import pytest
import trustme
import urllib3
from aiohttp import web

from tests.conftest import NETWORK_TIMEOUT, serve


class CleanupFailed(Exception):
    pass


async def _fail_on_cleanup(_app: web.Application) -> AsyncIterator[None]:
    yield
    raise CleanupFailed


@pytest.mark.asyncio
@pytest.mark.parametrize("cleanup_fails", [False, True])
async def test_close_releases_pooled_tls_socket(
    app: web.Application,
    httpserver_ssl_context: ssl.SSLContext,
    trustme_ca: trustme.CA,
    cleanup_fails: bool,
) -> None:
    if cleanup_fails:
        app.cleanup_ctx.append(_fail_on_cleanup)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trustme_ca.configure_trust(ctx)

    async with serve(app, httpserver_ssl_context) as server:
        with urllib3.HTTPSConnectionPool(
            server.host,
            server.port,
            ssl_context=ctx,
            timeout=NETWORK_TIMEOUT,
            retries=False,
        ) as pool:
            response = await asyncio.to_thread(pool.request, "GET", "/")
            assert response.status == 200

            # Check the socket itself. TLS can be closing while TCP is still open.
            manager = server.runner.server
            assert manager is not None
            (connection,) = manager.connections
            assert connection.transport is not None
            sock = connection.transport.get_extra_info("socket")
            assert sock.fileno() >= 0

            if cleanup_fails:
                with pytest.raises(CleanupFailed):
                    await server.close()
            else:
                await server.close()

            assert sock.fileno() == -1

        # Retry a failed cleanup before the context manager closes the server.
        await server.close()
        assert server.runner.server is None
