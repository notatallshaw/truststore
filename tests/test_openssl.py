import asyncio
import os
import platform
import socket
import ssl
from pathlib import Path

import pytest
import trustme
from cryptography import x509
from OpenSSL.crypto import X509
from pytest_httpserver import HTTPServer

import truststore
from tests.conftest import NETWORK_TIMEOUT, Server
from truststore import _openssl

pytestmark = pytest.mark.skipif(
    platform.system() in ("Windows", "Darwin"), reason="Requires the OpenSSL backend"
)


def _trusted(server: Server | HTTPServer, ctx: ssl.SSLContext) -> bool:
    with socket.create_connection(
        (server.host, server.port), timeout=NETWORK_TIMEOUT
    ) as sock:
        try:
            tls = ctx.wrap_socket(sock, server_hostname="localhost")
        except ssl.SSLCertVerificationError:
            return False

        tls.close()
        return True


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["missing", ""], ids=["missing", "empty"])
async def test_overrides_match_openssl(
    server: Server,
    value: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The server's CA is installed in the system bundle.
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    automatic = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    assert await asyncio.to_thread(_trusted, server, automatic)

    path = str(tmp_path / value) if value else ""
    monkeypatch.setenv("SSL_CERT_FILE", path)
    monkeypatch.setenv("SSL_CERT_DIR", path)

    # Runtimes differ in how they interpret an empty value.
    default = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    default.set_default_verify_paths()
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    expected = await asyncio.to_thread(_trusted, server, default)
    actual = await asyncio.to_thread(_trusted, server, ctx)

    assert actual == expected


@pytest.mark.parametrize("name", ["SSL_CERT_FILE", "SSL_CERT_DIR"])
def test_one_override_excludes_alternate_bundle(
    name: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    trustme_ca: trustme.CA,
    httpserver: HTTPServer,
) -> None:
    # Neither compiled-in path exists. Only the alternate trusts this server.
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    paths = ssl.get_default_verify_paths()._replace(cafile=None, capath=None)
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: paths)
    bundle = tmp_path / "alternate.pem"
    trustme_ca.cert_pem.write_to_path(bundle)
    monkeypatch.setattr(_openssl, "_CA_FILE_CANDIDATES", [str(bundle)])

    assert _trusted(httpserver, truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT))

    monkeypatch.setenv(name, str(tmp_path / "missing"))

    assert not _trusted(httpserver, truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT))


def test_ssl_cert_dir_searches_multiple_directories(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    trustme_ca: trustme.CA,
    httpserver: HTTPServer,
) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    pem = trustme_ca.cert_pem.bytes()
    cert = X509.from_cryptography(x509.load_pem_x509_certificate(pem))
    (second / f"{cert.subject_name_hash():08x}.0").write_bytes(pem)

    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "missing"))
    monkeypatch.setenv("SSL_CERT_DIR", os.pathsep.join((str(first), str(second))))

    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    assert _trusted(httpserver, ctx)
