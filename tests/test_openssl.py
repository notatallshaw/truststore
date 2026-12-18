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
from tests.conftest import NETWORK_TIMEOUT
from truststore import _openssl

pytestmark = pytest.mark.skipif(
    platform.system() in ("Windows", "Darwin"), reason="Requires the OpenSSL backend"
)


def _handshake(server: HTTPServer) -> None:
    # A new context keeps roots loaded by the previous handshake out of this one.
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with (
        socket.create_connection(
            (server.host, server.port), timeout=NETWORK_TIMEOUT
        ) as sock,
        ctx.wrap_socket(sock, server_hostname="localhost"),
    ):
        pass


@pytest.mark.parametrize("variable", ["SSL_CERT_FILE", "SSL_CERT_DIR"])
@pytest.mark.parametrize("value", ["missing", ""], ids=["missing", "empty"])
def test_override_excludes_alternate_bundle(
    variable: str,
    value: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    trustme_ca: trustme.CA,
    httpserver: HTTPServer,
) -> None:
    # Reproduce the paths Python reports when neither default exists.
    monkeypatch.setenv("SSL_CERT_FILE", "")
    monkeypatch.setenv("SSL_CERT_DIR", "")
    defaults = ssl.get_default_verify_paths()
    monkeypatch.delenv("SSL_CERT_FILE")
    monkeypatch.delenv("SSL_CERT_DIR")
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: defaults)

    alternate = tmp_path / "alternate.pem"
    alternate.write_bytes(trustme_ca.cert_pem.bytes())
    monkeypatch.setattr(_openssl, "_CA_FILE_CANDIDATES", [str(alternate)])

    _handshake(httpserver)

    monkeypatch.setenv(variable, str(tmp_path / value) if value else "")

    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(httpserver)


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

    _handshake(httpserver)
