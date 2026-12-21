import platform
import ssl
from pathlib import Path

import pytest
import trustme

from truststore import _openssl

pytestmark = pytest.mark.skipif(
    platform.system() in ("Windows", "Darwin"), reason="Requires the OpenSSL backend"
)


@pytest.mark.parametrize(
    "name",
    ["0123abcd.0", "0123ABCD.0", "0123abcd.1", "0123abcd.10", "0123abcd.r0"],
)
def test_possible_openssl_directory_entry(tmp_path: Path, name: str) -> None:
    # OpenSSL reads the file later, during certificate verification.
    (tmp_path / name).touch()

    assert _openssl._capath_contains_certs(str(tmp_path))


@pytest.mark.parametrize(
    "name",
    ["0123abcd.0\n", "0123abcd.\N{ARABIC-INDIC DIGIT ZERO}", "0123abcd.", "issuer.pem"],
)
def test_unusable_filename_allows_alternate_bundle(
    tmp_path: Path, name: str, monkeypatch: pytest.MonkeyPatch, trustme_ca: trustme.CA
) -> None:
    directory = tmp_path / "certs"
    directory.mkdir()
    (directory / name).touch()
    bundle = tmp_path / "alternate.pem"
    trustme_ca.cert_pem.write_to_path(bundle)

    # Model a compiled-in directory without a default CA file.
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "missing.pem"))
    monkeypatch.setenv("SSL_CERT_DIR", str(directory))
    paths = ssl.get_default_verify_paths()
    monkeypatch.delenv("SSL_CERT_FILE")
    monkeypatch.delenv("SSL_CERT_DIR")
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: paths)
    monkeypatch.setattr(_openssl, "_CA_FILE_CANDIDATES", [str(bundle)])

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with _openssl._configure_context(ctx):
        pass

    expected = ssl.PEM_cert_to_DER_cert(bundle.read_text(encoding="ascii"))
    assert ctx.get_ca_certs(binary_form=True) == [expected]
