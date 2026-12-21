import platform
import ssl
from pathlib import Path

import pytest
import trustme

import truststore
from truststore import _openssl

native = platform.system() in ("Windows", "Darwin")


@pytest.fixture
def runtime_bundle(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Isolate runtime roots from the machine's default paths."""
    if native:
        pytest.skip("Requires the OpenSSL backend")

    # Keep the original locations even when Python filters out missing paths.
    cafile = str(tmp_path / "default.pem")
    capath = str(tmp_path / "certs")
    monkeypatch.setenv("SSL_CERT_FILE", cafile)
    monkeypatch.setenv("SSL_CERT_DIR", capath)
    paths = ssl.get_default_verify_paths()._replace(
        openssl_cafile=cafile, openssl_capath=capath
    )
    monkeypatch.delenv("SSL_CERT_FILE")
    monkeypatch.delenv("SSL_CERT_DIR")
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: paths)
    monkeypatch.setattr(_openssl, "_CA_FILE_CANDIDATES", [])

    bundle = tmp_path / "runtime.pem"

    def load_default_certs(ctx: ssl.SSLContext) -> None:
        ctx.load_verify_locations(cafile=str(bundle))

    monkeypatch.setattr(ssl.SSLContext, "load_default_certs", load_default_certs)
    return bundle


def test_system_store_tracks_runtime_roots(runtime_bundle: Path) -> None:
    assert truststore.is_system_store_empty()

    trustme.CA().cert_pem.write_to_path(runtime_bundle)

    assert not truststore.is_system_store_empty()


@pytest.mark.parametrize("name", ["SSL_CERT_FILE", "SSL_CERT_DIR"])
@pytest.mark.parametrize("value", ["", "missing"])
def test_explicit_paths_prevent_an_empty_result(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str, runtime_bundle: Path
) -> None:
    monkeypatch.setenv(name, str(runtime_bundle) if value else "")

    assert not truststore.is_system_store_empty()


@pytest.mark.skipif(
    not native,
    reason="Requires native verification",
)
def test_native_verifier_never_reports_an_empty_store() -> None:
    assert not truststore.is_system_store_empty()


@pytest.mark.usefixtures("runtime_bundle")
def test_default_directory(tmp_path: Path) -> None:
    directory = tmp_path / "certs"
    directory.mkdir()
    (directory / "README").touch()

    assert truststore.is_system_store_empty()

    # OpenSSL looks up hashed entries only when verifying a certificate.
    (directory / "0123abcd.10").touch()

    assert not truststore.is_system_store_empty()


@pytest.mark.usefixtures("runtime_bundle")
@pytest.mark.parametrize("name", ["default.pem", "alternate.pem"])
def test_empty_bundle_is_a_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    alternate = tmp_path / "alternate.pem"
    monkeypatch.setattr(_openssl, "_CA_FILE_CANDIDATES", [str(alternate)])

    # An empty file can be a deliberately restricted trust policy.
    (tmp_path / name).touch()

    assert not truststore.is_system_store_empty()


@pytest.mark.usefixtures("runtime_bundle")
def test_wrong_directory_type_is_an_inspection_error(tmp_path: Path) -> None:
    (tmp_path / "certs").touch()

    with pytest.raises(NotADirectoryError):
        truststore.is_system_store_empty()


def test_uninspectable_alternate_is_not_missing(
    runtime_bundle: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime_bundle.touch()
    monkeypatch.setattr(
        _openssl, "_CA_FILE_CANDIDATES", [str(runtime_bundle / "cert.pem")]
    )

    with pytest.raises(NotADirectoryError):
        truststore.is_system_store_empty()
