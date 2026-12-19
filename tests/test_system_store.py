import platform
from pathlib import Path

import pytest

import truststore
from truststore import _openssl

requires_openssl = pytest.mark.skipif(
    platform.system() in ("Windows", "Darwin"), reason="Requires the OpenSSL backend"
)


@pytest.mark.parametrize("name", ["SSL_CERT_FILE", "SSL_CERT_DIR"])
def test_explicit_paths_prevent_an_empty_result(
    monkeypatch: pytest.MonkeyPatch, name: str, tmp_path: Path
) -> None:
    monkeypatch.setenv(name, str(tmp_path / "missing"))

    assert not truststore.is_system_store_empty()


@pytest.mark.skipif(
    platform.system() not in ("Windows", "Darwin"),
    reason="Requires native verification",
)
def test_native_verifier_never_reports_an_empty_store() -> None:
    assert not truststore.is_system_store_empty()


@requires_openssl
def test_check_default_and_alternate_sources(tmp_path: Path) -> None:
    directory = tmp_path / "certs"
    bundle = tmp_path / "alternate.pem"
    candidates = [str(tmp_path / "missing.pem"), str(bundle)]

    assert not _openssl._has_ca_source(str(directory), candidates)

    directory.mkdir()
    (directory / "README").touch()
    assert not _openssl._has_ca_source(str(directory), candidates)

    # An empty file can be a deliberately restricted trust policy.
    bundle.touch()
    assert _openssl._has_ca_source(str(directory), candidates)

    bundle.unlink()
    (directory / "0123abcd.0").touch()
    assert _openssl._has_ca_source(str(directory), candidates)


@requires_openssl
def test_wrong_directory_type_is_an_inspection_error(tmp_path: Path) -> None:
    path = tmp_path / "certs"
    path.touch()

    with pytest.raises(NotADirectoryError):
        _openssl._has_ca_source(str(path), [])


@requires_openssl
def test_uninspectable_alternate_is_not_missing(tmp_path: Path) -> None:
    parent = tmp_path / "not-a-directory"
    parent.touch()

    with pytest.raises(NotADirectoryError):
        _openssl._has_ca_source("", [str(parent / "cert.pem")])
