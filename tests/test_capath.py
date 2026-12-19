import platform
from pathlib import Path

import pytest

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
def test_unusable_filename_allows_alternate_bundle(tmp_path: Path, name: str) -> None:
    (tmp_path / name).touch()

    assert not _openssl._capath_contains_certs(str(tmp_path))
