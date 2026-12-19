import contextlib
import os
import re
import ssl
import typing

# candidates based on https://github.com/tiran/certifi-system-store by Christian Heimes
_CA_FILE_CANDIDATES = [
    # Alpine, Arch, Fedora 34-43, OpenWRT, RHEL 9-10, BSD
    "/etc/ssl/cert.pem",
    # Fedora 44+, RHEL 11+
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    # Fedora <= 34, RHEL <= 9, CentOS <= 9
    "/etc/pki/tls/cert.pem",
    # Debian, Ubuntu (requires ca-certificates)
    "/etc/ssl/certs/ca-certificates.crt",
    # SUSE
    "/etc/ssl/ca-bundle.pem",
    # Android stores its system CA certificates as one PEM file per certificate.
    # Since Android 14 the store lives in the (updatable) Conscrypt APEX module;
    "/apex/com.android.conscrypt/cacerts",
    "/system/etc/security/cacerts",
]

_HASHED_CERT_FILENAME_RE = re.compile(r"^[0-9a-fA-F]{8}\.[0-9]$")


@contextlib.contextmanager
def _configure_context(ctx: ssl.SSLContext) -> typing.Iterator[None]:
    defaults = ssl.get_default_verify_paths()

    # Python filters out missing paths and treats a directory list as one
    # path. Let OpenSSL interpret either override, even an empty value.
    if (
        defaults.openssl_cafile_env in os.environ
        or defaults.openssl_capath_env in os.environ
        or defaults.cafile
    ):
        ctx.set_default_verify_paths()
    elif defaults.capath and _capath_contains_certs(defaults.capath):
        # PyPy tries to open the missing default file before the directory.
        try:
            ctx.set_default_verify_paths()
        except FileNotFoundError:
            ctx.load_verify_locations(capath=defaults.capath)
    else:
        _load_alternate_certs(ctx, _CA_FILE_CANDIDATES)

    yield


def _load_alternate_certs(
    ctx: ssl.SSLContext, candidates: typing.Iterable[str]
) -> None:
    """Try known system locations in order, then the runtime's default store."""
    for path in candidates:
        if os.path.isdir(path):
            cadata = load_cadir_to_cadata(path)
            if cadata:
                ctx.load_verify_locations(cadata=cadata)
                return
        elif os.path.isfile(path):
            ctx.load_verify_locations(cafile=path)
            return

    # GraalPy can load roots without CA paths. PyPy can instead report
    # that the default file is missing, leaving caller-provided roots intact.
    with contextlib.suppress(FileNotFoundError):
        ctx.load_default_certs()


def load_cadir_to_cadata(cadir: str) -> str | None:
    """Load the CA certificates in a directory by constructing a single PEM
    string.

    Returns None if no certificates could be found.
    """
    pems = []
    for name in os.listdir(cadir):
        if _HASHED_CERT_FILENAME_RE.match(name):
            try:
                with open(os.path.join(cadir, name), encoding="ascii") as f:
                    pems.append(f.read())
            except (OSError, UnicodeDecodeError):
                pass
    if pems:
        return "\n".join(pems)
    return None


def _capath_contains_certs(capath: str) -> bool:
    """Check whether capath exists and contains certs in the expected format."""
    if not os.path.isdir(capath):
        return False
    return any(_HASHED_CERT_FILENAME_RE.match(name) for name in os.listdir(capath))


def _verify_peercerts_impl(
    ssl_context: ssl.SSLContext,
    cert_chain: list[bytes],
    server_hostname: str | None = None,
) -> None:
    # This is a no-op because we've enabled SSLContext's built-in
    # verification via verify_mode=CERT_REQUIRED, and don't need to repeat it.
    pass
