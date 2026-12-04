"""Explicit Ubuntu system trust for the public CA verified by the installer."""

import hashlib
import re
import ssl
import stat
import subprocess
from pathlib import Path


CA_DIRECTORY = Path("/usr/local/share/ca-certificates")
SYSTEM_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"


def _system_trusts(der):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=SYSTEM_BUNDLE)
    return der in context.get_ca_certs(binary_form=True)


def _check_directory():
    for path in (*reversed(CA_DIRECTORY.parents), CA_DIRECTORY):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError(f"Unsafe CA directory {path}. Use the manual trust instructions.")


def _has_source(path, der):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or info.st_size > 65536):
        raise ValueError(f"Existing CA source has unsafe ownership, permissions or type: {path}")
    if ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii")) != der:
        raise ValueError(f"Existing CA source has different certificate bytes: {path}")
    return True


def _sudo(*args, **kwargs):
    return subprocess.run(["/usr/bin/sudo", "--", *args], check=True, cwd="/", **kwargs)


def _publish_source(path, der):
    # The trust updater ignores the temporary file (no .crt suffix). A hard
    # link publishes the completed certificate atomically and refuses collisions.
    template = str(CA_DIRECTORY / ".vardrsec-XXXXXXXXXX")
    result = _sudo("/usr/bin/mktemp", "--", template, stdout=subprocess.PIPE, text=True)
    stage = Path(result.stdout.rstrip("\n"))
    if stage.parent != CA_DIRECTORY or not re.fullmatch(r"\.vardrsec-[A-Za-z0-9]{10}", stage.name):
        raise ValueError("Could not identify the temporary certificate file.")
    try:
        pem = ssl.DER_cert_to_PEM_cert(der).encode("ascii")
        _sudo("/usr/bin/install", "-m", "0644", "-T", "--", "/dev/stdin", str(stage), input=pem)
        try:
            _sudo("/usr/bin/ln", "-T", "--", str(stage), str(path))
        except subprocess.CalledProcessError:
            if not _has_source(path, der):
                raise
    finally:
        _sudo("/usr/bin/unlink", "--", str(stage))


def offer_trust(der: bytes) -> bool:
    """Offer to trust the verified DER for this Ubuntu host's system clients."""
    if _system_trusts(der):
        print("This certificate is already trusted by the Ubuntu system CA store.")
        return True

    fingerprint = hashlib.sha256(der).hexdigest()
    path = CA_DIRECTORY / f"vardrsec-{fingerprint}.crt"
    _check_directory()
    present = _has_source(path, der)
    print(f"VardrSec public CA SHA-256: {bytes.fromhex(fingerprint).hex(':').upper()}")
    print("Ubuntu system trust applies to all users and applications using the system CA store. "
          "It can apply to other sites that this certificate authority signs.")
    try:
        answer = input("Trust this VardrSec certificate system-wide using sudo? [y/N] ")
    except EOFError:
        return False
    if answer.strip().lower() not in ("y", "yes"):
        return False

    if not present:
        _publish_source(path, der)
    # A previous run may have installed the source but failed to update the
    # bundle. In that case we finish the update without replacing the source.
    _sudo("/usr/sbin/update-ca-certificates")
    if not _system_trusts(der):
        raise ValueError("Ubuntu's system CA bundle does not contain the verified certificate after the update.")
    print(f"Ubuntu now trusts this VardrSec certificate. Its local CA source is {path}.")
    return True
