"""Fixed container bootstraps for an explicitly supplied Runner credential.

The host retains the key in its credential provider. Only this bounded stdin
packet crosses into a running container; command arguments and Docker's saved
environment contain no key. The bootstrap never writes a credential file.
"""

import json
import re

from distribution_probe import PROBE_SOURCE


KEY = re.compile(r"vmap_[A-Za-z0-9_-]{20,128}")
DIGEST = re.compile(r"[0-9a-f]{64}")
PACKET_LIMIT = 1024


def packet(key, ca_sha256=None):
    """One newline-delimited record; any following stdin belongs to the command."""
    if key is not None and (type(key) is not str or KEY.fullmatch(key) is None):
        raise ValueError("The Runner credential has an unsupported format.")
    if ca_sha256 is not None and (type(ca_sha256) is not str or DIGEST.fullmatch(ca_sha256) is None):
        raise ValueError("The Runner certificate binding is invalid.")
    value = json.dumps({"key": key, "ca_sha256": ca_sha256}, separators=(",", ":")) + "\n"
    if len(value.encode("ascii")) > PACKET_LIMIT:
        raise ValueError("The Runner credential packet exceeds its limit.")
    return value


APPLY_SOURCE = r'''
import hashlib as _vardr_hashlib
import json as _vardr_json
import os as _vardr_os
from pathlib import Path as _vardr_Path
import re as _vardr_re
import ssl as _vardr_ssl
import stat as _vardr_stat
import sys as _vardr_sys

def _vardr_pairs(pairs):
    value = {}
    for name, item in pairs:
        if name in value:
            raise ValueError("duplicate field")
        value[name] = item
    return value

def _vardr_apply(raw):
    _vardr_os.environ.pop("VARDRMAP_API_KEY", None)
    if type(raw) is str:
        raw = raw.encode("ascii")
    if type(raw) is not bytes or not 0 < len(raw) <= 1024:
        raise ValueError("unsupported credential packet")
    value = _vardr_json.loads(raw.decode("ascii"), object_pairs_hook=_vardr_pairs)
    if type(value) is not dict or set(value) != {"key", "ca_sha256"}:
        raise ValueError("unsupported credential packet")
    key, digest = value["key"], value["ca_sha256"]
    if key is not None and (type(key) is not str or _vardr_re.fullmatch(r"vmap_[A-Za-z0-9_-]{20,128}", key) is None):
        raise ValueError("unsupported credential")
    if digest is not None:
        if type(digest) is not str or _vardr_re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError("unsupported certificate binding")
        path = _vardr_Path("/trust/root.crt")
        before = path.lstat()
        if (not _vardr_stat.S_ISREG(before.st_mode) or path.is_symlink()
                or before.st_nlink != 1 or not 0 < before.st_size <= 65536):
            raise ValueError("unsupported certificate file")
        descriptor = _vardr_os.open(path, _vardr_os.O_RDONLY | getattr(_vardr_os, "O_NOFOLLOW", 0)
                                    | getattr(_vardr_os, "O_NONBLOCK", 0))
        with _vardr_os.fdopen(descriptor, "rb") as stream:
            opened = _vardr_os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise ValueError("certificate changed")
            pem = stream.read(65537).decode("ascii")
        if (len(pem) > 65536 or pem.count("-----BEGIN CERTIFICATE-----") != 1
                or pem.count("-----END CERTIFICATE-----") != 1):
            raise ValueError("unsupported certificate content")
        der = _vardr_ssl.PEM_cert_to_DER_cert(pem)
        if _vardr_hashlib.sha256(der).hexdigest() != digest:
            raise ValueError("certificate binding changed")
    if key is not None:
        _vardr_os.environ["VARDRMAP_API_KEY"] = key

try:
    _vardr_apply(_connection_packet)
except Exception:
    _vardr_os.environ.pop("VARDRMAP_API_KEY", None)
    print("Runner credential injection refused.", file=_vardr_sys.stderr)
    raise SystemExit(2) from None
finally:
    _connection_packet = None
'''


INJECT_SOURCE = r'''
import os as _vardr_os
import sys as _vardr_sys

def _vardr_read_packet():
    # os.read avoids the buffered read-ahead that would consume command stdin.
    _vardr_os.environ.pop("VARDRMAP_API_KEY", None)
    raw = bytearray()
    while len(raw) < 1024:
        piece = _vardr_os.read(0, 1)
        if piece == b"\n":
            return bytes(raw)
        if not piece:
            raise ValueError("incomplete credential packet")
        raw.extend(piece)
    raise ValueError("oversized credential packet")

try:
    _connection_packet = _vardr_read_packet()
except Exception:
    print("Runner credential injection refused.", file=_vardr_sys.stderr)
    raise SystemExit(2) from None
''' + APPLY_SOURCE


# Execute the reviewed probe definitions without its command-line entry point.
# The explicit connect operation is the only source here that creates identity
# or sends a heartbeat; the ordinary diagnostic still uses PROBE_SOURCE alone.
CONNECT_SOURCE = INJECT_SOURCE + "\n_vardr_probe = {'__name__': 'vardrsec_connection_probe'}\nexec(" + repr(PROBE_SOURCE) + ", _vardr_probe)\n" + r'''
import contextlib
import logging
import time
import uuid

def _vardr_connect():
    if len(_vardr_sys.argv) != 2 or not _vardr_os.environ.get("VARDRMAP_API_KEY"):
        return {"status": "fail", "heartbeat": False, "runner_id": None}
    expected = _vardr_sys.argv[1]
    _vardr_os.environ["VARDRMAP_URL"] = expected
    observed = _vardr_probe["connection_status"]("full", expected)
    if observed["status"] != "ok":
        return {"status": observed["status"], "heartbeat": False, "runner_id": None}
    from vardrrunner import api, compatibility, identity
    from vardrrunner.commands import heartbeat
    # Reuse Runner's identity, inventory and compatibility report while keeping
    # its one explicit HTTP operation on the same bounded, pinned transport.
    class _ConnectClient(api.VardrMapClient):
        def __init__(self, url, key):
            if url != expected or key != _vardr_os.environ["VARDRMAP_API_KEY"]:
                raise ValueError("unexpected connection")
            super().__init__(url, key, retries=0)
            self.session.trust_env = False
            self.session.verify = "/trust/root.crt"

        def send_heartbeat(self, payload):
            body = _vardr_json.dumps(payload, allow_nan=False).encode("utf-8")
            if len(body) > 65536:
                raise ValueError("heartbeat exceeds limit")
            deadline = time.monotonic() + 20
            with self.session.post(expected + "/runner/heartbeat", data=body,
                    headers={"Content-Type": "application/json", "Accept": "application/json", "Accept-Encoding": "identity"},
                    timeout=(3, 8), allow_redirects=False, stream=True) as response:
                if (response.status_code != 200
                        or response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json"
                        or response.headers.get("Content-Encoding", "identity").lower() != "identity"):
                    raise ValueError("heartbeat response unavailable")
                raw = bytearray()
                for chunk in response.iter_content(chunk_size=1024):
                    if len(raw) + len(chunk) > 16384 or time.monotonic() > deadline:
                        raise ValueError("heartbeat response exceeds limit")
                    raw.extend(chunk)
                result = _vardr_json.loads(raw, object_pairs_hook=_vardr_pairs)
                if type(result) is not dict:
                    raise ValueError("unsupported heartbeat response")
                return result

    directory = _vardr_probe["STATE"]
    info = directory.lstat()
    if (not directory.is_dir() or directory.is_symlink() or info.st_uid != 10001
            or info.st_gid != 10001 or _vardr_stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("Runner state unavailable")
    configuration = directory / "config.json"
    if _vardr_os.path.lexists(configuration):
        saved = _vardr_probe["read_json"](configuration)
        saved_url = saved.get("api_url")
        if (saved.get("api_key") or saved_url and
                (type(saved_url) is not str or saved_url.rstrip("/") != expected)):
            return {"status": "needs_setup", "heartbeat": False, "runner_id": None,
                    "reason": "legacy_credentials"}
    path = identity.identity_file()
    current = identity.read_existing(path) if _vardr_os.path.lexists(path) else identity.load_or_create()
    runner_id = str(uuid.UUID(current.runner_id))
    if runner_id != current.runner_id:
        raise ValueError("Runner identity unavailable")
    original = api.VardrMapClient
    try:
        api.VardrMapClient = _ConnectClient
        report = heartbeat.send_heartbeat(quiet=True)
    finally:
        api.VardrMapClient = original
    if report is None:
        return {"status": "unknown", "heartbeat": False, "runner_id": runner_id}
    if report.level is compatibility.CompatibilityLevel.BLOCK:
        return {"status": "needs_setup", "heartbeat": True, "runner_id": runner_id}
    return {"status": "ok", "heartbeat": True, "runner_id": runner_id}

logging.disable(logging.CRITICAL)
try:
    with open(_vardr_os.devnull, "w") as quiet, contextlib.redirect_stdout(quiet), contextlib.redirect_stderr(quiet):
        _vardr_result = _vardr_connect()
except Exception:
    _vardr_result = {"status": "unknown", "heartbeat": False, "runner_id": None}
_vardr_result.update(schema_version=1, component="vardrsec-connect")
print(_vardr_json.dumps(_vardr_result, sort_keys=True))
'''
