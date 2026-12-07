"""Fixed, value-free toolkit observations for the distribution doctor.

The host runs this source in the selected toolkit with a read-only root and
existing state mounted read-only. It never invokes a tool, creates Runner state,
or repairs a journal. Full authentication uses the installed local HTTPS endpoint;
Map records the ordinary API-key last-used timestamp for that request.
"""

PROBE_SOURCE = r'''
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
from datetime import datetime, timezone

STATE = Path("/home/runner/.vardrmap")
TOOLS = Path("/opt/vardrtools")
GATE = Path("/usr/local/bin/vardrgate")
CA = Path("/trust/root.crt")
REQUIRED_TOOLS = ("httpx", "subfinder", "dnsx", "naabu", "katana", "gau", "ffuf", "dalfox")


def result(status, detail, **extra):
    return {"status": status, "detail": detail, **extra}


def object_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate field")
        value[key] = item
    return value


def regular(path, limit):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or path.is_symlink()
            or info.st_nlink != 1 or info.st_size > limit
            or getattr(info, "st_file_attributes", 0) & 0x400):
        raise ValueError("unsupported file")
    return info


def read_json(path, limit=131072):
    regular(path, limit)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversized file")
    value = json.loads(data, object_pairs_hook=object_pairs)
    if not isinstance(value, dict):
        raise ValueError("unsupported object")
    return value


def tool_inventory(tools=TOOLS, gate=GATE):
    observations = {}
    try:
        receipt = read_json(tools / "tools.lock.json")
        if type(receipt.get("schema_version")) is not int or receipt["schema_version"] != 1:
            raise ValueError("unsupported receipt")
        entries = receipt["tools"]
        if not isinstance(entries, dict):
            raise ValueError("unsupported receipt")
    except (OSError, ValueError, KeyError):
        entries = {}
    for name in REQUIRED_TOOLS:
        try:
            entry = entries[name]
            if not isinstance(entry, dict) or entry.get("binary") != name:
                raise ValueError("unsupported tool receipt")
            digest = entry.get("binary_sha256")
            version = entry.get("version")
            if (not isinstance(digest, str) or re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None
                    or not isinstance(version, str)
                    or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}", version) is None):
                raise ValueError("unsupported identity")
            if name == "gau":
                origin = entry.get("origin")
                if (not isinstance(origin, dict) or origin.get("kind") != "go-module-source"
                        or not origin.get("source_patches")):
                    raise ValueError("unreviewed gau build")
            path = tools / name
            regular(path, 400 * 1024 * 1024)
            if not os.access(path, os.X_OK):
                raise ValueError("tool is not executable")
            actual = hashlib.sha256()
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    actual.update(block)
            if actual.hexdigest() != digest.lower():
                raise ValueError("tool changed")
            observations[name] = result("ok", "Bundled executable matches its install receipt; no tool was run.", version=version)
        except (OSError, ValueError, KeyError, TypeError):
            observations[name] = result("fail", "Required bundled tool is missing, unreadable, nonexecutable, or differs from its receipt.")
    try:
        regular(gate, 400 * 1024 * 1024)
        if not os.access(gate, os.X_OK):
            raise ValueError("Gate is not executable")
        observations["vardrgate"] = result("ok", "Bundled Gate executable is present and executable; no Gate case was run.")
    except (OSError, ValueError):
        observations["vardrgate"] = result("fail", "Required bundled Gate executable is unavailable.")
    return observations


def directory_status(path, *, missing_normal=False):
    try:
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or path.is_symlink()
                or getattr(info, "st_file_attributes", 0) & 0x400
                or info.st_uid != os.geteuid() or info.st_gid != os.getegid()
                or info.st_mode & 0o0700 != 0o0700
                or not os.access(path, os.R_OK | os.X_OK)):
            raise ValueError("unavailable directory")
        return result("ok", "Runner owns the readable directory with owner write permission; no write was attempted.")
    except FileNotFoundError:
        if missing_normal:
            return result("not_applicable", "Not initialized yet; the first explicit Runner workflow creates this directory.")
        return result("fail", "Existing Runner state directory is unavailable.")
    except (OSError, ValueError):
        return result("fail", "Runner state directory has unsupported ownership, permissions, or file type.")


def journal_snapshot(path):
    files = []
    for suffix in ("", "-wal", "-shm", "-journal"):
        try:
            info = regular(Path(str(path) + suffix), 1024 * 1024 * 1024)
        except FileNotFoundError:
            files.append(None)
        else:
            files.append((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
    return tuple(files)


def journal_status(path, *, workspace=False):
    try:
        regular(path, 1024 * 1024 * 1024)
    except FileNotFoundError:
        return result("not_applicable", "No workspace metadata or journal yet; the first explicit Runner workflow initializes them.")
    except (OSError, ValueError):
        return result("fail", "Existing journal is unreadable or has an unsupported file type or size.")
    try:
        # A checkpointed WAL database may have no sidecars. Ordinary mode=ro can
        # need a writable directory to recreate them. Immutable reads are valid
        # only when the database and absence of sidecars stay stable.
        before = journal_snapshot(path)
        database, wal, shm, rollback = before
        if database is None or rollback is not None or (wal is None) != (shm is None):
            return result("unknown", "Journal sidecars are incomplete or awaiting recovery.")
        mode = "?mode=ro&immutable=1" if wal is None else "?mode=ro"
        connection = sqlite3.connect(path.absolute().as_uri() + mode, uri=True, timeout=2)
        try:
            deadline = time.monotonic() + 2
            connection.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")
            if connection.execute("PRAGMA user_version").fetchone()[0] != 1:
                return result("fail", "Existing journal schema is incompatible with the bundled Runner.")
            connection.execute("SELECT 1 FROM runs WHERE 0 AND run_id IS NOT NULL AND phase IS NOT NULL").fetchall()
            if workspace:
                row = connection.execute("SELECT type FROM sqlite_master WHERE name='local_workspaces'").fetchone()
                if row is None:
                    return result("not_applicable", "No local workspace metadata yet; an explicit workspace command initializes it.")
                if row != ("table",):
                    return result("fail", "Existing workspace metadata is not a supported table.")
                columns = connection.execute("PRAGMA table_info(local_workspaces)").fetchall()
                if [(row[1], row[2], row[3], row[5]) for row in columns] != [
                    ("workspace_id", "TEXT", 1, 1), ("name", "TEXT", 1, 0),
                    ("created_at", "TEXT", 1, 0), ("workspace_schema_version", "INTEGER", 1, 0),
                ]:
                    return result("fail", "Existing workspace schema is incompatible with the bundled Runner.")
                if connection.execute("SELECT 1 FROM local_workspaces WHERE workspace_schema_version != 1 LIMIT 1").fetchone():
                    return result("fail", "Existing workspace metadata has an unsupported schema version.")
                return result("ok", "Existing workspace metadata is readable in the Runner journal; no workspace was created or selected.")
        finally:
            connection.close()
            if journal_snapshot(path) != before:
                raise ValueError("journal changed during observation")
        return result("ok", "Existing journal schema and run table are readable; no journal repair or migration was attempted.")
    except (OSError, ValueError, sqlite3.Error):
        return result("unknown", "Existing journal could not be read through the read-only observation mount.")


def state_observations(state=STATE):
    directory = directory_status(state)
    if directory["status"] != "ok":
        unavailable = result("unknown", "Runner state directory could not be inspected.")
        return {"directory": directory, "workspace": unavailable.copy(), "journal": unavailable.copy()}
    runs = directory_status(state / "runs", missing_normal=True)
    if runs["status"] == "fail":
        directory = result("fail", "Existing Runner run directory has unsupported ownership, permissions, or file type.")
    return {
        "directory": directory,
        "workspace": journal_status(state / "runner-journal.sqlite3", workspace=True),
        "journal": journal_status(state / "runner-journal.sqlite3"),
    }


def containment_status(status_path=Path("/proc/self/status")):
    try:
        import pwd
        account = pwd.getpwnam("runner")
        fields = {}
        for line in status_path.read_text(encoding="ascii").splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                fields[key] = value.strip()
        if (account.pw_uid != 10001 or account.pw_gid != 10001
                or os.geteuid() != 10001 or os.getegid() != 10001
                or int(fields["CapEff"], 16) != 0 or fields["NoNewPrivs"] != "1"):
            return result("fail", "Observation process does not have the required Runner identity and reduced privileges.")
        return result("ok", "Runner account and observed UID/GID are 10001, with no effective capabilities and no-new-privileges; job-specific containment is checked at execution.")
    except (OSError, ValueError, KeyError, ImportError):
        return result("unknown", "Observation process privilege state is unavailable.")


def credentials(expected_url, state=STATE):
    # The caller never obtains this return value over stdout. It is used only
    # within this process for a single request to the exact installed endpoint.
    configured_url = os.environ.get("VARDRMAP_URL")
    env_key = os.environ.get("VARDRMAP_API_KEY")
    saved = {}
    if not configured_url or not env_key:
        try:
            saved = read_json(state / "config.json")
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            raise ValueError("unsupported config") from None
    actual_url = configured_url or saved.get("api_url")
    if not isinstance(actual_url, str) or actual_url.rstrip("/") != expected_url:
        raise ValueError("selected endpoint differs")
    if env_key:
        return env_key, "environment"
    # No host keychain is mounted in the fixed observation container. Do not
    # discover keyring plugins: its mutable configuration can name Python code
    # and subprocess backends. A customized store needs separate diagnostics.
    if (os.environ.get("PYTHON_KEYRING_BACKEND")
            or os.path.lexists(state / "python_keyring" / "keyringrc.cfg")):
        raise CredentialStoreUnavailable
    saved_url, saved_key = saved.get("api_url"), saved.get("api_key")
    if isinstance(saved_url, str) and saved_url.rstrip("/") == expected_url and saved_key:
        return saved_key, "config_file"
    return None, None


class CredentialStoreUnavailable(Exception):
    pass


def connection_status(mode, expected_url=None, *, state=STATE, ca=CA, session_factory=None):
    if mode == "mapless":
        return result("not_applicable", "Mapless does not require Map authentication.", credential_source=None)
    match = re.fullmatch(r"https://vardrsec\.localhost:([0-9]{1,5})/backend", expected_url or "")
    if not match or not 1 <= int(match[1]) <= 65535:
        return result("fail", "Installed Runner endpoint is not the supported local HTTPS endpoint.", credential_source=None)
    try:
        key, source = credentials(expected_url, state)
    except CredentialStoreUnavailable:
        return result("unknown", "A custom credential store requires component diagnostics; this observation does not load keyring plugins.", credential_source=None)
    except (OSError, ValueError, TypeError):
        return result("fail", "Runner configuration is invalid or selects another backend.", credential_source=None)
    if not key:
        return result("needs_setup", "No Runner API key is configured for this installation.", credential_source=None)
    if not isinstance(key, str) or re.fullmatch(r"vmap_[A-Za-z0-9_-]{20,128}", key) is None:
        return result("fail", "Configured Runner credential has an unsupported format.", credential_source=source)
    try:
        regular(ca, 65536)
        if session_factory is None:
            import requests
            session_factory = requests.Session
        deadline = time.monotonic() + 20
        with session_factory() as session:
            session.trust_env = False
            with session.get(
                expected_url + "/me", headers={"Authorization": "Bearer " + key, "Accept": "application/json", "Accept-Encoding": "identity"},
                verify=str(ca), timeout=(3, 8), allow_redirects=False, stream=True,
            ) as response:
                if response.status_code in (401, 403):
                    return result("needs_setup", "Configured Runner key was rejected; replace or reconnect it.", credential_source=source)
                if response.status_code != 200:
                    return result("unknown", "Runner authentication could not be verified against the installed API.", credential_source=source)
                if response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                    raise ValueError("unsupported response")
                body = bytearray()
                for chunk in response.iter_content(chunk_size=1024):
                    if len(body) + len(chunk) > 16384 or time.monotonic() > deadline:
                        raise ValueError("response budget")
                    body.extend(chunk)
                payload = json.loads(body, object_pairs_hook=object_pairs)
                if not isinstance(payload, dict) or not isinstance(payload.get("github_id"), str) or not payload["github_id"]:
                    raise ValueError("unsupported identity")
                if payload.get("scope") != "runner":
                    return result("needs_setup", "Configured key is not Runner-scoped; generate a dedicated Runner key.", credential_source=source)
        return result("ok", "Runner-scoped authentication verified against the installed local API.", credential_source=source)
    except Exception:
        # Request/JSON/config exceptions can include credentials, response text,
        # URLs, or paths. None are part of the reporting contract.
        return result("unknown", "Runner authentication could not be verified over local HTTPS.", credential_source=source)


def collect(mode, expected_url=None):
    if mode not in ("full", "mapless"):
        raise ValueError("unsupported mode")
    try:
        version = importlib.metadata.version("vardrrunner")
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}", version) is None:
            version = None
    except importlib.metadata.PackageNotFoundError:
        version = None
    return {
        "schema_version": 1,
        "component": "vardrsec-runtime-probe",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "runner_version": version,
        "tools": tool_inventory(),
        "state": state_observations(),
        "containment": containment_status(),
        "connection": connection_status(mode, expected_url),
    }


if __name__ == "__main__":
    try:
        if len(sys.argv) not in (2, 3):
            raise ValueError("unsupported arguments")
        value = collect(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else None)
    except Exception:
        value = {"schema_version": 1, "component": "vardrsec-runtime-probe", "error": "probe_unavailable"}
    print(json.dumps(value, sort_keys=True))
'''
