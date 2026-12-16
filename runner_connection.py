"""Explicit Full onboarding with credentials held by the current host user.

The checkout holds only a provider reference and installation identity. A key is
sent through a pipe to a fixed Runner bootstrap after current local TLS and
Docker identities have been verified; it is never written into Runner state.
"""

import getpass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import sys
import tempfile
import uuid
import warnings

from credential_store import StoreError, get_store
from distribution_version import _object, _read
from installation_mode import compose_files, read_mode


CONNECTION_FILE = ".runner-connection.json"
PROVIDERS = {"windows-credential-manager", "linux-secret-service"}
BINDING_FIELDS = {"root", "project", "backend", "ca_sha256"}


class ConnectionError(ValueError):
    def __init__(self, message, status="needs_setup", *, reason=None):
        super().__init__(message)
        self.status = status
        self.reason = reason


def _binding_valid(value):
    return (type(value) is dict and set(value) == BINDING_FIELDS
            and type(value["root"]) is str and Path(value["root"]).is_absolute()
            and type(value["project"]) is str
            and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", value["project"]) is not None
            and type(value["backend"]) is str
            and re.fullmatch(r"https://vardrsec\.localhost:([0-9]{1,5})/backend", value["backend"]) is not None
            and 1 <= int(value["backend"].split(":")[2].split("/")[0]) <= 65535
            and type(value["ca_sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", value["ca_sha256"]) is not None)


def inspect_connection(root):
    """Read only nonsecret metadata; safe for status and uninstall previews."""
    from uninstall import installed_project

    root = Path(root).resolve()
    path = root / CONNECTION_FILE
    if not os.path.lexists(path):
        return None
    try:
        info = path.lstat()
        if os.name != "nt" and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077):
            raise ValueError
        value = json.loads(_read(path, limit=16384), object_pairs_hook=_object)
        fields = {"schema_version", "provider", "reference", "binding"}
        if type(value) is dict and value.get("schema_version") == 2:
            fields.update({"owner", "key_id", "stage"})
            if "replacement" in value:
                fields.add("replacement")
                slot = value["replacement"]
                if (type(slot) is not dict or set(slot) != {"operation", "key_id", "reference"}
                        or any(str(uuid.UUID(slot[name])) != slot[name] for name in ("operation", "key_id"))
                        or not re.fullmatch(r"[0-9a-f]{32}", slot["reference"])
                        or slot["key_id"] == value["key_id"] or slot["reference"] == value["reference"]
                        or slot["operation"] not in (slot["key_id"], value["key_id"])
                        or value["stage"] != "active"):
                    raise ValueError
            if "predecessor" in value:
                fields.add("predecessor")
                if str(uuid.UUID(value["predecessor"])) != value["predecessor"]:
                    raise ValueError
            if (not re.fullmatch(r"local:[a-zA-Z0-9-]{1,64}", value["owner"])
                    or str(uuid.UUID(value["key_id"])) != value["key_id"]
                    or value["stage"] not in {"pending", "active"}):
                raise ValueError
        if (type(value) is not dict or set(value) != fields
                or type(value["schema_version"]) is not int or value["schema_version"] not in (1, 2)
                or value["provider"] not in PROVIDERS
                or type(value["reference"]) is not str
                or re.fullmatch(r"[0-9a-f]{32}", value["reference"]) is None
                or not _binding_valid(value["binding"])
                or value["binding"]["root"] != str(root)
                or value["binding"]["project"] != installed_project(root)
                or read_mode(root) != "full"):
            raise ValueError
        return value
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise ConnectionError("The saved Runner connection does not belong to this checkout/project or its metadata is unsafe. Preserve it and reconnect from the original installation.", "fail") from None


def binding_for_observer(observer):
    if observer.mode != "full" or observer.ca is None or observer.port is None:
        raise ConnectionError("Verify this Full installation and its local HTTPS identity before using its Runner connection.")
    value = {"root": str(Path(observer.root).resolve()), "project": observer.project,
             "backend": f"https://vardrsec.localhost:{observer.port}/backend",
             "ca_sha256": hashlib.sha256(observer.ca).hexdigest()}
    if (not _binding_valid(value)
            or observer.model["services"]["runner"].get("environment", {}).get("VARDRMAP_URL") != value["backend"]):
        raise ConnectionError("The Runner endpoint differs from this verified installation.", "fail")
    return value


def _stored_key(record, store):
    try:
        raw = store.read(record["reference"])
        if raw is None:
            raise ConnectionError("This user's protected Runner key is missing. Review the connection in Settings.", reason="storage")
        value = json.loads(raw, object_pairs_hook=_object)
        contact = record["schema_version"] == 2
        if (type(value) is not dict or set(value) != ({"binding", "key", "key_id", "owner"} if contact else {"binding", "key"})
                or value["binding"] != record["binding"]
                or (contact and (value["key_id"] != record["key_id"] or value["owner"] != record["owner"]))
                or type(value["key"]) is not str
                or re.fullmatch(r"vmct_[A-Za-z0-9_-]{43}" if contact else r"vmap_[A-Za-z0-9_-]{20,128}", value["key"]) is None):
            raise ConnectionError("The protected Runner credential does not match its installation binding.", "fail")
        return value["key"]
    except StoreError as error:
        raise ConnectionError(str(error), "needs_setup", reason="storage") from None
    except (TypeError, ValueError) as error:
        if isinstance(error, ConnectionError):
            raise
        raise ConnectionError("The protected Runner credential is invalid; reconnect using the owning host account.", "fail") from None


def _save_and_read_back(store, reference, value):
    store.write(reference, value)
    if store.read(reference) != value:
        raise ConnectionError("Protected credential readback failed. The previous connection was kept.")


def key_for_observer(observer):
    """Resolve a saved key only after the caller verified current local HTTPS."""
    record = inspect_connection(observer.root)
    if record is None:
        return None
    if record["schema_version"] == 2:
        raise ConnectionError("This installation has contact-only access. Execution requires separate owner authorization.")
    if os.path.lexists(Path(observer.root) / ".managed-worker.json"):
        raise ConnectionError("This installation has managed-worker enrollment. Use its existing custody flow; disconnect the ordinary saved connection before configuring a worker.")
    if record["binding"] != binding_for_observer(observer):
        raise ConnectionError("The installation endpoint or CA changed. No saved key was sent. Verify the installation, then run vardrsec connect --replace.")
    configured = observer.model["services"]["runner"].get("environment", {}).get("VARDRMAP_API_KEY")
    if configured:
        raise ConnectionError("A session or .env Runner key conflicts with the saved connection. Clear VARDRMAP_API_KEY before using the protected connection.")
    try:
        return _stored_key(record, get_store(record["provider"]))
    except StoreError as error:
        raise ConnectionError(str(error)) from None


def _network(observer):
    name = observer.project + "_runner"
    result = observer.json_call(*observer.docker, "network", "inspect", name)
    info = result[0] if type(result) is list and len(result) == 1 else {}
    labels = info.get("Labels") or {}
    membership = observer.containers["proxy"].get("NetworkSettings", {}).get("Networks", {}).get(name, {})
    if (observer.model.get("networks", {}).get("runner", {}).get("name") != name
            or info.get("Name") != name or info.get("Driver") != "bridge"
            or labels.get("com.docker.compose.project") != observer.project
            or labels.get("com.docker.compose.network") != "runner"
            or info.get("Id") != membership.get("NetworkID")
            or "vardrsec.localhost" not in (membership.get("Aliases") or [])):
        raise ConnectionError("The Runner network does not belong to the verified local proxy.", "fail")


def observe(root, *, expected_contact=None):
    from distribution_health import Observer, ObservationError

    root = Path(root).resolve()
    if read_mode(root) != "full":
        raise ConnectionError("Mapless needs no Map connection. Use vardrrunner after distribution diagnostics.")
    if os.path.lexists(root / ".managed-worker.json"):
        if (not expected_contact or expected_contact["schema_version"] != 2
                or expected_contact != inspect_connection(root)):
            raise ConnectionError("Managed-worker enrollment uses separate credential custody. Ordinary connect does not replace or start that worker.")
    if os.path.lexists(root / ".update-state.json"):
        raise ConnectionError("Finish or cancel the pending update before changing the Runner connection.")
    observer = Observer(root)
    try:
        if not observer.installation():
            raise ConnectionError("Complete the Full installation before connecting Runner.")
        observer.engine_and_model()
        observer.image_inventory()
        observer.service_inventory()
        observer.local_https()
        if (set(observer.observed_images) != set(observer.images)
                or any(item["status"] == "fail" for item in observer.checks)
                or not any(item["name"] == "API and database" and item["status"] == "ok" for item in observer.checks)):
            raise ConnectionError("The installed services or API are not ready. Run vardrsec doctor and resolve the reported installation checks.")
        binding_for_observer(observer)
        _network(observer)
        if "," in str(root / "trust"):
            raise ConnectionError("The Runner trust mount requires an installation path without commas.")
        return observer
    except ConnectionError:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError, ObservationError):
        raise ConnectionError("Could not verify this installation's images, project, network and local HTTPS. Run vardrsec doctor; no saved key was sent.", "unknown") from None


def _environment():
    environment = {name: value for name, value in os.environ.items()
                   if not name.upper().startswith("COMPOSE_") and name.upper() != "VARDRMAP_API_KEY"}
    # Override a legacy .env value without placing any credential in Compose.
    environment["VARDRMAP_API_KEY"] = ""
    environment.update(COMPOSE_REMOVE_ORPHANS="0", COMPOSE_IGNORE_ORPHANS="1")
    return environment


def setup_runner_status(observer, session):
    """Prepare the frozen Runner offline and verify Map's persisted report as its owner."""
    from distribution_health import ObservationError, fresh
    from distribution_probe import PROBE_SOURCE
    from worker_host import HostRefused

    name = "vardrsec-runner-setup-" + uuid.uuid4().hex
    try:
        record = inspect_connection(observer.root)
        if not active_desktop_contact(record) or session.owner_id() != record["owner"]:
            raise ConnectionError("Sign in as this installation's owner to finish bundled Runner setup.")
        binding = _identity(record)["binding"]
        volume = observer.project + "_runner-state"
        if (binding_for_observer(observer) != record["binding"]
                or observer.model.get("volumes", {}).get("runner-state", {}).get("name") != volume
                or "runner" not in observer.observed_images):
            raise ConnectionError("The installed Runner image or its state volume mapping could not be verified.")
        if not observer.state_volume:
            existing = observer.call(*observer.docker, "volume", "ls", "--format", "{{.Name}}",
                                     "--filter", "name=^" + volume + "$").stdout.splitlines()
            if existing:
                raise ConnectionError("The existing Runner volume could not be verified. Setup preserved it.")
            # Compose initializes the volume from the frozen image with the
            # Runner UID and mode. Leave its service stopped.
            flags = [arg for path in compose_files(observer.root) for arg in ("-f", str(path))]
            observer.call(*observer.docker, "compose", *flags, "-p", observer.project,
                          "--profile", "tools", "create", "--no-build", "--no-recreate", "--pull", "never", "runner",
                          timeout=60, env=_environment())
        observer.runner_state_volume()
        if observer.state_volume != volume:
            raise ConnectionError("The Runner state volume could not be verified.")
        try:
            observation = observer.json_call(
                *observer.docker, "run", "--rm", "--name", name, "--pull", "never",
                "--network", "none", "--read-only", "--user", "10001:10001",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "--pids-limit", "64", "--memory", "256m", "--cpus", "1",
                "--log-driver", "none",
                "--mount", f"type=volume,source={volume},target=/home/runner/.vardrmap,readonly,volume-nocopy",
                "--entrypoint", "python", observer.images["runner"], "-I", "-B", "-c",
                PROBE_SOURCE, "mapless", timeout=60, env=_environment(),
            )
        finally:
            try:
                observer.call(*observer.docker, "rm", "-f", name, check=False, timeout=5)
            except ObservationError:
                pass  # The fixed probe is finite and cannot reach a network.
        version = observation["runner_version"]
        if (observation["component"] != "vardrsec-runtime-probe" or observation["schema_version"] != 1
                or not fresh(observation["observed_at"])
                or observation["containment"]["status"] != "ok"
                or observation["state"]["directory"]["status"] != "ok"
                or any(observation["state"][item]["status"] not in {"ok", "not_applicable"}
                       for item in ("journal", "workspace"))
                or not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,49}", version)):
            raise ValueError
        samples = observation["tools"]
        if set(samples) != {"httpx", "subfinder", "dnsx", "naabu", "katana", "gau", "ffuf", "dalfox", "vardrgate"}:
            raise ValueError
        tools = {}
        for tool, sample in samples.items():
            if sample["status"] != "ok":
                raise ValueError
            tools[tool] = {"ok": True}
            if "version" in sample:
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}", sample["version"]):
                    raise ValueError
                tools[tool]["version"] = sample["version"]
        session.verify_runner_report({"hostname": "vardrsec-" + binding[:24],
                                      "version": version, "os": "linux", "tools": tools})
    except (ObservationError, HostRefused, OSError, ValueError, KeyError, TypeError) as error:
        if isinstance(error, ConnectionError):
            raise
        raise ConnectionError(
            "Setup could not verify the bundled Runner's status report. "
            "Run vardrsec finish-setup again after checking vardrsec doctor. Existing state was kept.",
            "unknown",
        ) from None


def verify_and_report(observer, key):
    """Explicitly authenticate and heartbeat using the installed Runner identity."""
    from connection_runtime import CONNECT_SOURCE, packet

    if observer.model["services"]["runner"].get("environment", {}).get("VARDRMAP_API_KEY"):
        raise ConnectionError("Clear VARDRMAP_API_KEY from this shell or .env before connecting with protected host storage.")
    if not observer.state_volume:
        # The observer intentionally does not create missing state. This explicit
        # onboarding operation may let Compose create it, but cannot adopt an
        # existing unverified volume with the same name.
        volume = observer.project + "_runner-state"
        found = observer.call(*observer.docker, "volume", "ls", "--format", "{{.Name}}",
                              "--filter", "name=^" + volume + "$").stdout.splitlines()
        if found:
            raise ConnectionError("An existing Runner volume could not be verified. Preserve it; connection setup will not adopt or replace it.", "fail")
    name = "vardrsec-connect-" + uuid.uuid4().hex
    flags = [arg for path in compose_files(observer.root) for arg in ("-f", str(path))]
    command = [*observer.docker, "compose", *flags, "-p", observer.project, "run", "--rm",
               "--name", name, "--no-deps", "--pull", "never", "-T", "--entrypoint", "python",
               "runner", "-I", "-B", "-c", CONNECT_SOURCE, binding_for_observer(observer)["backend"]]
    try:
        result = subprocess.run(command, cwd=observer.root, env=_environment(),
                                input=packet(key, hashlib.sha256(observer.ca).hexdigest()),
                                text=True, encoding="utf-8", capture_output=True, timeout=60, check=False)
        if result.returncode or len(result.stdout) > 16384:
            raise ConnectionError("Runner connection verification could not complete. The previous saved key was kept.", "unknown")
        value = json.loads(result.stdout, object_pairs_hook=_object)
        if (type(value) is not dict or type(value.get("schema_version")) is not int or value["schema_version"] != 1
                or value.get("component") != "vardrsec-connect"
                or set(value) not in ({"schema_version", "component", "status", "heartbeat", "runner_id"},
                                     {"schema_version", "component", "status", "heartbeat", "runner_id", "reason"})):
            raise ValueError
        if value.get("reason") == "legacy_credentials":
            raise ConnectionError("Runner state already contains a legacy credential or another backend. Use its existing setup to remove that credential before adopting protected host storage; its state was kept.")
        if value.get("status") == "needs_setup":
            raise ConnectionError("The key was rejected, is not Runner-scoped, or the installed components require setup. Generate a Runner key for this installation and review vardrsec doctor. The previous saved key was kept.")
        if value.get("status") != "ok" or value.get("heartbeat") is not True:
            raise ConnectionError("Runner authentication or its contact report could not be confirmed. Check local services and TLS, then retry; the previous saved key was kept.", "unknown")
        if str(uuid.UUID(value["runner_id"])) != value["runner_id"]:
            raise ValueError
        return value
    except ConnectionError:
        raise
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise ConnectionError("Runner connection verification did not complete safely. No replacement key was saved.", "unknown") from None
    finally:
        try:
            observer.call(*observer.docker, "rm", "-f", name, check=False, timeout=5)
        except Exception:
            pass  # The fixed bootstrap is finite; never select another container.


def _publish(root, record, previous):
    """Publish nonsecret metadata atomically; never replace an unexpected record."""
    path = Path(root) / CONNECTION_FILE
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        if inspect_connection(root) != previous:
            raise ConnectionError("The saved connection changed during setup; retry without overwriting it.")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(record, stream, separators=(",", ":"), sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def contact_client(observer):
    from worker_host import HostClient

    binding = binding_for_observer(observer)
    path = Path(observer.root) / "trust/root.crt"
    pem = _read(path, limit=65536)
    client = HostClient(f"https://localhost:{observer.port}/backend", path)
    if (client.ca_sha256 != hashlib.sha256(pem).hexdigest()
            or hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))).hexdigest() != binding["ca_sha256"]):
        raise ConnectionError("The local certificate changed. Verify the installation before continuing.", "fail")
    return client


def _identity(record):
    return {"scope": "contact", "owner": record["owner"], "id": record["key_id"],
            "binding": _binding_digest(record["binding"])}


def _binding_digest(binding):
    return hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def require_active_owned_contact(session, record):
    if session.owner_id() != record["owner"]:
        raise ConnectionError("Sign in as the owner of this installation.")
    expected = {**_identity(record), "revoked": False}
    if record["stage"] != "active" or session.owned_contact(expected["binding"]) != expected:
        raise ConnectionError("The installation contact must be active. Check Settings.")


def active_desktop_contact(record):
    return bool(record and record["schema_version"] == 2 and record["stage"] == "active"
                and "replacement" not in record)


def check_contact(observer, record, *, report=False, desktop_link=False):
    from worker_host import HostRefused

    if binding_for_observer(observer) != record["binding"]:
        raise ConnectionError("The contact credential belongs to a different installation.", "fail")
    client = contact_client(observer)
    try:
        key = _stored_key(record, get_store(record["provider"]))
        options = {}
        if (desktop_link and report and active_desktop_contact(record)
                and inspect_connection(observer.root) == record):
            options["desktop_link"] = True
            if (Path(observer.root) / ".managed-worker.json").is_file():
                from diagnostic_handoff import available
                if available(observer.root, record, client):
                    options["local_diagnostic"] = True
        reply = client.installation_contact(key, report=report, identity=_identity(record), **options)
    except StoreError as error:
        raise ConnectionError(str(error), reason="storage") from None
    except HostRefused as error:
        status = (error.registration_failure or {}).get("http_status")
        if status == 410:
            raise ConnectionError("Map has revoked this installation contact. Reconnect as its owner.", reason="revoked") from None
        if status in (401, 403):
            if record.get("replacement", {}).get("operation") == record["key_id"]:
                previous = _other(record)
                previous.pop("replacement")
                return check_contact(observer, previous, report=report)
            raise ConnectionError("Installation contact was rejected or revoked. Owner reconnection is required.", reason="rejected") from None
        raise ConnectionError("Installation contact could not be verified over local HTTPS.", "unknown") from None
    if reply != _identity(record):
        raise ConnectionError("Map returned a different installation or owner for this credential.", "fail")


def enroll_contact(observer, store, session, *, reconnect=False):
    from worker_host import HostRefused
    from uninstall import installed_project

    root, binding = observer.root, binding_for_observer(observer)
    if installed_project(root) != binding["project"]:
        raise ConnectionError("The local installation project could not be verified.")
    owner = session.owner_id()
    record = inspect_connection(root)
    if record and (record["schema_version"] != 2 or record["binding"] != binding or record["owner"] != owner
                   or record["provider"] != store.name):
        raise ConnectionError("Existing connection belongs to a different owner, binding or enrollment type.")
    if record and record.get("replacement") and not reconnect:
        raise ConnectionError("Resume the contact operation in Settings before changing this credential.")
    predecessor = None
    pending_predecessor = record.get("predecessor") if record and record["stage"] == "pending" else None
    registered = False
    if reconnect or pending_predecessor:
        digest = _binding_digest(binding)
        previous = session.owned_contact(digest)
        registered = bool(record and record["stage"] == "pending"
                          and previous == {**_identity(record), "revoked": False})
        if not registered:
            if not reconnect:
                raise ConnectionError("Manual reconnection is pending. Review Settings and run finish-setup --reconnect.")
            retained = (record["key_id"], record.get("replacement", {}).get("key_id"), pending_predecessor) if record else ()
            if (previous.get("owner") != owner or previous.get("scope") != "contact"
                    or previous.get("binding") != digest or previous.get("revoked") is not True
                    or str(uuid.UUID(previous["id"])) != previous["id"]
                    or (record and previous["id"] not in retained)):
                raise ConnectionError("Reconnection requires the exact revoked contact key. Review this installation in Settings.")
            predecessor = previous["id"]
            if record:
                disconnect(root, quiet=True)
                record = None
    if record is None:
        record = {"schema_version": 2, "reference": uuid.uuid4().hex, "binding": binding,
                  "provider": store.name, "owner": owner, "key_id": str(uuid.uuid4()), "stage": "pending"}
        if predecessor:
            record["predecessor"] = predecessor
        if store.read(record["reference"]) is not None:
            raise ConnectionError("The proposed protected reference is already occupied.")
        _publish(root, record, None)
    if record["stage"] == "pending" and not registered:
        # Persist the candidate before registering its verifier. A lost response
        # can replay only this ID and verifier. Map retains revoked bindings.
        if store.read(record["reference"]) is None:
            candidate = {"binding": binding, "owner": owner, "key_id": record["key_id"],
                         "key": "vmct_" + secrets.token_urlsafe(32)}
            payload = json.dumps(candidate, separators=(",", ":"))
            _save_and_read_back(store, record["reference"], payload)
        key = _stored_key(record, store)
        identity = _identity(record)
        try:
            received = session.register_contact(record["key_id"], identity["binding"],
                                               hashlib.sha256(key.encode("ascii")).hexdigest(), record.get("predecessor"))
        except HostRefused as error:
            if (error.registration_failure or {}).get("http_status") == 409:
                raise ConnectionError("Map has a conflicting or revoked installation binding. Check its key in Settings.") from None
            raise ConnectionError("Registration is unconfirmed. Resume finish-setup with the same owner.", "unknown") from None
        if received != identity:
            raise ConnectionError("Map did not confirm the bound contact credential.", "fail")
    current = observe(root, expected_contact=record)
    if record["stage"] == "pending":
        check_contact(current, record)
        _publish(root, {**record, "stage": "active"}, record)
    check_contact(current, record, report=True)


def connect(root, *, replace=False):
    root = Path(root).resolve()
    observer = observe(root)
    old = inspect_connection(root)
    if old and old.get("replacement") and replace:
        raise ConnectionError("Finish or revoke the contact operation in Settings before manual replacement.")
    if old and old["schema_version"] == 2 and not replace:
        if old["stage"] != "active":
            raise ConnectionError("Installation contact setup is pending. Resume finish-setup.")
        check_contact(observer, old)
        print("Installation contact verified. Execution requires separate authorization.")
        return
    if old is not None and not replace:
        verify_and_report(observer, key_for_observer(observer))
        print("Runner is already connected. Run vardrsec doctor for current readiness, then continue in VardrMap.")
        print("To rotate its key, generate a new Runner key and run vardrsec connect --replace.")
        return
    try:
        store = get_store(old["provider"] if old else None)
        if old:
            # A missing record can be repaired, but an existing mismatched
            # protected value must never be deleted on someone else's behalf.
            if store.read(old["reference"]) is not None:
                _stored_key(old, store)
    except StoreError as error:
        raise ConnectionError(str(error)) from None
    if not (sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()):
        raise ConnectionError("Run vardrsec connect in a private interactive terminal. Automation can use the documented session-only environment route; no key is accepted in command arguments.")
    print("In VardrMap, open Settings > Connect Runner > Generate Runner Key.")
    print("Paste the key at the hidden prompt. Account passwords and target credentials are separate.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            key = getpass.getpass("Runner API key: ").strip()
    except (EOFError, getpass.GetPassWarning):
        raise ConnectionError("A hidden terminal prompt is unavailable; no key was saved.") from None
    if not re.fullmatch(r"vmap_[A-Za-z0-9_-]{20,128}", key):
        raise ConnectionError("That is not a supported Runner key. Generate a Runner key in this installation's Settings.")
    print("Verifying this installation and Runner authentication...", flush=True)
    verify_and_report(observer, key)
    # Re-observe the public identity after the network operation and before
    # committing; a changed CA/project cannot inherit the verified key.
    current = observe(root)
    binding = binding_for_observer(observer)
    if binding_for_observer(current) != binding:
        raise ConnectionError("The installation identity changed during connection. No replacement key was saved.")
    reference = uuid.uuid4().hex
    record = {"schema_version": 1, "provider": store.name, "reference": reference, "binding": binding}
    value = json.dumps({"binding": binding, "key": key}, separators=(",", ":"), sort_keys=True)
    committed = False
    try:
        if store.read(reference) is not None:
            raise ConnectionError("The proposed protected reference is already occupied. No credentials were changed.")
    except StoreError as error:
        raise ConnectionError(str(error)) from None
    try:
        _save_and_read_back(store, reference, value)
        _publish(root, record, old)
        committed = True
    except (OSError, StoreError):
        raise ConnectionError("The protected Runner connection save could not be confirmed. Existing protected credentials were preserved; run vardrsec doctor before retrying.") from None
    finally:
        if not committed:
            # An interruption can arrive immediately after atomic replacement.
            # Never delete the key named by the published record, or guess when
            # its state cannot be read back. The old record is still protected.
            try:
                unchanged = inspect_connection(root) == old
            except ConnectionError:
                unchanged = False
            if unchanged:
                try:
                    if store.read(reference) == value:
                        store.delete(reference)
                except StoreError:
                    print("Could not confirm cleanup of the unpublished protected record.", file=sys.stderr)
    if old:
        try:
            if old["schema_version"] == 2:
                contact_link(root, old, remove=True)
            store.delete(old["reference"])
        except StoreError:
            print("The new connection is active. The previous protected record could not be removed; revoke the old API key in Map after verifying the new connection.", file=sys.stderr)
    print("Runner connected. Its key is saved in your host credential store.")
    print("Run vardrsec doctor, resolve any remaining setup, then continue in VardrMap.")
    if old:
        print("After confirming the replacement works, revoke the old Runner key in Map Settings.")


def disconnect(root, *, quiet=False):
    """Remove exactly this host binding, even while Docker/Map are stopped."""
    root = Path(root).resolve()
    record = inspect_connection(root)
    if record is None:
        if not quiet:
            print("No protected Runner connection is saved for this installation.")
        return
    try:
        store = get_store(record["provider"])
        if store.read(record["reference"]) is not None:
            _stored_key(record, store)
        if inspect_connection(root) != record:
            raise ConnectionError("The saved connection changed during removal. Retry from its owning installation.")
        import dashboard_dispatcher_service
        dashboard_dispatcher_service.remove(root)
        if record.get("replacement"):
            _remove_slot(record, store)
        if record["schema_version"] == 2:
            contact_link(root, record, remove=True)
        store.delete(record["reference"])
        (root / CONNECTION_FILE).unlink()
    except StoreError as error:
        raise ConnectionError(str(error)) from None
    except OSError:
        raise ConnectionError("The protected key was removed, but its local reference could not be removed. Retry vardrsec disconnect.") from None
    if not quiet:
        print("Saved Runner connection removed. Map's API key remains active until you revoke it in Settings.")
        print("Runner identity, assessment state and any separately enrolled managed worker are retained.")


def verify_update_contact(root, record, project):
    if record["stage"] != "active" or "replacement" in record:
        raise ConnectionError("Finish installation contact enrollment or rotation before updating.")
    observer = observe(root, expected_contact=record)
    if project != observer.project or binding_for_observer(observer) != record["binding"]:
        raise ConnectionError("The installation contact does not match the project or verified HTTPS endpoint.")
    if observer.model["services"]["runner"].get("environment", {}).get("VARDRMAP_API_KEY"):
        raise ConnectionError("Clear VARDRMAP_API_KEY before updating this contact-only installation.")
    check_contact(observer, record)


def for_runner(root):
    """Return verified invocation context without touching Mapless/legacy use."""
    if not os.path.lexists(Path(root) / CONNECTION_FILE):
        return None
    observer = observe(root)
    key = key_for_observer(observer)
    return observer, key, hashlib.sha256(observer.ca).hexdigest()

def _other(record):
    slot = record["replacement"]
    return {**record, "key_id": slot["key_id"], "reference": slot["reference"],
            "replacement": {"operation": slot["operation"], "key_id": record["key_id"], "reference": record["reference"]}}


def _remove_slot(record, store):
    other = _other(record)
    if store.read(other["reference"]) is not None:
        _stored_key(other, store)
        store.delete(other["reference"])
        if store.read(other["reference"]) is not None:
            raise ConnectionError("Protected credential cleanup is unconfirmed. Resume the operation in Settings.")


def replace_contact(observer, store, session, operation):
    root = observer.root
    record = inspect_connection(root)
    binding = binding_for_observer(observer)
    digest = _binding_digest(binding)
    owner = session.owner_id()
    if (not record or record["schema_version"] != 2 or record["stage"] != "active"
            or record["binding"] != binding or record["owner"] != owner or store.name != record["provider"]):
        raise ConnectionError("Sign in as the local owner of this enrolled installation.")
    status = session.contact_operation(operation)
    if (status.get("binding") != digest or status.get("owner") != owner or status.get("id") != operation
            or status.get("action") not in ("rotate", "reconnect", "cleanup")
            or status.get("stage") not in ("requested", "staged", "verified", "activated")):
        raise ConnectionError("This request belongs to a different installation or owner.")
    if not (status["stage"] == "activated" or status["key_id"] != operation):
        raise ConnectionError("Map returned an inconsistent contact operation.")
    if input(f"{status['action'].capitalize()} contact for installation {digest[:12]} ({owner})? [y/N] ").strip().lower() not in ("y", "yes"):
        return
    if session.contact_operation(operation) != status or (status["stage"] != "activated" and
            datetime.fromisoformat(status["expires_at"]) <= datetime.now(timezone.utc)):
        raise ConnectionError("Contact request changed or expired. Refresh Settings.")
    other = record.get("replacement")
    if other and other["operation"] != operation:
        # A cancelled or expired request may have switched the local pointer.
        # Retain exactly the credential the new operation identifies on Map.
        if status["key_id"] == other["key_id"]:
            previous, record = record, _other(record)
            _publish(root, record, previous)
        if status["key_id"] != record["key_id"]:
            raise ConnectionError("The retained credentials do not match Map. Review the installation in Settings.")
        _remove_slot(record, store)
        previous, record = record, {k: v for k, v in record.items() if k != "replacement"}
        _publish(root, record, previous)
    if status["action"] == "cleanup":
        expected = {**_identity(record), "revoked": True}
        if (record["key_id"] != status["key_id"] or status["stage"] != "requested" or
                session.owned_contact(digest) != expected):
            raise ConnectionError("Map did not confirm revocation of this exact credential.")
        if store.read(record["reference"]) is not None:
            _stored_key(record, store)
            store.delete(record["reference"])
        if store.read(record["reference"]) is not None:
            raise ConnectionError("The protected credential is still present.")
        if session.contact_removed(operation, digest, record["key_id"]) != {"id": operation, "removed": True}:
            raise ConnectionError("Host removal is unconfirmed in Map. Resume the request in Settings.")
        print("Revoked credential removed. Refresh Settings.")
        return
    if status["stage"] != "activated":
        if not record.get("replacement"):
            if record["key_id"] != status["key_id"]:
                raise ConnectionError("The recorded predecessor differs from Map.")
            slot = {"operation": operation, "key_id": operation, "reference": uuid.uuid4().hex}
            if store.read(slot["reference"]) is not None:
                raise ConnectionError("The proposed protected entry is occupied.")
            previous, record = record, {**record, "replacement": slot}
            _publish(root, record, previous)
        predecessor, candidate = (record, _other(record)) if record["key_id"] != operation else (_other(record), record)
        if predecessor["key_id"] != status["key_id"] or candidate["key_id"] != operation:
            raise ConnectionError("The pending replacement differs from Map.")
        if store.read(candidate["reference"]) is None:
            if status["stage"] != "requested":
                raise ConnectionError("The staged protected credential is missing. Revoke the installation in Settings.")
            payload = {"binding": binding, "key_id": operation, "owner": owner, "key": "vmct_" + secrets.token_urlsafe(32)}
            _save_and_read_back(store, candidate["reference"], json.dumps(payload, separators=(",", ":")))
        new_key = _stored_key(candidate, store)
        proof_key = _stored_key(predecessor, store) if status["action"] == "rotate" else new_key
        staged = session.contact_step(operation, digest, "stage", proof_key, new_key)
        expected_stage = "verified" if status["stage"] == "verified" else "staged"
        if staged != {**status, "stage": expected_stage}:
            raise ConnectionError("Map did not confirm this exact staged credential.")
        reply = contact_client(observer).installation_contact(_stored_key(candidate, store), report=True, operation=operation)
        if reply != _identity(candidate):
            raise ConnectionError("Map did not authenticate the replacement for this installation.")
        if record != candidate:
            _publish(root, candidate, record)
        record = inspect_connection(root)
        if record != candidate:
            raise ConnectionError("The replacement was not activated on this host.")
        active = session.contact_step(operation, digest, "activate", _stored_key(record, store), new_key)
        if active != {**staged, "stage": "activated", "key_id": operation}:
            raise ConnectionError("Activation is unconfirmed. Resume this operation in Settings.")
    if record["key_id"] != operation:
        raise ConnectionError("The active local credential differs from Map.")
    check_contact(observer, {k: v for k, v in record.items() if k != "replacement"}, report=True)
    if record.get("replacement"):
        _remove_slot(record, store)
        previous, record = record, {k: v for k, v in record.items() if k != "replacement"}
        _publish(root, record, previous)
    key = _stored_key(record, store)
    if session.contact_step(operation, digest, "finish", key, key) != {"id": operation, "finished": True}:
        raise ConnectionError("Map has not confirmed cleanup. Resume in Settings.")
    print("Installation contact confirmed. Refresh Settings.")


def open_contact_link(root, link):
    from updater import installation_lock, operation_guard

    identifier = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
    match = re.fullmatch(
        rf"vardrsec-contact-([0-9a-f]{{64}}):(?:(review|ordinary-review|ordinary-pair|recover|ordinary-recover|context|diagnostic|diagnostic-recover|diagnostic-check)/({identifier})/)?({identifier})", link,
    )
    if not match or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ConnectionError("Open the installation link in a private terminal on its owning computer.")
    binding, action, subject, selection = match.groups()
    with operation_guard(root, "start") if action in ("review", "ordinary-review", "diagnostic") else installation_lock(root):
        record = inspect_connection(root)
        if not record or record["schema_version"] != 2 or _binding_digest(record["binding"]) != binding:
            raise ConnectionError("The link does not match this enrolled installation.")
        observer = observe(root, expected_contact=record)
        if record["binding"] != binding_for_observer(observer):
            raise ConnectionError("The link does not match this enrolled installation.")
        client = contact_client(observer)
        label = {
            None: "Map contact management",
            "recover": "Local evidence recovery",
            "ordinary-recover": "Ordinary local evidence recovery",
            "review": "Unsigned local job review",
            "ordinary-review": "Ordinary run request review",
            "ordinary-pair": "Prepare Ordinary evidence association",
            "context": "Local job status",
            "diagnostic": "Approve a fixed local diagnostic",
            "diagnostic-recover": "Recover the original local diagnostic",
            "diagnostic-check": "Check local diagnostic availability",
        }[action]
        print(f"{label} at {client.origin} for installation {binding[:12]}.")
        if action == "context":
            print(f"Selected job {selection} in engagement {subject}.")
            if input("Check this job's Map approval status? [y/N] ").strip().lower() not in ("y", "yes"):
                return
        username = input("Local Map username: ").strip()
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Local Map password: ")
        try:
            options = {"expected_transport": client._owner_transport()} if action in (
                "review", "ordinary-review", "ordinary-pair", "recover", "ordinary-recover", "context",
                "diagnostic", "diagnostic-recover", "diagnostic-check",
            ) else {}
            with client.owner_session(username, password, **options) as session:
                password = None
                if action is None:
                    replace_contact(observer, get_store(record["provider"], for_enrollment=True), session, selection)
                    return
                if action in ("diagnostic", "diagnostic-recover", "diagnostic-check"):
                    from diagnostic_handoff import handoff
                    require_active_owned_contact(session, record)
                    if action == "diagnostic-check":
                        if selection != subject or not verify_registered_contact_link(root, record):
                            raise ConnectionError("Verify the handler on the owning desktop.")
                        check_contact(observer, record, report=True, desktop_link=True)
                        print("Installation checked. Refresh Jobs to see its available actions.")
                        return
                    handoff(root, client, record, session, subject, selection,
                            recover=action == "diagnostic-recover")
                    return
                if action == "review":
                    require_active_owned_contact(session, record)
                    if not (root / ".managed-worker.json").is_file():
                        print("Local review is unavailable until this installation has a prepared managed worker.")
                        return
                    import worker_cli
                    import worker_job

                    output = Path.home() / f"vardr-review-{selection}-{uuid.uuid4().hex[:12]}"
                    args = worker_cli.parser().parse_args(["job-review", selection, "--engagement-id", subject,
                                                           "--output", str(output)])
                    args.setup = worker_cli.setup_path(root, args)
                    result = worker_job.review(root, args, session, contact_binding=binding)
                    if result["state"] == "held_missing_credential_references":
                        print("Missing prepared credential references:", json.dumps(result["credential_names"]))
                    return
                if action in ("ordinary-review", "ordinary-pair"):
                    require_active_owned_contact(session, record)
                    request = session.ordinary_run_review(selection, subject, binding)
                    print(f"Job {selection} in engagement {subject}.")
                    print(f"Requested {request['requested_at']}. Tool {request['tool']}. Target source {request['target_source']}.")
                    if action == "ordinary-review":
                        with warnings.catch_warnings():
                            warnings.simplefilter("error", getpass.GetPassWarning)
                            key = getpass.getpass("Existing Runner API key for this installation (blank to cancel): ")
                        if not key:
                            return
                        try:
                            if inspect_connection(root) != record:
                                raise ConnectionError("Installation contact changed. Reopen Jobs.")
                            require_active_owned_contact(session, record)
                            if session.ordinary_run_review(selection, subject, binding) != request:
                                raise ConnectionError("The selected run request changed. Refresh Jobs and reopen it.")
                            from vardrsec import open_ordinary_request

                            open_ordinary_request(observer, request, key)
                        finally:
                            key = None
                        return
                    if input("Prepare a recovery association for this exact request? [y/N] ").strip().lower() not in ("y", "yes"):
                        print("Local review declined.")
                        return
                    require_active_owned_contact(session, record)
                    if session.ordinary_run_review(selection, subject, binding) != request:
                        raise ConnectionError("The selected run request changed. Refresh Jobs and review it again.")
                    destination = prepare_ordinary_recovery(root, observer, record, selection, subject)
                    print(f"Recovery metadata prepared in {destination}. It expires after five minutes.")
                    print("Local review confirmed. Use the existing local operator workflow for any authorization or launch.")
                    return
                if action == "context":
                    require_active_owned_contact(session, record)
                    status = session.job_context(selection, subject, binding)
                    print(f"Map approval status: {status}.")
                    print("Local operator authorization and worker checks are still required.")
                    return
                if action == "ordinary-recover":
                    require_active_owned_contact(session, record)
                    ordinary = ordinary_recovery_receipt(
                        session.execution_receipt(selection), selection, subject, binding, record["binding"]["backend"],
                    )
                    if ordinary[-1] == "local-journal-v1":
                        from vardrsec import verify_ordinary_witness

                        verify_ordinary_witness(
                            ordinary[0], (selection, subject, record["binding"]["backend"], binding,
                                          ordinary[1], ordinary[2], ordinary[3]),
                        )
                    output = Path.home() / ("vardr-evidence-" + ordinary[0])
                    print(f"Job {selection} in engagement {subject}. Run {ordinary[0]}. Export destination: {output}")
                    if len(ordinary) == 5:
                        print(f"Map observed the claim for request {ordinary[3]}. Stop confirmation is separate.")
                    elif len(ordinary) == 4:
                        print(f"Reviewed request {ordinary[3]}.")
                    if input("Export this terminal run's evidence? [y/N] ").strip().lower() not in ("y", "yes"):
                        return
                    if ordinary[-1] == "local-journal-v1" and inspect_connection(root) != record:
                        raise ConnectionError("Installation contact changed. Reopen Jobs.")
                    require_active_owned_contact(session, record)
                    if ordinary_recovery_receipt(
                        session.execution_receipt(selection), selection, subject, binding, record["binding"]["backend"],
                    ) != ordinary:
                        raise ConnectionError("The retained recovery receipt changed. Refresh Jobs and review it again.")
                else:
                    if not active_desktop_contact(record):
                        raise ConnectionError("Finish contact renewal before recovering evidence.")
                    require_active_owned_contact(session, record)
                    managed = _validate_managed_recovery(
                        session.execution_receipt(subject), subject, selection, binding, record,
                    )
                    output = Path.home() / ("vardr-evidence-" + selection)
                    print(f"Job {subject}, managed attempt {selection}. Export destination: {output}")
                    if input("Export this terminal run's evidence? [y/N] ").strip().lower() not in ("y", "yes"):
                        return
                    if inspect_connection(root) != record:
                        raise ConnectionError("Installation contact changed. Reopen Jobs.")
                    require_active_owned_contact(session, record)
                    fresh = _validate_managed_recovery(
                        session.execution_receipt(subject), subject, selection, binding, record,
                    )
                    if fresh != managed:
                        raise ConnectionError("The retained Managed recovery receipt changed. Refresh Jobs and review it again.")
        finally:
            password = None

        # Only exact association fields cross into the offline exporter.
        from argparse import Namespace
        import vardrsec

        if action == "ordinary-recover":
            run_id, association, state, *request_info = ordinary
            vardrsec.invoke_runner(
                Namespace(runner_args=["audit", "export-run", run_id, "--output", "/exports/evidence"],
                          output_directory=output),
                ordinary_receipt_match=(selection, subject, record["binding"]["backend"], binding, association, state,
                                        *request_info),
            )
            return

        engagement, origin, association, _ = managed
        vardrsec.invoke_runner(
            Namespace(runner_args=["audit", "export-run", selection, "--output", "/exports/evidence"],
                      output_directory=output),
            receipt_match=(subject, engagement, origin, association),
        )


def prepare_ordinary_recovery(root, observer, record, job, engagement):
    """Write only an exact-job recovery proof, leaving both credentials in their current stores."""
    import recovery

    if not active_desktop_contact(record) or inspect_connection(root) != record:
        raise ConnectionError("Finish contact renewal before preparing a recovery association.")
    identity = _identity(record)
    origin = binding_for_observer(observer)["backend"]
    expires_at = int(datetime.now(timezone.utc).timestamp()) + 300
    message = json.dumps([
        "vardrsec-ordinary-recovery-v1", identity["id"], identity["binding"], identity["owner"],
        origin, engagement, job, expires_at,
    ], ensure_ascii=True, separators=(",", ":")).encode("ascii")
    key = _stored_key(record, get_store(record["provider"]))
    mac = hmac.digest(hashlib.sha256(key.encode("ascii")).digest(), message, "sha256").hex()
    data = {"job_id": job, "engagement_id": engagement, "origin": origin,
            "installation": {"key_id": identity["id"], "binding": identity["binding"],
                             "expires_at": expires_at, "mac": mac}}
    destination = Path(tempfile.mkdtemp(prefix="vardrsec-ordinary-recovery-"))
    recovery.json_write(destination / "ordinary-recovery.json", data)
    return destination



def ordinary_queue_evidence(root, staged_grant):
    """Read public installation metadata for the already-selected grant job."""
    try:
        grant = json.loads(_read(staged_grant, limit=65536), object_pairs_hook=_object)
        job = grant["job_id"]
        if type(job) is str and str(uuid.UUID(job)) == job:
            binding = binding_for_observer(observe(root))
            return {"job_id": job, "origin": binding["backend"], "installation_hint": _binding_digest(binding)}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        pass
    return None


def ordinary_recovery_receipt(receipt, job, engagement, binding, origin):
    association = receipt.get("ordinary_journal_recovery") if isinstance(receipt, dict) else None
    state = receipt.get("state") if isinstance(receipt, dict) else None
    if (state not in ("completed", "failed", "cancelled")
            or receipt.get("termination_confirmed") is not (state == "cancelled")
            or receipt.get("job_id") != job or receipt.get("origin") != origin
            or not isinstance(association, dict)
            or set(association) != {"run_id", "association_sha256", "job_id", "engagement_id", "binding",
                                     "observed_at", "expires_at"}
            or association["job_id"] != job or association["engagement_id"] != engagement
            or association["binding"] != binding
            or not isinstance(association["run_id"], str) or not re.fullmatch(r"[0-9a-f]{32}", association["run_id"])
            or not isinstance(association["association_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", association["association_sha256"])):
        raise ConnectionError("The verified terminal Ordinary recovery receipt is unavailable.")
    result = (association["run_id"], association["association_sha256"], state)
    verification = receipt.get("ordinary_evidence_verification")
    if "ordinary_evidence_verification" in receipt and verification != "local-journal-v1":
        raise ConnectionError("Unsupported Ordinary evidence verification.")
    if "ordinary_claim_observed" not in receipt and "ordinary_request_id" not in receipt and verification is None:
        return result
    request_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"urn:vardrmap:job-run-request:{job}"))
    if receipt.get("ordinary_request_id") != request_id:
        raise ConnectionError("The Ordinary receipt does not match this request.")
    if "ordinary_claim_observed" not in receipt and verification is None:
        return (*result, request_id)
    if (verification != "local-journal-v1" or receipt.get("ordinary_claim_observed") is not True
            or receipt.get("ordinary_run_id") != association["run_id"] or state not in ("completed", "failed")):
        raise ConnectionError("The observed Ordinary claim does not match this request.")
    return (*result, request_id, verification)


def _validate_managed_recovery(receipt, job, selection, binding, record):
    # Keep a server-side hold visible while the offline exporter checks exact local termination.
    states = ("active", "cancel_requested", "uncertain", "completed", "failed", "cancelled")
    if not isinstance(receipt, dict) or receipt.get("state") not in states:
        raise ConnectionError("Local recovery is unavailable for this receipt.")
    recovery = receipt.get("journal_recovery")
    if (not isinstance(recovery, dict) or not isinstance(recovery.get("installations"), list)
            or not isinstance(recovery.get("association_sha256"), str)):
        raise ConnectionError("Local recovery is unavailable for this receipt.")
    engagement = recovery.get("engagement_id")
    if (receipt.get("job_id") != job or receipt.get("managed_attempt_id") != selection
            or receipt.get("origin") != record["binding"]["backend"]
            or binding not in recovery.get("installations", [])
            or not isinstance(engagement, str) or str(uuid.UUID(engagement)) != engagement
            or not re.fullmatch(r"[0-9a-f]{64}", recovery.get("association_sha256", ""))):
        raise ConnectionError("The selected receipt does not match this installation and owner.")
    return engagement, receipt["origin"], recovery["association_sha256"], receipt["state"]


def _windows_desktop_dispatch(scheme, command):
    import ctypes
    from ctypes import wintypes

    class WindowStationFlags(ctypes.Structure):
        _fields_ = [("inherit", wintypes.BOOL), ("reserved", wintypes.BOOL), ("flags", wintypes.DWORD)]

    user32 = ctypes.WinDLL("user32", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    station = user32.GetProcessWindowStation
    station.argtypes = ()
    station.restype = wintypes.HANDLE
    query = user32.GetUserObjectInformationW
    query.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                      ctypes.POINTER(wintypes.DWORD))
    query.restype = wintypes.BOOL
    flags = WindowStationFlags()
    if not query(station(), 1, ctypes.byref(flags), ctypes.sizeof(flags), None) or not flags.flags & 1:
        return False  # UOI_FLAGS and WSF_VISIBLE

    shell = ctypes.WinDLL("shlwapi", winmode=0x800)
    association = shell.AssocQueryStringW
    association.argtypes = (wintypes.DWORD, ctypes.c_int, wintypes.LPCWSTR, wintypes.LPCWSTR,
                            wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))
    association.restype = ctypes.c_long
    utf16_units = len(command.encode("utf-16-le")) // 2
    result = ctypes.create_unicode_buffer(utf16_units + 1)
    length = wintypes.DWORD(len(result))
    # Query the shell's effective association and refuse truncated commands.
    assocf_is_protocol, assocf_notruncate, assocstr_command = 0x1000, 0x20, 1
    status = association(assocf_is_protocol | assocf_notruncate, assocstr_command, scheme, None,
                         result, ctypes.byref(length))
    return status == 0 and result.value == command


def _linux_desktop_dispatch(scheme, path, contents):
    uid = os.geteuid()
    if not uid or any(os.environ.get(name) for name in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")):
        return False
    display_types = {
        kind for kind, name in (("x11", "DISPLAY"), ("wayland", "WAYLAND_DISPLAY")) if os.environ.get(name)
    }
    if not display_types:
        return False
    session = subprocess.run(
        ["/usr/bin/loginctl", "show-session", "auto", "--no-pager",
         "--property=Active", "--property=Remote", "--property=Type", "--property=User"],
        capture_output=True, text=True, check=True, timeout=5,
    )
    properties = set(session.stdout.splitlines())
    if not any(properties == {"Active=yes", "Remote=no", f"User={uid}", f"Type={kind}"}
               for kind in display_types):
        return False
    default = subprocess.run(
        ["/usr/bin/xdg-mime", "query", "default", f"x-scheme-handler/{scheme}"],
        env={**os.environ, "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, check=True, timeout=5,
    )
    return default.stdout.strip() == path.name and not path.is_symlink() and _read(path, limit=16384) == contents


def verify_registered_contact_link(root, record):
    if not active_desktop_contact(record):
        return False
    try:
        return contact_link(root, record, verify_only=True) is True
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def contact_link(root, record, *, remove=False, verify_desktop=False, verify_only=False):
    """Register, remove, or read back only this checkout's contact helper."""
    if not record or record["schema_version"] != 2:
        return
    if remove and verify_only:
        raise ValueError("Desktop link verification cannot remove a registration.")
    scheme = "vardrsec-contact-" + _binding_digest(record["binding"])
    helper = str(Path(root).resolve() / "runner_connection.py")
    python = str(Path(sys.executable).absolute())
    if any(ord(c) < 32 or c in '"%' for c in python + helper):
        raise ConnectionError("The installation path cannot be used in a desktop link.")
    if verify_desktop or verify_only:
        verify_desktop = Path(python).is_file() and Path(helper).is_file() and not Path(helper).is_symlink()
    if sys.platform == "win32":
        import winreg

        base = "Software\\Classes\\" + scheme
        command = f'"{python}" -E -s "{helper}" "%1"'
        fields = (("", "", "URL:VardrSec installation contact"), ("", "URL Protocol", ""),
                  (r"shell\open\command", "", command))
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, base)
        except FileNotFoundError:
            if remove or verify_only:
                return
            for suffix, name, value in fields:
                path = base + ("\\" + suffix if suffix else "")
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as entry:
                    winreg.SetValueEx(entry, name, 0, winreg.REG_SZ, value)
        else:
            key.Close()
        layout = (("", 1, 2), (r"shell", 1, 0), (r"shell\open", 1, 0), (r"shell\open\command", 0, 1))
        try:
            for suffix, children, values in layout:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base + ("\\" + suffix if suffix else "")) as entry:
                    if winreg.QueryInfoKey(entry)[:2] != (children, values):
                        raise ValueError
            for suffix, name, expected in fields:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base + ("\\" + suffix if suffix else "")) as entry:
                    if winreg.QueryValueEx(entry, name) != (expected, winreg.REG_SZ):
                        raise ValueError
        except (FileNotFoundError, ValueError):
            if remove:
                return
            raise ConnectionError("Another application owns this installation link.") from None
        if remove:
            for suffix in (r"\shell\open\command", r"\shell\open", r"\shell", ""):
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, base + suffix)
        elif verify_desktop:
            return _windows_desktop_dispatch(scheme, command)
        return
    if sys.platform != "linux":
        raise ConnectionError("Installation links require a Windows or Linux desktop.")
    directory = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "applications"
    if not directory.is_absolute():
        raise ConnectionError("Desktop application registration requires an absolute data directory.")
    path = directory / (scheme + ".desktop")
    # Desktop Entry Exec uses field codes and two escaping layers. Refuse unusual
    # reserved path characters and pass the URI as its own argument, without a shell.
    if any(c in python + helper for c in "\\\x60$"):
        raise ConnectionError("The installation path cannot be used in a desktop shortcut.")
    contents = ("[Desktop Entry]\nType=Application\nName=VardrSec installation contact\n"
                f'Exec="{python}" -E -s "{helper}" %u\nTerminal=true\nNoDisplay=true\n'
                f"MimeType=x-scheme-handler/{scheme};\n").encode()
    if os.path.lexists(path):
        if path.is_symlink() or _read(path, limit=16384) != contents:
            if remove:
                return
            raise ConnectionError("Another application owns this installation link.")
        if remove:
            path.unlink()
    elif remove or verify_only:
        return
    else:
        directory.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(contents)
    if verify_only:
        return verify_desktop and _linux_desktop_dispatch(scheme, path, contents)
    updater = Path("/usr/bin/update-desktop-database")
    if updater.is_file():
        subprocess.run([str(updater), str(directory)], check=True, timeout=15)
    elif not remove:
        raise ConnectionError("Install desktop-file-utils to open installation links on this desktop.")
    if verify_desktop and not remove:
        return _linux_desktop_dispatch(scheme, path, contents)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise ConnectionError("Open a contact request from Map Settings.")
        open_contact_link(Path(__file__).resolve().parent, sys.argv[1])
    except (EOFError, OSError, ValueError, subprocess.CalledProcessError, getpass.GetPassWarning, KeyboardInterrupt):
        print("Host operation incomplete. Check the selected operation on the original installation.", file=sys.stderr)
        sys.exit(1)
