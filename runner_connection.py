"""Explicit Full onboarding with credentials held by the current host user.

The checkout holds only a provider reference and installation identity. A key is
sent through a pipe to a fixed Runner bootstrap after current local TLS and
Docker identities have been verified; it is never written into Runner state.
"""

import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import sys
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


def observe(root):
    from distribution_health import Observer, ObservationError

    root = Path(root).resolve()
    if read_mode(root) != "full":
        raise ConnectionError("Mapless needs no Map connection. Use vardrrunner after distribution diagnostics.")
    if os.path.lexists(root / ".managed-worker.json"):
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


def check_contact(observer, record, *, report=False):
    from worker_host import HostRefused

    if binding_for_observer(observer) != record["binding"]:
        raise ConnectionError("The contact credential belongs to a different installation.", "fail")
    client = contact_client(observer)
    try:
        key = _stored_key(record, get_store(record["provider"]))
        reply = client.installation_contact(key, report=report)
    except StoreError as error:
        raise ConnectionError(str(error), reason="storage") from None
    except HostRefused as error:
        if (error.registration_failure or {}).get("http_status") in (401, 403):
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
    if record and (record["schema_version"] != 2 or record["binding"] != binding or record["owner"] != owner):
        raise ConnectionError("Existing connection belongs to a different owner, binding or enrollment type.")
    predecessor = None
    if reconnect and not (record and record["stage"] == "pending" and record.get("predecessor")):
        digest = _binding_digest(binding)
        previous = session.owned_contact(digest)
        if (previous.get("owner") != owner or previous.get("scope") != "contact"
                or previous.get("binding") != digest or previous.get("revoked") is not True
                or str(uuid.UUID(previous["id"])) != previous["id"]
                or (record and record["key_id"] != previous["id"])):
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
    if record["stage"] == "pending":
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
    current = observe(root)
    if record["stage"] == "pending":
        check_contact(current, record)
        _publish(root, {**record, "stage": "active"}, record)
    check_contact(current, record, report=True)


def connect(root, *, replace=False):
    root = Path(root).resolve()
    observer = observe(root)
    old = inspect_connection(root)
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
        store.delete(record["reference"])
        (root / CONNECTION_FILE).unlink()
    except StoreError as error:
        raise ConnectionError(str(error)) from None
    except OSError:
        raise ConnectionError("The protected key was removed, but its local reference could not be removed. Retry vardrsec disconnect.") from None
    if not quiet:
        print("Saved Runner connection removed. Map's API key remains active until you revoke it in Settings.")
        print("Runner identity, assessment state and any separately enrolled managed worker are retained.")


def for_runner(root):
    """Return verified invocation context without touching Mapless/legacy use."""
    if not os.path.lexists(Path(root) / CONNECTION_FILE):
        return None
    observer = observe(root)
    key = key_for_observer(observer)
    return observer, key, hashlib.sha256(observer.ca).hexdigest()
