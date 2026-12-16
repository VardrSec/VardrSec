"""Explicit local image-set updates, rehearsed against a verified restored copy."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
from urllib.parse import urlsplit
import uuid

import recovery

STATE = ".update-state.json"
PRIVATE = ".update-private.yaml"
WAIT_SECONDS = 180


@contextmanager
def installation_lock(root):
    descriptor = os.open(root / ".update-lock", os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(descriptor, "r+b", buffering=0) as handle:
        try:
            if os.name == "nt":
                import msvcrt

                if os.fstat(handle.fileno()).st_size == 0:
                    handle.write(b"0")
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ValueError("Another installation operation is in progress") from None
        try:
            yield
        finally:
            if os.name == "nt":
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


@contextmanager
def operation_guard(root, action):
    with installation_lock(root):
        if action in ("install", "start", "build", "bootstrap", "database-role", "connect") and (
            root / STATE
        ).exists():
            raise ValueError(
                "An update is pending or failed; use cancel-update before mutation, or restore its backup after mutation"
            )
        yield


def save(path, value):
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    recovery.json_write(temporary, value)
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def image_set(root):
    config = json.loads(
        recovery.compose(
            root,
            "--profile",
            "tools",
            "config",
            "--format",
            "json",
            capture_output=True,
            text=True,
        ).stdout
    )
    if recovery.read_mode(root) == "mapless":
        if set(config["services"]) != {"runner"} or config["services"]["runner"].get("environment"):
            raise ValueError("Mapless update requires the uninjected Runner-only model")
        image = recovery.container(root, "runner", config["name"])["Image"]
        if not recovery.IMAGE_ID.fullmatch(image) or config["services"]["runner"]["image"] != image:
            raise ValueError("Mapless selection must match its immutable installed image")
        return config, {"runner": image}
    images = {
        s: recovery.container(root, s)["Image"] for s in recovery.SERVICES - {"runner"}
    }
    images["runner"] = recovery.command(
        "docker",
        "image",
        "inspect",
        config["services"]["runner"]["image"],
        "--format",
        "{{.Id}}",
        capture_output=True,
        text=True,
    ).stdout.strip()
    return config, images


def candidate_set(path, baseline, origin, *, mode="full"):
    if mode not in {"full", "mapless"}:
        raise ValueError("Unsupported candidate installation mode")
    mapless = mode == "mapless"
    value = json.loads(path.read_text(encoding="utf-8"))
    if (
        not isinstance(value, dict)
        or set(value) != ({"schema_version", "mode", "images", "components"} if mapless
                          else {"schema_version", "public_origin", "images", "components"})
        or type(value["schema_version"]) is not int
        or value["schema_version"] != (2 if mapless else 1)
    ):
        raise ValueError("Unsupported candidate manifest")
    if mapless and value["mode"] != "mapless":
        raise ValueError("Candidate mode does not match this installation")
    if not mapless and value["public_origin"] != origin:
        raise ValueError(
            "Candidate public origin must match the installed frontend URL"
        )
    images = value["images"]
    if (
        not isinstance(images, dict)
        or set(images) != ({"runner"} if mapless else recovery.SERVICES)
        or not all(
            isinstance(i, str) and recovery.IMAGE_ID.fullmatch(i)
            for i in images.values()
        )
    ):
        raise ValueError("Every candidate service requires an immutable local image ID")
    if not mapless and images["db"] != baseline["db"]:
        raise ValueError(
            "PostgreSQL image changes require a separate major-version/recovery procedure"
        )
    components = value["components"]
    if (
        not isinstance(components, dict)
        or set(components) != ({"runner", "gate"} if mapless else {"map", "runner", "gate"})
        or not all(
            isinstance(c, str) and re.fullmatch("[0-9a-f]{40}", c)
            for c in components.values()
        )
    ):
        raise ValueError("Candidate component source commits must be recorded")
    for image in images.values():
        recovery.command("docker", "image", "inspect", image, stdout=subprocess.DEVNULL)
    return value


def set_images(root, images, *, rehearsal=False):
    mapless = recovery.read_mode(root) == "mapless"
    path = root / (".active-images.mapless.json" if mapless else ".active-images.json")
    if mapless:
        recovery.compose_files(root)  # Retain only the already validated scoped selection.
    previous = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    selection = {key: previous[key] for key in ("name", "networks") if key in previous}
    selection["services"] = {s: {"image": i} for s, i in images.items()}
    if rehearsal:
        for service, settings in previous["services"].items():
            if "environment" in settings:
                selection["services"][service]["environment"] = settings["environment"]
    save(
        path,
        selection,
    )


def private_proxy(root, *args, **kwargs):
    file = root / PRIVATE
    if not file.exists():
        recovery.private_write(file, b"services:\n  proxy:\n    ports: !reset []\n")
    return recovery.command(
        "docker",
        "compose",
        "-f",
        str(root / "compose.yaml"),
        "-f",
        str(root / ".active-images.json"),
        "-f",
        str(file),
        *args,
        cwd=root,
        **kwargs,
    )


def verify_mapless(root, project, snapshot):
    if snapshot is None or snapshot.get("mode") != "mapless":
        raise ValueError("Mapless verification requires the original verified state snapshot")
    expected = snapshot["volumes"]["runner-state"]

    def unchanged():
        no_runner(project)
        info = recovery.container(root, "runner", project)
        volume = recovery.volume_name(info, recovery.VOLUMES["runner-state"][1])
        if recovery.volume_fingerprint(volume) != expected:
            raise ValueError("Mapless Runner state changed; storage migrations require a separate reviewed procedure")
        return volume

    unchanged()
    recovery.compose(root, "--profile", "tools", "create", "--no-build", "--pull", "never",
                     "runner", project=project)
    volume = unchanged()
    image = image_set(root)[1]["runner"]
    # SQLite readers can change WAL/SHM bytes. Inspect an offline disposable copy,
    # never the preserved original or canonical rehearsal volume. Reuse Runner's
    # noncreating current-schema gate before ordinary diagnostics on that copy.
    code = """
import os, shutil
from vardrrunner import config, identity
from vardrrunner.journal import Journal, journal_path_identity
target = config.CONFIG_DIR
if target.exists() and any(target.iterdir()):
    raise ValueError('Diagnostic image state must be empty')
shutil.copytree('/source', target, dirs_exist_ok=True)
if not identity.identity_file().is_file():
    raise ValueError('Initialize local Runner diagnostics before updating')
Journal.open_existing(config.journal_file(), expected_identity=journal_path_identity(config.journal_file())).list(limit=1)
os.execvp('vardrrunner', ['vardrrunner', 'doctor', '--standalone', '--offline', '--json'])
"""
    result = recovery.command(
        "docker", "run", "--rm", "--network", "none", "--user", "10001:10001",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--pull", "never",
        "--mount", f"type=volume,source={volume},target=/source,readonly",
        "--entrypoint", "python", image, "-c", code,
        capture_output=True, text=True, check=False, timeout=WAIT_SECONDS,
    )
    if result.returncode or json.loads(result.stdout).get("healthy") is not True:
        raise ValueError("Offline Runner diagnostics failed during Mapless update verification")
    unchanged()
    image_set(root)  # The stopped canonical container must use the selected immutable image.


def check_rehearsal_networks(root, project):
    model = json.loads(private_proxy(
        root, "-p", project, "--profile", "tools", "config", "--format", "json",
        capture_output=True, text=True,
    ).stdout)
    networks = {"application", "database", "runner"}
    services = model["services"]
    if (set(model["networks"]) != networks or set(services) != recovery.SERVICES
        or services["runner"].get("environment", {}).get("VARDRMAP_API_KEY")
        or any(service.get("ports") or service.get("network_mode") or not service.get("networks")
               or set(service["networks"]) - networks for service in services.values())):
        raise ValueError("Unexpected Full rehearsal service, credentials, ports or network attachments")
    # Restore created the networks with baseline images. Check their actual
    # ownership and isolation before starting even the first candidate process.
    def isolated(internal, options):
        return internal is True and all(
            (options or {}).get(f"com.docker.network.bridge.gateway_mode_{family}") == "isolated"
            for family in ("ipv4", "ipv6")
        )

    names = []
    for name, settings in model["networks"].items():
        if (settings.get("external") or settings["name"] != f"{project}_{name}"
            or not isolated(settings.get("internal"), settings.get("driver_opts"))):
            raise ValueError("Expected a project-owned isolated rehearsal bridge")
        names.append(settings["name"])
    actual = json.loads(recovery.command("docker", "network", "inspect", *names,
                                        capture_output=True, text=True).stdout)
    if ({net["Name"] for net in actual} != set(names)
        or any(net["Driver"] != "bridge" or not isolated(net["Internal"], net["Options"])
               or (net["Labels"] or {}).get("com.docker.compose.project") != project for net in actual)):
        raise ValueError("Full update rehearsal requires project-owned isolated internal bridges")


# Run on the original private Runner network. Use only the previously bound CA,
# a fixed service name, and a GET with no redirects or credential-bearing output.
CONTACT_PROBE = """
import http.client, json, ssl, sys
packet = json.load(sys.stdin)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.load_verify_locations(cadata=packet["ca"])
client = http.client.HTTPSConnection("vardrsec.localhost", packet["port"], timeout=10, context=context)
client.request("GET", "/backend/installation/contact", headers={"Authorization": "Bearer " + packet["key"]})
response = client.getresponse()
body = response.read(8193)
if response.status != 200 or len(body) > 8192 or json.loads(body) != packet["identity"]:
    sys.exit(1)
"""


def verify_private_contact(root, project, record):
    import runner_connection as connection

    if connection.inspect_connection(root) != record or record["binding"]["project"] != project:
        raise ValueError("Installation contact changed during update")
    pem = connection._read(root / "trust/root.crt", limit=65536).decode("ascii")
    der = ssl.PEM_cert_to_DER_cert(pem)
    if hashlib.sha256(der).hexdigest() != record["binding"]["ca_sha256"]:
        raise ValueError("Original installation certificate authority changed during update")
    port = urlsplit(record["binding"]["backend"]).port
    key = connection._stored_key(record, connection.get_store(record["provider"]))
    packet = {"ca": ssl.DER_cert_to_PEM_cert(der), "port": port, "key": key, "identity": connection._identity(record)}
    selection = json.loads((root / ".active-images.json").read_text(encoding="utf-8"))
    image = selection["services"]["runner"]["image"]
    if not recovery.IMAGE_ID.fullmatch(image):
        raise ValueError("Contact update diagnostics require an immutable Runner image")
    # Neither helper inherits the Compose environment, state or trust mounts.
    run = ("docker", "run", "--rm", "--pull", "never", "--user", "10001:10001",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true")
    result = recovery.command(
        *run, "-i", "--network", project + "_runner", "--read-only", "--entrypoint", "python",
        image, "-I", "-B", "-c", CONTACT_PROBE, input=json.dumps(packet), text=True,
        capture_output=True, check=False, timeout=WAIT_SECONDS,
    )
    if result.returncode:
        raise ValueError("Installation contact verification failed during private update")
    result = recovery.command(
        *run, "--network", "none", "--entrypoint", "vardrrunner", image, "doctor",
        "--standalone", "--offline", "--json", text=True, capture_output=True, check=False, timeout=WAIT_SECONDS,
    )
    if result.returncode or json.loads(result.stdout).get("healthy") is not True:
        raise ValueError("Offline Runner diagnostics failed during private update")


def verify_private(root, project, *, snapshot=None, rehearsal=False, protected_connection=None, contact=None):
    if (protected_connection is not None or contact is not None) and (rehearsal or recovery.read_mode(root) == "mapless"):
        raise ValueError("Protected Runner credentials are only used to verify the original Full installation")
    if contact is not None and protected_connection is not None:
        raise ValueError("Select a single original installation verification method")
    if recovery.read_mode(root) == "mapless":
        return verify_mapless(root, project, snapshot)
    credential_options, command = {}, ["runner", "doctor"]
    if protected_connection is not None:
        from connection_runtime import INJECT_SOURCE, packet

        if (type(protected_connection) is not tuple or len(protected_connection) != 2
                or type(protected_connection[0]) is not str or type(protected_connection[1]) is not str):
            raise ValueError("The protected Runner update connection is invalid")
        key, ca_sha256 = protected_connection
        environment = {name: value for name, value in os.environ.items()
                       if name.upper() != "VARDRMAP_API_KEY"}
        environment["VARDRMAP_API_KEY"] = ""  # Also overrides any Compose .env key.
        credential_options = {"env": environment, "input": packet(key, ca_sha256)}
        source = INJECT_SOURCE + "\nimport os, sys\nos.execvp('vardrrunner', ['vardrrunner', *sys.argv[1:]])\n"
        command = ["-T", "--entrypoint", "python", "runner", "-I", "-B", "-c", source, "doctor"]
    if rehearsal:
        check_rehearsal_networks(root, project)
    private_proxy(
        root,
        "-p",
        project,
        "up",
        "-d",
        "--no-build",
        "--pull",
        "never",
        "--wait",
        "--wait-timeout",
        str(WAIT_SECONDS),
        "db",
        "api",
        "web",
        "proxy",
    )
    info = recovery.container(root, "proxy", project)
    if any(info["NetworkSettings"]["Ports"].values()):
        raise ValueError("Maintenance proxy must not publish a host port")
    private_proxy(
        root,
        "-p",
        project,
        "cp",
        "proxy:/data/caddy/pki/authorities/local/root.crt",
        "trust/root.crt",
        capture_output=True,
    )
    (root / "trust/root.crt").chmod(0o644)
    if contact is not None:
        verify_private_contact(root, project, contact)
        return
    result = private_proxy(
        root,
        "-p",
        project,
        "run",
        "--rm",
        "--no-deps",
        *command,
        "--standalone" if rehearsal else "--platform",
        "--offline",
        "--json",
        capture_output=True,
        text=True,
        check=False,
        **credential_options,
    )
    report = json.loads(result.stdout)
    # Do not copy a credential or raw exception into update records/logs.
    if result.returncode or report.get("healthy") is not True:
        raise ValueError("Runner diagnostics failed during private update verification")


def assert_quiesced(root, metadata, project):
    if recovery.read_mode(root) == "mapless":
        no_runner(project)
        info = recovery.container(root, "runner", project)
        if info["Image"] != metadata["images"]["runner"]:
            raise ValueError("Mapless source image changed after backup")
        volume = recovery.volume_name(info, recovery.VOLUMES["runner-state"][1])
        if recovery.volume_fingerprint(volume) != metadata["volumes"]["runner-state"]:
            raise ValueError("Mapless source state changed after backup")
        for name in recovery.snapshot_files(metadata["schema_version"], metadata=metadata):
            if recovery.digest(root / name) != metadata["files"][name]:
                raise ValueError("Installation files changed after backup")
        return
    if any(
        recovery.container(root, s)["State"]["Running"] for s in ("api", "web", "proxy")
    ):
        raise ValueError("Source applications resumed after backup")
    if recovery.command(
        "docker",
        "ps",
        "-q",
        "--filter",
        f"label=com.docker.compose.project={project}",
        "--filter",
        "label=com.docker.compose.service=runner",
        capture_output=True,
        text=True,
    ).stdout.strip():
        raise ValueError("Runner activity resumed after backup")
    if recovery.database_fingerprint(root) != metadata["database"]:
        raise ValueError("Database changed after backup")
    for name, (service, mount) in recovery.VOLUMES.items():
        volume = recovery.volume_name(recovery.container(root, service), mount)
        if (
            recovery.volume_fingerprint(volume)
            != metadata["volumes"][name]
        ):
            raise ValueError("State changed after backup")
    for name in recovery.snapshot_files(metadata.get("schema_version"), metadata=metadata):
        if recovery.digest(root / name) != metadata["files"][name]:
            raise ValueError("Installation files changed after backup")


def no_runner(project):
    if recovery.command(
        "docker",
        "ps",
        "-q",
        "--filter",
        f"label=com.docker.compose.project={project}",
        "--filter",
        "label=com.docker.compose.service=runner",
        capture_output=True,
        text=True,
    ).stdout.strip():
        raise ValueError(
            "Finish the explicitly invoked Runner before update or cancellation"
        )


def update(root, candidate, backup, destination, rehearsal_project):
    root, candidate, backup, destination = (
        p.resolve() for p in (root, candidate, backup, destination)
    )
    with installation_lock(root):
        if (root / STATE).exists():
            raise ValueError("Resolve the pending update before starting another")
        mapless = recovery.read_mode(root) == "mapless"
        saved_connection = not mapless and os.path.lexists(root / ".runner-connection.json")
        if not mapless and not saved_connection and not os.environ.get("VARDRMAP_API_KEY"):
            raise ValueError(
                "Connect Runner with vardrsec connect or supply a working session key in VARDRMAP_API_KEY for update diagnostics"
            )
        if backup.exists() or destination.exists():
            raise ValueError("Backup and rehearsal destinations must be new")
        if not re.fullmatch(
            r"vardrsec-restore-[a-z0-9][a-z0-9-]{0,40}", rehearsal_project
        ):
            raise ValueError("Use a separate vardrsec-restore-NAME rehearsal project")
        config, baseline = image_set(root)
        if not mapless:
            engine = recovery.command(
                "docker", "version", "--format", "{{.Server.Version}}", capture_output=True, text=True
            ).stdout.strip().split(".", 1)[0]
            if not engine.isdigit() or int(engine) < 28:
                raise ValueError("Full update rehearsals require Docker Engine 28 or later for isolated bridges")
        candidate = (candidate_set(candidate, baseline, None, mode="mapless") if mapless else
                     candidate_set(candidate, baseline, config["services"]["web"]["environment"]["AUTH_URL"]))
        project = config["name"]
        if rehearsal_project == project:
            raise ValueError("Rehearsal must use a different project")
        no_runner(project)
        verification = {}
        if saved_connection:
            import runner_connection

            record = runner_connection.inspect_connection(root)
            if record is None:
                raise ValueError("The saved connection changed before update verification")
            if record["schema_version"] == 2:
                runner_connection.verify_update_contact(root, record, project)
                verification["contact"] = record
            else:
                selected = runner_connection.for_runner(root)
                if selected is None or selected[0].project != project:
                    raise ValueError("The saved Runner connection changed before update verification")
                _, key, ca_sha256 = selected
                verification["protected_connection"] = (key, ca_sha256)
        record = {
            "schema_version": 1,
            "phase": "preparing",
            "status": "running",
            "baseline_images": baseline,
            "candidate": candidate,
            "backup": str(backup.resolve()),
            "rehearsal": str(destination.resolve()),
            "rehearsal_project": rehearsal_project,
            "project": project,
            "started_at": datetime.now(timezone.utc).isoformat(),
        }
        if mapless:
            record["mode"] = "mapless"
            record["baseline_selection_sha256"] = recovery.digest(root / ".active-images.mapless.json")
        save(root / STATE, record)
        try:
            recovery.backup(root, backup)
            metadata = recovery.validate(backup)
            record.update(
                phase="rehearsal",
                snapshot_sha256=recovery.digest(backup / "snapshot.json"),
                baseline_images=metadata["images"],
            )
            save(root / STATE, record)
            if mapless:
                recovery.restore(root, backup, destination, rehearsal_project)
            else:
                recovery.restore(
                    root, backup, destination, rehearsal_project,
                    rehearsal_port=config["services"]["proxy"]["environment"]["HTTPS_PORT"],
                )
            set_images(destination, candidate["images"], rehearsal=not mapless)
            verify_private(destination, rehearsal_project, snapshot=metadata, rehearsal=not mapless)
            recovery.compose(
                destination, "--profile", "tools", "stop", project=rehearsal_project
            )
            assert_quiesced(root, metadata, project)
            if mapless and recovery.digest(root / ".active-images.mapless.json") != record["baseline_selection_sha256"]:
                raise ValueError("Mapless image or network selection changed after backup")
            record["phase"] = "applying"
            save(root / STATE, record)
            set_images(root, candidate["images"])
            if mapless:
                verification["snapshot"] = metadata
            verify_private(root, project, **verification)
            if mapless:
                record.update(phase="complete", status="success", finished_at=datetime.now(timezone.utc).isoformat())
                save(root / ".last-update.json", record)
                (root / STATE).unlink()
                print("Mapless update verified; Runner remains stopped. Backup and stopped rehearsal retained.")
                return
            # Only now publish the normal loopback HTTPS entry point.
            record["phase"] = "publishing"
            save(root / STATE, record)
            recovery.compose(
                root,
                "up",
                "-d",
                "--no-build",
                "--pull",
                "never",
                "--force-recreate",
                "--wait",
                "--wait-timeout",
                str(WAIT_SECONDS),
                "proxy",
            )
            record.update(
                phase="complete",
                status="success",
                finished_at=datetime.now(timezone.utc).isoformat(),
            )
            save(root / ".last-update.json", record)
            (root / STATE).unlink()
            try:
                import dashboard_dispatcher_service

                dashboard_dispatcher_service.register_if_ready(root)
            except Exception as error:
                # The verified image update is complete. A startup-entry problem
                # must not turn it into a failed update or roll back live services.
                print(f"Full dispatcher registration needs attention: {error}", file=sys.stderr)
            print(
                "Update verified and started. Backup and stopped rehearsal installation retained."
            )
        except BaseException:
            record["status"] = "failed"
            try:
                save(root / STATE, record)
            except OSError:
                # The last durable phase still blocks startup if disk failure
                # prevents the status update. Closing traffic takes precedence.
                pass
            # Close traffic on any failure, including an interrupt after publication.
            for directory, name in ((root, project), (destination, rehearsal_project)):
                if directory == root and record["phase"] == "preparing":
                    continue
                if (directory / ("compose.mapless.json" if mapless else "compose.yaml")).exists():
                    try:
                        recovery.compose(
                            directory,
                            "stop",
                            *(["runner"] if mapless else ["proxy", "web", "api"]),
                            project=name,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                    except subprocess.CalledProcessError:
                        pass
            raise ValueError(
                "Update stopped. Pending record retained; cancel-update is available only before original mutation, otherwise restore the recorded backup"
            ) from None


def cancel(root):
    with installation_lock(root):
        try:
            record = json.loads((root / STATE).read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ValueError("No pending update to cancel for this installation.") from None
        if record["phase"] not in ("preparing", "rehearsal"):
            raise ValueError(
                "Original mutation may have occurred; restore the backup into a fresh installation"
            )
        mapless = recovery.read_mode(root) == "mapless"
        if record.get("mode", "full") != ("mapless" if mapless else "full"):
            raise ValueError("Pending update mode differs from this installation")
        no_runner(record["project"])
        if mapless and recovery.digest(root / ".active-images.mapless.json") != record["baseline_selection_sha256"]:
            raise ValueError("Mapless selection changed; preserve state and restore the recorded backup")
        backup = Path(record["backup"])
        if record["phase"] == "rehearsal":
            metadata = recovery.validate(backup)
            if recovery.digest(backup / "snapshot.json") != record["snapshot_sha256"]:
                raise ValueError("Recorded backup changed")
            assert_quiesced(root, metadata, record["project"])
        set_images(root, record["baseline_images"])
        if mapless:
            recovery.compose(root, "--profile", "tools", "create", "--no-build", "--pull", "never",
                             "runner", project=record["project"])
            record.update(status="cancelled", finished_at=datetime.now(timezone.utc).isoformat())
            save(root / ".last-update.json", record)
            (root / STATE).unlink()
            print("Mapless update cancelled before original mutation; baseline Runner remains stopped.")
            return
        recovery.compose(
            root,
            "up",
            "-d",
            "--no-build",
            "--pull",
            "never",
            "--wait",
            "--wait-timeout",
            str(WAIT_SECONDS),
            "db",
            "api",
            "web",
            "proxy",
        )
        record.update(
            status="cancelled", finished_at=datetime.now(timezone.utc).isoformat()
        )
        save(root / ".last-update.json", record)
        (root / STATE).unlink()
        print(
            "Update cancelled before original mutation; baseline installation resumed."
        )
