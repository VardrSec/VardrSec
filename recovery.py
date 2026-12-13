"""Quiesced, portable snapshots and restore into an empty Compose installation."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone

from installation_mode import MARKER, compose_files, read_mode, read_project

LEGACY_FILES = (
    ".env",
    "compose.yaml",
    "Caddyfile",
    "versions.json",
    "vardrsec.py",
    "recovery.py",
)
UPDATE_FILES = LEGACY_FILES + ("updater.py",)
CRYPTO_FILES = UPDATE_FILES + ("backup_crypto.py",)
FILES = CRYPTO_FILES + ("database_roles.py",)
FULL_FILES = FILES + (
    "installation_mode.py", "compose.local-worker.json", "compose.worker.json",
    "worker_cli.py", "worker_compose_inventory.py", "worker_host.py",
    "worker_host_persistent.py", "worker_host_sequence.py", "worker_launch.py",
    "worker_lifecycle_intent.py", "worker_runtime.py", "worker_secrets.py",
    "worker_volumes.py",
)
MAPLESS_FILES = (
    "compose.mapless.json", "versions.json", "vardrsec.py", "recovery.py",
    "updater.py", "backup_crypto.py", "installation_mode.py", "compose.local-worker.json", MARKER,
)
LAUNCHER_FILES = ("install.ps1", "install.sh", "runner.ps1", "runner.sh")
POWERSHELL_COMMAND = "powershell_command.ps1"
LINUX_COMMAND = "linux_command.py"
COMMAND_HELPERS = (POWERSHELL_COMMAND, LINUX_COMMAND)
REPORTING_HELPERS = ("distribution_health.py", "distribution_version.py", "distribution_probe.py")
REPORTING_FILES = REPORTING_HELPERS + ("VERSION",)
CONNECTION_FILES = ("credential_store.py", "runner_connection.py", "connection_runtime.py", "connection_transport.py")
ONBOARDING_FILES = ("worker_prepare.py", "worker_job.py", "worker_build.py")
DIAGNOSTIC_FILES = ("diagnostic_handoff.py", "diagnostic_runtime.py")
TRUST_HELPERS = ("windows_trust.py", "ubuntu_trust.py")
UNINSTALL_FILES = ("uninstall.py", "uninstall_docker.py", "uninstall_files.py", "uninstall_trust.py")
VOLUMES = {
    "runner-state": ("runner", "/home/runner/.vardrmap"),
    "proxy-data": ("proxy", "/data"),
    "proxy-config": ("proxy", "/config"),
}
SERVICES = {"db", "api", "web", "proxy", "runner"}
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
PERSISTED_ENV = {
    "db": ("POSTGRES_PASSWORD",),
    "api": ("DATABASE_URL", "BACKEND_JWT_SECRET", "ALLOWED_ORIGINS"),
    "web": ("AUTH_SECRET", "BACKEND_JWT_SECRET", "AUTH_URL"),
    "proxy": ("HTTPS_PORT",),
}


def command(*args, **kwargs):
    return subprocess.run(args, check=kwargs.pop("check", True), **kwargs)


def compose(root, *args, project=None, **kwargs):
    flags = [part for path in compose_files(root) for part in ("-f", str(path))]
    project = project or read_project(root)
    if project:
        flags += ["-p", project]
    return command("docker", "compose", *flags, *args, cwd=root, **kwargs)


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


@contextmanager
def open_input_directory(path):
    """Keep a selected directory stable while reading its input entries."""
    if os.name != "nt":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            yield descriptor
        finally:
            os.close(descriptor)
        return

    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL
    # Open the directory itself and omit FILE_SHARE_DELETE to prevent a rename
    # or replacement while Python opens its children.
    handle = create(str(path), 0x80, 0x3, None, 3, 0x02200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        info = (wintypes.DWORD * 2)()
        attributes = kernel.GetFileInformationByHandleEx
        attributes.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
        attributes.restype = wintypes.BOOL
        if not attributes(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not info[0] & 0x10 or info[0] & 0x400:
            raise ValueError("Expected a directory without a reparse point")
        yield None
    finally:
        close(handle)


@contextmanager
def open_regular(path, *, directory_fd=None):
    """Open the checked regular file once and expose only that descriptor."""
    if directory_fd is None:
        before = os.lstat(path)
    else:
        before = os.stat(path, dir_fd=directory_fd, follow_symlinks=False)
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or getattr(before, "st_file_attributes", 0) & 0x400):
        raise ValueError("Expected a single-link regular input file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags, dir_fd=directory_fd)
    with os.fdopen(descriptor, "rb") as source:
        opened = os.fstat(source.fileno())
        if not os.path.samestat(before, opened) or opened.st_nlink != 1:
            raise ValueError("Input file changed before staging")
        yield source
        after = os.fstat(source.fileno())
        if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (
            opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns
        ):
            raise ValueError("Input file changed during staging")


def private_write(path, data):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(data)


def json_write(path, data):
    private_write(path, (json.dumps(data, indent=2, sort_keys=True) + "\n").encode())


def inspect(container):
    return json.loads(
        command("docker", "inspect", container, capture_output=True, text=True).stdout
    )[0]


def container(root, service, project=None):
    ids = compose(
        root, "ps", "-a", "-q", service, project=project, capture_output=True, text=True
    ).stdout.split()
    # Compose --all includes retained `compose run` containers. They are not the
    # canonical service whose image and persistent mounts a snapshot must use.
    services = []
    for identifier in ids:
        info = inspect(identifier)
        labels = (info.get("Config") or {}).get("Labels") or {}
        if (labels.get("com.docker.compose.oneoff") not in ("True", "False")
            or labels.get("com.docker.compose.service") != service
            or (project is not None and labels.get("com.docker.compose.project") != project)):
            raise ValueError(f"Expected exactly one {service} container")
        if labels["com.docker.compose.oneoff"] == "False":
            services.append(info)
    if len(services) != 1:
        raise ValueError(f"Expected exactly one {service} container")
    return services[0]


def volume_name(info, destination):
    return next(
        m["Name"]
        for m in info["Mounts"]
        if m["Type"] == "volume" and m["Destination"] == destination
    )


def sql(root, statement, project=None):
    return compose(
        root,
        "exec",
        "-T",
        "db",
        "psql",
        "-X",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "vardrmap",
        "-d",
        "vardrmap",
        "-At",
        "-c",
        statement,
        project=project,
        capture_output=True,
        text=True,
    ).stdout.strip()


def database_fingerprint(root, project=None):
    # Hash sorted row digests inside PostgreSQL: no row values reach backup logs.
    tables = sql(
        root,
        "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
        project,
    ).splitlines()
    result = {}
    for table in tables:
        quoted = '"' + table.replace('"', '""') + '"'
        rows = sql(
            root,
            f"SET timezone='UTC'; SELECT encode(sha256(convert_to(row_to_json(t)::text,'UTF8')),'hex') FROM public.{quoted} t ORDER BY 1",
            project,
        )
        result[table] = hashlib.sha256(rows.encode()).hexdigest()
    result["_sequences"] = hashlib.sha256(
        sql(
            root,
            "SELECT sequencename,last_value FROM pg_sequences WHERE schemaname='public' ORDER BY sequencename",
            project,
        ).encode()
    ).hexdigest()
    return result


def _state_member_name(member):
    name = PurePosixPath(member.name)
    if (not member.name or name.is_absolute() or ".." in name.parts
            or not (member.isfile() or member.isdir())
            or (str(name) == "." and not member.isdir())):
        raise ValueError("State archive contains a link, special file or unsafe path")
    return str(name)


def _check_state_members(archive):
    seen = set()
    for member in archive:
        name = _state_member_name(member)
        if name in seen:
            raise ValueError("State archive contains a duplicate path")
        seen.add(name)


def safe_archive(path):
    with tarfile.open(path, "r:gz") as archive:
        _check_state_members(archive)


def _safe_stream(stream):
    position = stream.tell()
    try:
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            _check_state_members(archive)
    finally:
        stream.seek(position)


@contextmanager
def _inert_volume(volume, *, readonly, docker_command=("docker",)):
    """Mount a volume for Docker's archive API; never start component image code."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", volume):
        raise ValueError("Invalid Docker volume name")
    found = json.loads(command(*docker_command, "volume", "inspect", volume,
                               capture_output=True, text=True, timeout=20).stdout)
    if len(found) != 1 or found[0].get("Name") != volume:
        raise ValueError("Expected one existing state volume")
    nonce = secrets.token_hex(16)
    name = f"vardrsec-inert-volume-{nonce}"
    # Untagged scratch import avoids tag collisions; its nonce prevents image reuse.
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as archive:
        marker = tarfile.TarInfo(".vardrsec-inert")
        marker.mode = 0o400
        marker.size = len(nonce)
        archive.addfile(marker, io.BytesIO(nonce.encode()))
    image = identifier = None
    try:
        imported = command(*docker_command, "import", "-", input=layer.getvalue(),
                           capture_output=True, timeout=120).stdout.decode().strip()
        if not IMAGE_ID.fullmatch(imported):
            raise ValueError("Could not identify inert volume image")
        image = imported
        mount = f"type=volume,source={volume},target=/state,volume-nocopy"
        if readonly:
            mount += ",readonly"
        result = command(*docker_command, "create", "--name", name, "--network", "none",
                         "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                         "--mount", mount, "--entrypoint", "/__vardrsec_never_start__",
                         image, capture_output=True, text=True, timeout=30)
        created = result.stdout.strip()
        if not re.fullmatch(r"[0-9a-f]{64}", created):
            raise ValueError("Could not identify inert volume container")
        identifier = created
        yield identifier
    finally:
        cleanup_failed = False
        for operation in ((("rm", identifier) if identifier else None),
                          (("image", "rm", image) if image else None)):
            if operation is None:
                continue
            try:
                result = command(*docker_command, *operation, check=False, capture_output=True, timeout=30)
                cleanup_failed |= result.returncode != 0
            except (OSError, subprocess.SubprocessError):
                cleanup_failed = True
        if cleanup_failed:
            raise RuntimeError("Could not remove inert Docker volume helper resources")


def _docker_copy_from(container, output):
    process = subprocess.Popen(["docker", "cp", "-a", f"{container}:/state/.", "-"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        with gzip.GzipFile(fileobj=output, mode="wb") as compressed:
            shutil.copyfileobj(process.stdout, compressed)
        process.stdout.close()
        if process.wait() != 0:
            raise ValueError("Could not archive state volume")
    except BaseException:
        if process.poll() is None:
            process.kill()
        process.wait()
        raise


def _docker_copy_to(container, source):
    process = subprocess.Popen(["docker", "cp", "-a", "-", f"{container}:/"],
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    try:
        with tarfile.open(fileobj=source, mode="r:gz") as incoming:
            with tarfile.open(fileobj=process.stdin, mode="w|") as outgoing:
                for member in incoming:
                    name = _state_member_name(member)
                    member.name = "state" if name == "." else f"state/{name}"
                    outgoing.addfile(member, incoming.extractfile(member) if member.isfile() else None)
        process.stdin.close()
        if process.wait() != 0:
            raise ValueError("Could not restore state volume")
    except BaseException:
        try:
            if process.poll() is None:
                process.kill()
        finally:
            try:
                process.stdin.close()
            except OSError:
                pass
            process.wait()
        raise


def volume_stream(volume, action, stream):
    if action not in ("backup", "restore"):
        raise ValueError("Unsupported state volume action")
    if action == "restore":
        _safe_stream(stream)  # Refuse the entire archive before Docker can write any member.
    with _inert_volume(volume, readonly=action == "backup") as container:
        if action == "backup":
            _docker_copy_from(container, stream)
        else:
            _docker_copy_to(container, stream)


def volume_fingerprint(volume):
    with _inert_volume(volume, readonly=True) as container:
        process = subprocess.Popen(["docker", "cp", "-a", f"{container}:/state/.", "-"],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            rows = {}
            with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                for member in archive:
                    name = _state_member_name(member)
                    if name in rows:
                        raise ValueError("State volume contains a duplicate path")
                    content = ""
                    if member.isfile():
                        digest = hashlib.sha256()
                        source = archive.extractfile(member)
                        for chunk in iter(lambda: source.read(1024 * 1024), b""):
                            digest.update(chunk)
                        content = digest.hexdigest()
                    kind = stat.S_IFREG if member.isfile() else stat.S_IFDIR
                    rows[name] = [name, member.uid, member.gid, kind | member.mode, content]
            process.stdout.close()
            if process.wait() != 0 or "." not in rows:
                raise ValueError("Could not fingerprint state volume")
        except BaseException:
            if process.poll() is None:
                process.kill()
            process.wait()
            raise
    digest = hashlib.sha256()
    for name in [".", *sorted((name for name in rows if name != "."), key=PurePosixPath)]:
        digest.update((json.dumps(rows[name], separators=(",", ":")) + "\n").encode())
    return digest.hexdigest()


def export_images(images, path):
    with gzip.open(path, "wb", compresslevel=1) as output:
        with subprocess.Popen(
            ["docker", "image", "save", *sorted(set(images.values()))],
            stdout=subprocess.PIPE,
        ) as process:
            shutil.copyfileobj(process.stdout, output)
            if process.wait() != 0:
                raise ValueError("Could not export recovery images")


def load_images(backup_path, metadata):
    with gzip.open(backup_path / "images.tar.gz", "rb") as source:
        with subprocess.Popen(
            ["docker", "image", "load", "--quiet"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
        ) as process:
            shutil.copyfileobj(source, process.stdin)
            process.stdin.close()
            if process.wait() != 0:
                raise ValueError("Could not load recovery images")
    for image in metadata["images"].values():
        command("docker", "image", "inspect", image, stdout=subprocess.DEVNULL)


def launcher_files(root):
    present = tuple(name for name in LAUNCHER_FILES if os.path.lexists(root / name))
    if present and (present != LAUNCHER_FILES or any(
        (root / name).is_symlink() or not (root / name).is_file() for name in present
    )):
        raise ValueError("Installation launchers must be a complete regular-file set")
    for name in COMMAND_HELPERS:
        helper = root / name
        if os.path.lexists(helper):
            info = helper.lstat()
            if (not stat.S_ISREG(info.st_mode)
                    or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise ValueError(f"{name} must be a regular file")
            present += (name,)
    return present


def uninstall_files(root):
    present = tuple(name for name in UNINSTALL_FILES if os.path.lexists(root / name))
    if present and (present != UNINSTALL_FILES or any(
        (root / name).is_symlink() or not (root / name).is_file() for name in present
    )):
        raise ValueError("Uninstall helpers must be a complete regular-file set")
    return present


def _reporting_file(path):
    info = path.lstat()
    limit = 4096 if path.name == "VERSION" else 1024 * 1024
    if (not stat.S_ISREG(info.st_mode) or path.is_symlink()
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or info.st_size > limit):
        raise ValueError(f"{path.name} must be a bounded regular file")


def reporting_files(root):
    """Carry available reporters without making them mandatory in older restores."""
    present = tuple(name for name in REPORTING_FILES if os.path.lexists(root / name))
    if set(present).intersection(REPORTING_HELPERS) and not set(REPORTING_HELPERS).issubset(present):
        raise ValueError("Reporting helpers must be complete")
    for name in present:
        _reporting_file(root / name)
    return present


def connection_files(root):
    """Carry connection code, never the host's credential binding or secret."""
    present = tuple(name for name in CONNECTION_FILES if os.path.lexists(root / name))
    if present and present != CONNECTION_FILES:
        raise ValueError("Connection helpers must be complete")
    if present and not set(REPORTING_HELPERS).issubset(reporting_files(root)):
        raise ValueError("Connection helpers require the reporting helpers")
    for name in present:
        _reporting_file(root / name)
    return present


def onboarding_files(root):
    present = tuple(name for name in ONBOARDING_FILES if os.path.lexists(root / name))
    if present and (present != ONBOARDING_FILES or any(
        (root / name).is_symlink() or not (root / name).is_file() for name in present
    )):
        raise ValueError("Managed onboarding helpers must be a complete regular-file set")
    diagnostic = tuple(name for name in DIAGNOSTIC_FILES if os.path.lexists(root / name))
    if diagnostic:
        if diagnostic != DIAGNOSTIC_FILES or present != ONBOARDING_FILES:
            raise ValueError("Full diagnostic helpers require complete managed onboarding helpers")
        for name in diagnostic:
            _reporting_file(root / name)
        present += diagnostic
    for name in TRUST_HELPERS:
        try:
            info = (root / name).lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError(f"Trust helper {name} must be a regular file")
        present += (name,)
    return present


def backup_mapless(root, destination):
    destination = destination.resolve()
    if destination.exists():
        raise ValueError("Backup destination must not exist")
    configuration = json.loads(compose(
        root, "--profile", "tools", "config", "--format", "json",
        capture_output=True, text=True,
    ).stdout)
    if set(configuration["services"]) != {"runner"} or configuration["services"]["runner"].get("environment"):
        raise ValueError("Mapless backup requires the uninjected Runner-only model")
    project = configuration["name"]
    if command("docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}",
               "--filter", "label=com.docker.compose.service=runner",
               capture_output=True, text=True).stdout.strip():
        raise ValueError("Finish or stop the explicitly invoked Runner before backup")
    compose(root, "--profile", "tools", "create", "--no-build", "runner")
    info = container(root, "runner", project)
    images = {"runner": info["Image"]}
    if not IMAGE_ID.fullmatch(images["runner"]):
        raise ValueError("Snapshot must pin the Runner image ID")
    volume = volume_name(info, VOLUMES["runner-state"][1])
    destination.mkdir(parents=True, mode=0o700)
    for name in MAPLESS_FILES + launcher_files(root) + uninstall_files(root) + reporting_files(root) + connection_files(root):
        private_write(destination / name, (root / name).read_bytes())
    archive = destination / "runner-state.tar.gz"
    with archive.open("xb") as output:
        volume_stream(volume, "backup", output)
    safe_archive(archive)
    fingerprints = {"runner-state": volume_fingerprint(volume)}
    export_images(images, destination / "images.tar.gz")
    for path in destination.iterdir():
        path.chmod(0o600)
    json_write(destination / "snapshot.json", {
        "schema_version": 6, "mode": "mapless",
        "created_at": datetime.now(timezone.utc).isoformat(), "project": project,
        "images": images, "volumes": fingerprints,
        "last_update": json.loads((root / ".last-update.json").read_text(encoding="utf-8"))
        if (root / ".last-update.json").exists() else None,
        "files": {path.name: digest(path) for path in destination.iterdir()},
    })
    print("Mapless backup completed. Runner remains stopped. Treat the bundle as private key material.")


def restore_mapless(backup_path, destination, project, metadata):
    load_images(backup_path, metadata)
    compose(destination, "--profile", "tools", "create", "--no-build", "runner", project=project)
    volume = volume_name(container(destination, "runner", project), VOLUMES["runner-state"][1])
    with (backup_path / "runner-state.tar.gz").open("rb") as source:
        volume_stream(volume, "restore", source)
    if volume_fingerprint(volume) != metadata["volumes"]["runner-state"]:
        raise ValueError("Restored Runner contents or ownership differ")
    json_write(destination / "restore-receipt.json", {
        "snapshot_sha256": digest(backup_path / "snapshot.json"), "project": project,
        "mode": "mapless", "runner_state_verified": True,
    })
    print("Mapless restore verified in a separate installation. Runner remains stopped; review recovered credentials before explicit use.")


def backup(root, destination):
    if read_mode(root) == "mapless":
        return backup_mapless(root, destination)
    destination = destination.resolve()
    if destination.exists():
        raise ValueError("Backup destination must not exist")
    configuration = json.loads(
        compose(
            root, "config", "--format", "json", capture_output=True, text=True
        ).stdout
    )
    # A copied .env must reproduce the running secrets and public address. Refuse
    # stale files or shell-only overrides rather than silently creating a broken
    # portable snapshot. Never put the compared values into an exception.
    file_env = {
        k: v
        for k, v in os.environ.items()
        if k
        not in {
            "POSTGRES_PASSWORD",
            "POSTGRES_APP_PASSWORD",
            "BACKEND_JWT_SECRET",
            "AUTH_SECRET",
            "HTTPS_PORT",
        }
    }
    from_file = json.loads(
        compose(
            root,
            "config",
            "--format",
            "json",
            env=file_env,
            capture_output=True,
            text=True,
        ).stdout
    )
    for service, names in PERSISTED_ENV.items():
        runtime = dict(
            v.split("=", 1)
            for v in container(root, service)["Config"]["Env"]
            if "=" in v
        )
        for name in names:
            expected = configuration["services"][service]["environment"][name]
            if expected != from_file["services"][service]["environment"][
                name
            ] or expected != runtime.get(name):
                raise ValueError(
                    f"Persist the matching {service} {name} configuration before backup"
                )
    project = configuration["name"]
    for service in ("runner", "managed-worker"):
        running_runners = command(
            "docker",
            "ps",
            "-q",
            "--filter",
            f"label=com.docker.compose.project={project}",
            "--filter",
            f"label=com.docker.compose.service={service}",
            capture_output=True,
            text=True,
        ).stdout.strip()
        if running_runners:
            raise ValueError("Finish or stop the explicitly invoked Runner or managed worker before backup")
    # Do not restart applications automatically after the snapshot.
    compose(root, "stop", "proxy", "web", "api")
    compose(root, "up", "-d", "--no-build", "--wait", "db")
    compose(root, "create", "--no-build", "runner")
    infos = {name: container(root, name) for name in SERVICES}
    images = {name: info["Image"] for name, info in infos.items()}
    destination.mkdir(parents=True, mode=0o700)
    for name in FULL_FILES + ((MARKER,) if (root / MARKER).exists() else ()) + launcher_files(root) + onboarding_files(root) + uninstall_files(root) + reporting_files(root) + connection_files(root):
        private_write(destination / name, (root / name).read_bytes())
    for name, (service, mount) in VOLUMES.items():
        path = destination / f"{name}.tar.gz"
        with path.open("xb") as output:
            volume_stream(volume_name(infos[service], mount), "backup", output)
        path.chmod(0o600)
        safe_archive(path)
    fingerprints = {
        name: volume_fingerprint(volume_name(infos[service], mount))
        for name, (service, mount) in VOLUMES.items()
    }
    fingerprint = database_fingerprint(root)
    with (destination / "database.dump").open("xb") as output:
        compose(
            root,
            "exec",
            "-T",
            "db",
            "pg_dump",
            "-Fc",
            "--no-owner",
            "--no-acl",
            "-U",
            "vardrmap",
            "-d",
            "vardrmap",
            stdout=output,
        )
    # Carry exact images as well as IDs; recovery must not resolve mutable tags.
    export_images(images, destination / "images.tar.gz")
    for file in destination.iterdir():
        file.chmod(0o600)
    metadata = {
        "schema_version": 5,
        "mode": "full",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "project": project,
        "images": images,
        "database": fingerprint,
        "volumes": fingerprints,
        "last_update": json.loads(
            (root / ".last-update.json").read_text(encoding="utf-8")
        )
        if (root / ".last-update.json").exists()
        else None,
        "files": {p.name: digest(p) for p in destination.iterdir()},
    }
    json_write(destination / "snapshot.json", metadata)
    print(
        "Backup completed. Applications remain stopped. Treat the entire unencrypted bundle as private key material."
    )


def snapshot_files(version, *, metadata=None):
    """The exact installation files covered by a supported snapshot format."""
    scripts = {1: LEGACY_FILES, 2: UPDATE_FILES, 3: CRYPTO_FILES, 4: FILES,
               5: FULL_FILES, 6: MAPLESS_FILES}.get(version)
    if scripts is None:
        raise ValueError("Unsupported snapshot version")
    recorded = set((metadata or {}).get("files", {}))
    if recorded.intersection(UNINSTALL_FILES):
        if version not in (5, 6) or not set(UNINSTALL_FILES).issubset(recorded):
            raise ValueError("Snapshot uninstall helpers must be complete")
        scripts += UNINSTALL_FILES
    if version == 5 and MARKER in recorded:
        scripts += (MARKER,)
    if recorded.intersection(LAUNCHER_FILES):
        if version not in (5, 6) or not set(LAUNCHER_FILES).issubset(recorded):
            raise ValueError("Snapshot launchers must be complete")
        scripts += LAUNCHER_FILES
    if recorded.intersection(COMMAND_HELPERS):
        if version not in (5, 6):
            raise ValueError("Command helpers require a Full or Mapless snapshot")
        scripts += tuple(name for name in COMMAND_HELPERS if name in recorded)
    if recorded.intersection(REPORTING_FILES):
        if version not in (5, 6):
            raise ValueError("Reporting files require a Full or Mapless snapshot")
        if recorded.intersection(REPORTING_HELPERS) and not set(REPORTING_HELPERS).issubset(recorded):
            raise ValueError("Snapshot reporting helpers must be complete")
        scripts += tuple(name for name in REPORTING_FILES if name in recorded)
    if recorded.intersection(CONNECTION_FILES):
        if version not in (5, 6) or not set(CONNECTION_FILES).issubset(recorded):
            raise ValueError("Snapshot connection helpers must be complete in a Full or Mapless snapshot")
        if not set(REPORTING_HELPERS).issubset(recorded):
            raise ValueError("Snapshot connection helpers require the reporting helpers")
        scripts += CONNECTION_FILES
    if recorded.intersection(ONBOARDING_FILES):
        if version != 5 or not set(ONBOARDING_FILES).issubset(recorded):
            raise ValueError("Snapshot managed onboarding helpers must be complete")
        scripts += ONBOARDING_FILES
    if recorded.intersection(DIAGNOSTIC_FILES):
        if version != 5 or not set(DIAGNOSTIC_FILES + ONBOARDING_FILES).issubset(recorded):
            raise ValueError("Snapshot Full diagnostic helpers must be complete")
        scripts += DIAGNOSTIC_FILES
    if recorded.intersection(TRUST_HELPERS):
        if version != 5:
            raise ValueError("Trust helpers belong to a Full snapshot")
        scripts += tuple(name for name in TRUST_HELPERS if name in recorded)
    return scripts


def validate(backup_path):
    metadata = json.loads((backup_path / "snapshot.json").read_text(encoding="utf-8"))
    version = metadata.get("schema_version")
    scripts = snapshot_files(version, metadata=metadata)
    mapless = version == 6
    if version in (5, 6) and metadata.get("mode") != ("mapless" if mapless else "full"):
        raise ValueError("Snapshot mode does not match its format")
    volumes = {"runner-state": VOLUMES["runner-state"]} if mapless else VOLUMES
    services = {"runner"} if mapless else SERVICES
    required = (
        set(scripts)
        | ({"images.tar.gz"} if mapless else {"database.dump", "images.tar.gz"})
        | {f"{name}.tar.gz" for name in volumes}
    )
    if mapless and "database" in metadata:
        raise ValueError("Mapless snapshot cannot contain a database")
    if set(metadata.get("files", {})) != required:
        raise ValueError("Unsupported or incomplete snapshot")
    if set(metadata.get("images", {})) != services or not all(
        IMAGE_ID.fullmatch(i) for i in metadata["images"].values()
    ):
        raise ValueError("Snapshot must pin every service to a local image ID")
    if set(metadata.get("volumes", {})) != set(volumes):
        raise ValueError("Snapshot lacks state volume fingerprints")
    for name in required:
        path = backup_path / name
        if name in REPORTING_FILES + CONNECTION_FILES:
            _reporting_file(path)
        if path.is_symlink() or digest(path) != metadata["files"][name]:
            raise ValueError(f"Snapshot integrity check failed: {name}")
    if version in (5, 6) and read_mode(backup_path) != metadata["mode"]:
        raise ValueError("Snapshot installation marker does not match its mode")
    for name in volumes:
        safe_archive(backup_path / f"{name}.tar.gz")
    return metadata


def available_subnet(requested=None, *, reserved=()):
    """Reuse the restore selector without changing any existing Docker network."""
    networks = command(
        "docker", "network", "ls", "-q", capture_output=True, text=True
    ).stdout.split()
    import ipaddress

    occupied = [ipaddress.ip_network(value, strict=True) for value in reserved]
    if networks:
        for network in json.loads(
            command(
                "docker",
                "network",
                "inspect",
                *networks,
                capture_output=True,
                text=True,
            ).stdout
        ):
            occupied.extend(
                ipaddress.ip_network(c["Subnet"])
                for c in network["IPAM"].get("Config") or []
                if c.get("Subnet")
            )
    if requested is not None:
        subnet = ipaddress.ip_network(requested, strict=True)
        if any(subnet.overlaps(n) for n in occupied if n.version == subnet.version):
            raise ValueError("Selected Runner subnet overlaps an existing Docker network; choose an unused subnet")
        return subnet
    subnet = next(
        (
            ipaddress.ip_network(f"172.30.{i}.0/24")
            for i in range(100, 240)
            if not any(
                ipaddress.ip_network(f"172.30.{i}.0/24").overlaps(n)
                for n in occupied
                if n.version == 4
            )
        ),
        None,
    )
    if subnet is None:
        raise ValueError("No unused restore bridge subnet available")
    return subnet


def rehearsal_configuration(port):
    """Use fresh service credentials even when Compose inherits production shell overrides."""
    if not re.fullmatch(r"[0-9]{1,5}", str(port)) or not 1 <= int(port) <= 65535:
        raise ValueError("Invalid rehearsal HTTPS port")
    env = {key: secrets.token_hex(32) for key in (
        "POSTGRES_PASSWORD", "POSTGRES_APP_PASSWORD", "BACKEND_JWT_SECRET", "AUTH_SECRET"
    )}
    env["HTTPS_PORT"] = str(port)
    services = {
        "db": {"POSTGRES_PASSWORD": env["POSTGRES_PASSWORD"]},
        "api": {
            "DATABASE_URL": f"postgresql://vardrmap_app:{env['POSTGRES_APP_PASSWORD']}@db/vardrmap?sslmode=disable",
            "BACKEND_JWT_SECRET": env["BACKEND_JWT_SECRET"],
        },
        "web": {"AUTH_SECRET": env["AUTH_SECRET"], "BACKEND_JWT_SECRET": env["BACKEND_JWT_SECRET"]},
        "runner": {"VARDRMAP_API_KEY": ""},
    }
    return env, services


@contextmanager
def staged_snapshot(backup_path, directory):
    """Copy untrusted input before validating the exact bytes used by recovery."""
    with (
        tempfile.TemporaryDirectory(prefix=".vardrsec-snapshot-", dir=directory) as temporary,
        open_input_directory(backup_path) as directory_fd,
    ):
        staging = Path(temporary)

        def selected_file(name):
            path = backup_path / name if directory_fd is None else name
            return open_regular(path, directory_fd=directory_fd)

        with selected_file("snapshot.json") as source:
            raw = source.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("Snapshot manifest exceeds its size limit")
        metadata = json.loads(raw)
        if not isinstance(metadata, dict) or not isinstance(metadata.get("files"), dict):
            raise ValueError("Unsupported or incomplete snapshot")
        scripts = snapshot_files(metadata.get("schema_version"), metadata=metadata)
        candidates = set(scripts) | {"database.dump", "images.tar.gz"}
        candidates.update(f"{name}.tar.gz" for name in VOLUMES)
        if not set(metadata["files"]) <= candidates:
            raise ValueError("Unsupported snapshot file")
        private_write(staging / "snapshot.json", raw)
        for name in sorted(metadata["files"]):
            with selected_file(name) as source:
                descriptor = os.open(staging / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "wb") as output:
                    shutil.copyfileobj(source, output, length=1024 * 1024)
        yield staging, validate(staging)


def restore(root, backup_path, destination, project, *, rehearsal_port=None):
    backup_path, destination = backup_path.resolve(), destination.resolve()
    if destination.exists():
        raise ValueError("Restore destination must not exist")
    with staged_snapshot(backup_path, destination.parent) as (verified, metadata):
        _restore(verified, metadata, destination, project, rehearsal_port)


def _restore(backup_path, metadata, destination, project, rehearsal_port):
    if not re.fullmatch(r"vardrsec-restore-[a-z0-9][a-z0-9-]{0,40}", project):
        raise ValueError("Use a separate vardrsec-restore-NAME project")
    if destination.exists():
        raise ValueError("Restore destination must not exist")
    for resource in ("container", "volume", "network"):
        args = [
            "docker",
            resource,
            "ls",
            "-q",
            "--filter",
            f"label=com.docker.compose.project={project}",
        ]
        if resource == "container":
            args.insert(3, "-a")
        if command(*args, capture_output=True, text=True).stdout.strip():
            raise ValueError(
                "Restore project already has resources; refusing to overwrite"
            )
    mapless = metadata["schema_version"] == 6
    rehearsal = rehearsal_port is not None
    if rehearsal:
        if mapless:
            raise ValueError("Full rehearsal configuration requires a Full snapshot")
        rehearsal_env, service_env = rehearsal_configuration(rehearsal_port)
    destination.mkdir(parents=True, mode=0o700)
    scripts = snapshot_files(metadata["schema_version"], metadata=metadata)
    for name in scripts:
        if rehearsal and name == ".env":
            private_write(destination / name, "".join(f"{k}={v}\n" for k, v in rehearsal_env.items()).encode())
        else:
            private_write(destination / name, (backup_path / name).read_bytes())
        if name in ("install.sh", "runner.sh"):
            (destination / name).chmod(0o700)
    # This public routing file is bind-mounted into a capability-restricted
    # container with a different UID. Secrets stay in .env and state volumes.
    if not mapless:
        (destination / "Caddyfile").chmod(0o644)
    if metadata.get("last_update") is not None:
        json_write(destination / ".last-update.json", metadata["last_update"])
    active_images = {
        "services": {name: {"image": image} for name, image in metadata["images"].items()}
    }
    if mapless:
        active_images["name"] = project
        active_images["networks"] = {"runner": {"ipam": {"config": [{"subnet": str(available_subnet())}]}}}
    else:
        subnet = available_subnet()
        database_subnet = available_subnet(reserved=(subnet,))
        runner_subnet = available_subnet(reserved=(subnet, database_subnet))
        active_images["networks"] = {
            name: {"ipam": {"config": [{"subnet": str(selected)}]}}
            for name, selected in (("database", database_subnet), ("runner", runner_subnet))
        }
        if rehearsal:
            for name in ("application", "database", "runner"):
                active_images["networks"].setdefault(name, {}).update({
                    "internal": True,
                    "driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated",
                                    "com.docker.network.bridge.gateway_mode_ipv6": "isolated"},
                })
            for name, values in service_env.items():
                active_images["services"][name]["environment"] = values
    json_write(
        destination / (".active-images.mapless.json" if mapless else ".active-images.json"),
        active_images,
    )
    if mapless:
        restore_mapless(backup_path, destination, project, metadata)
        return
    # An explicit different network permits retention of the stopped source stack.
    prefix = str(subnet.network_address).rsplit(".", 1)[0]
    with (destination / ".env").open("a", encoding="utf-8") as output:
        output.write(
            f"\nCOMPOSE_PROJECT_NAME={project}\nAPPLICATION_SUBNET={subnet}\nAPPLICATION_IP_RANGE={prefix}.128/25\nPROXY_IP={prefix}.2\n"
        )
    # Load before creating services; no pull/build or current development tag is used.
    load_images(backup_path, metadata)
    (destination / "trust").mkdir()
    compose(destination, "--profile", "tools", "create", "--no-build", project=project)
    # The rehearsal checks migrations against the restored database. Runner
    # and Caddy must start with fresh state, including a new private CA.
    for name, (service, mount) in (() if rehearsal else VOLUMES.items()):
        volume = volume_name(container(destination, service, project), mount)
        with (backup_path / f"{name}.tar.gz").open("rb") as source:
            volume_stream(volume, "restore", source)
        if (
            volume_fingerprint(volume)
            != metadata["volumes"][name]
        ):
            raise ValueError(f"Restored {name} contents or ownership differ")
    compose(destination, "up", "-d", "--no-build", "--wait", "db", project=project)
    with (backup_path / "database.dump").open("rb") as source:
        compose(
            destination,
            "exec",
            "-T",
            "db",
            "pg_restore",
            "--exit-on-error",
            "--no-owner",
            "--no-acl",
            "-U",
            "vardrmap",
            "-d",
            "vardrmap",
            project=project,
            stdin=source,
        )
    # pg_restore --no-owner leaves the data owned by the administrator.
    import database_roles

    database_roles.restore_role(destination, project)
    if database_fingerprint(destination, project) != metadata["database"]:
        raise ValueError(
            "Restored database fingerprint differs; applications remain stopped"
        )
    json_write(
        destination / "restore-receipt.json",
        {
            "snapshot_sha256": digest(backup_path / "snapshot.json"),
            "project": project,
            "database_verified": True,
        },
    )
    if rehearsal:
        print("Rehearsal database restored and verified with fresh Runner and proxy state.")
    else:
        print(
            "Restore verified in a separate installation. Applications remain stopped; review recovered credentials before explicit startup."
        )
