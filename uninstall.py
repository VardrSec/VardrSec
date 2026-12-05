"""Remove one local VardrSec installation and its certificate trust."""

import argparse
from contextlib import nullcontext
from dataclasses import replace
from functools import partial
import hashlib
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile

from installation_mode import read_mode, read_project
import recovery
import uninstall_docker
import uninstall_files
import uninstall_trust
import updater


def _regular(path, limit):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
            or info.st_size > limit):
        raise ValueError(f"Expected a small regular file at {path}")


def installed_project(root):
    """Use the recorded installation, even when another project is selected in the shell."""
    mode = read_mode(root)
    env = root / ".env"
    if mode == "mapless":
        if os.path.lexists(env):
            raise ValueError("Conflicting Full and Mapless state in this checkout.")
        return read_project(root) or uninstall_docker.retry_project(root) or "vardrsec"
    if os.path.lexists(root / ".active-images.mapless.json"):
        raise ValueError("The installed Mapless image selection conflicts with the mode marker.")
    if not os.path.lexists(env):
        if os.path.lexists(root / ".active-images.json"):
            raise ValueError("The Full installation is missing its .env project configuration.")
        return uninstall_docker.retry_project(root)
    _regular(env, 1024 * 1024)
    values = {}
    for line in env.read_text(encoding="utf-8-sig").splitlines():
        match = re.fullmatch(r"\s*(?:export\s+)?(\w+)\s*=(.*)", line)
        if match:
            values[match[1]] = match[2].strip()
    if not {"POSTGRES_PASSWORD", "BACKEND_JWT_SECRET", "AUTH_SECRET"} <= values.keys():
        raise ValueError("This .env does not identify a Full VardrSec installation.")
    project = values.get("COMPOSE_PROJECT_NAME", "vardrsec")
    match = re.fullmatch(r"""(['"]?)([a-z0-9][a-z0-9_-]{0,62})\1(?:\s+#.*)?""", project)
    if not match:
        raise ValueError("The stored Compose project must be a literal project name.")
    return match[2]


def exported_ca(root):
    directory = root / "trust"
    path = directory / "root.crt"
    if os.path.lexists(directory):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Expected an installation-local trust directory.")
    if not os.path.lexists(path):
        return None
    _regular(path, 65536)
    return ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii"))


def _docker_ca(container, prefix, command):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "root.crt"
        source = f"{container}:{prefix}/caddy/pki/authorities/local/root.crt"
        result = subprocess.run([*command, "cp", source, str(path)], capture_output=True,
                                text=True, timeout=30)
        if result.returncode:
            if "could not find the file" in result.stderr.lower():
                return None
            raise ValueError("Docker could not read the public certificate from the installation.")
        _regular(path, 65536)
        return ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii"))


def verified_ca(plan, exported, fingerprint, command):
    der = None
    if plan and plan.proxy_id:
        der = _docker_ca(plan.proxy_id, "/data", command)
    elif plan and plan.proxy_volume:
        with recovery._inert_volume(plan.proxy_volume, readonly=True, docker_command=command) as container:
            der = _docker_ca(container, "/state", command)
    if der is not None and exported is not None and der != exported:
        raise ValueError("The exported certificate differs from the project's proxy CA. "
                         "Reconcile the two fingerprints before uninstalling.")
    if exported is not None and der is None and not fingerprint:
        raise ValueError("Only an exported certificate remains. Supply the original install's "
                         "SHA-256 fingerprint with --ca-sha256 to verify its identity.")
    certificate = der or exported
    if fingerprint:
        if certificate is None:
            print("No public certificate remains to verify. Skipping host trust removal.")
        elif hashlib.sha256(certificate).hexdigest() != fingerprint:
            raise ValueError("The supplied fingerprint does not match the installation certificate.")
    return certificate, der is not None and der == exported


def _fingerprint(value):
    compact = value.replace(":", "").lower()
    if not re.fullmatch("[a-f0-9]{64}", compact):
        raise argparse.ArgumentTypeError("Expected a SHA-256 certificate fingerprint.")
    return compact


def _show(label, items):
    if items:
        print(f"{label}: " + ", ".join(map(str, items)))


def _powershell_command(root, action):
    helper = Path(__file__).with_name("powershell_command.ps1")
    if os.name != "nt" or not (root / helper.name).is_file() or not helper.is_file():
        return False
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run(
        [str(shell), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(helper),
         "-Action", action, "-Installation", str(root)],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise ValueError(f"Could not {action.lower()} the PowerShell command: {result.stderr.strip()}")
    return result.stdout.strip() == "registered"


def _select_pipx_runner(args):
    if args.include_pipx_runner:
        return uninstall_files.inspect_pipx_runner()
    if args.yes or args.dry_run or not (sys.stdin.isatty() and sys.stdout.isatty()):
        return False
    try:
        packages = uninstall_files.inspect_pipx_runner()
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Could not verify a separate pipx VardrRunner environment. It will be kept.")
        return False
    if packages:
        try:
            reply = input(f"Also remove the separate pipx environment ({', '.join(packages)})? [y/N] ")
        except EOFError:
            return False
        if reply.strip().lower() in ("y", "yes"):
            return packages
    return False


def uninstall(root, args):
    project = installed_project(root)
    files = uninstall_files.inspect_files(root)
    command = uninstall_docker.local_command(root) if project else None
    run_docker = partial(uninstall_docker._docker, command=command)
    docker = uninstall_docker.plan(root, project, run=run_docker) if project else None
    exported = exported_ca(root)
    registered = _powershell_command(root, "Inspect")
    print(f"Installation folder: {root}")
    if docker:
        print(f"Docker project: {project}")
        _show("Containers", docker.container_names or docker.containers)
        _show("Volumes (includes stored accounts and assessment data)", docker.volumes)
        _show("Networks", docker.networks)
        _show("Images", docker.images)
        _show("Images kept because another container uses them", docker.shared_images)
    _show("Installation files", files.files)
    _show("Source caches", files.caches)
    _show("Kept", files.retained)
    if registered:
        print("Remove the current user's vardrsec PowerShell command for this checkout.")
    pipx_runner = _select_pipx_runner(args)
    if pipx_runner:
        _show("Packages in the separate pipx VardrRunner environment", pipx_runner)
        print("The independent Runner profile (~/.vardrmap) stays on disk.")
    if exported is not None:
        print("Public CA SHA-256: " + hashlib.sha256(exported).digest().hex(":").upper())
    if exported is not None or (docker and (docker.proxy_id or docker.proxy_volume)):
        print("Remove this installation's exact CA from the host trust store.")
    if not (docker or files.files or files.caches or exported or pipx_runner or registered):
        print("No installed distribution state found.")
        return
    if args.dry_run:
        print("Preview only. No changes made.")
        return
    if not args.yes:
        try:
            confirmed = input("Permanently uninstall the items above? [y/N] ").strip().lower()
        except EOFError:
            confirmed = ""
        if confirmed not in ("y", "yes"):
            print("Uninstall cancelled.")
            return
    certificate, matches_proxy_export = verified_ca(docker, exported, args.ca_sha256, command)
    if docker:
        uninstall_docker.authorize(root, project, docker, verified_orphan_ca=matches_proxy_export, run=run_docker)
    if certificate is not None:
        uninstall_trust.remove_trust(certificate)
        # Trust is gone. Remove its local export before dismantling the proxy,
        # so a subsequent retry never needs proof from an already deleted volume.
        if exported is not None:
            (root / "trust" / "root.crt").unlink()
            files = replace(files, files=tuple(name for name in files.files if name != "trust/root.crt"))
    if docker:
        uninstall_docker.remove(root, project, expected=docker, run=run_docker)
    if pipx_runner:
        uninstall_files.remove_pipx_runner(pipx_runner)
    uninstall_files.remove_files(root, files)
    if registered:
        _powershell_command(root, "Remove")
    if docker:
        (root / uninstall_docker.RETRY).unlink(missing_ok=True)
    print("VardrSec uninstalled. The distribution checkout is available for a fresh install.")


def main(root, argv):
    parser = argparse.ArgumentParser(prog="vardrsec.py uninstall", description=__doc__)
    parser.add_argument("--installation", type=Path, metavar="FOLDER",
                        help="Uninstall an older distribution from its installation folder")
    parser.add_argument("--dry-run", action="store_true", help="Preview the installation and resources to remove")
    parser.add_argument("-y", "--yes", action="store_true", help="Skip the VardrSec uninstall confirmation")
    parser.add_argument("--include-pipx-runner", action="store_true",
                        help="Also uninstall this user's separate pipx vardrrunner package")
    parser.add_argument("--ca-sha256", type=_fingerprint, metavar="FINGERPRINT",
                        help="Verify a remaining public certificate against its originally recorded SHA-256")
    args = parser.parse_args(argv)
    if args.installation is not None:
        root = args.installation.resolve()
        if not (root.is_dir() and (root / "vardrsec.py").is_file() and (root / "versions.json").is_file()
                and any((root / name).is_file() for name in ("compose.yaml", "compose.mapless.json"))):
            parser.error("--installation must point to a VardrSec installation folder")
    if os.path.lexists(root / "snapshot.json"):
        parser.error("This folder contains a recovery snapshot. Select the installed checkout.")
    lock = root / ".update-lock"
    if os.path.lexists(lock):
        _regular(lock, 1024)
    try:
        with nullcontext() if args.dry_run else updater.installation_lock(root):
            uninstall(root, args)
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(f"Uninstall stopped: {error}. Correct the problem and rerun uninstall.") from None
