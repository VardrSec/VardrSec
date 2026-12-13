"""Remove one local VardrSec installation, with optional host CA trust removal."""

import argparse
from contextlib import nullcontext
from dataclasses import replace
from functools import partial
import hashlib
import os
from pathlib import Path
import re
import shutil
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

# Older restored snapshots do not carry the Linux registration helper.
linux_command = None
if sys.platform == "linux" and Path(__file__).with_name("linux_command.py").is_file():
    import linux_command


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
        if uninstall_trust.windows_root_absent(exported):
            print("The exported certificate is absent from both Windows Root stores. Removing only the local export.")
            return None, False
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


def _connection_record(root):
    """Inspect public binding metadata without opening a host secret store."""
    if not os.path.lexists(root / uninstall_files.CONNECTION_FILE):
        return None
    try:
        import runner_connection
    except ImportError:
        raise ValueError("Runner connection helpers are missing; preserve the installation and restore its helpers before uninstalling.") from None
    record = runner_connection.inspect_connection(root)
    if not isinstance(record, dict):
        raise ValueError("The saved Runner connection could not be verified; installation retained.")
    return record


def uninstall(root, args):
    project = installed_project(root)
    files = uninstall_files.inspect_files(root)
    connection = _connection_record(root)
    command = uninstall_docker.local_command(root) if project else None
    run_docker = partial(uninstall_docker._docker, command=command)
    docker = uninstall_docker.plan(root, project, run=run_docker) if project else None
    exported = exported_ca(root)
    registered = _powershell_command(root, "Inspect")
    linux_registered = ()
    if linux_command:
        try:
            linux_registered = linux_command.inspect(root)
        except (OSError, ValueError, RuntimeError) as error:
            print(f"Linux command registration could not be safely inspected; keeping it: {error}")
    # Native tools and sibling repositories are user-scoped, not owned by
    # this Compose installation. Only inventory them with explicit consent.
    packages = ()
    launchers = ()
    if args.include_native or args.include_pipx_runner:
        packages = uninstall_files.inspect_pipx_packages()
        launchers = uninstall_files.inspect_pipx_launchers()
        if not args.include_native:
            packages = tuple(package for package in packages if package[0] == "vardrrunner")
            launchers = tuple(item for item in launchers if item[0].stem.casefold() == "vardrrunner")
    standalone_gate = uninstall_files.inspect_windows_gate() if args.include_native and os.name == "nt" else ()
    profile = uninstall_files.runner_profile() if args.include_native else None
    checkout = uninstall_files.clean_checkout(root, files)
    components, kept_components = (uninstall_files.inspect_component_checkouts(root)
                                   if args.include_component_checkouts else ((), ()))
    print(f"Installation folder: {root}")
    print("Uninstall permanently removes the listed installation files and data.")
    if args.include_native:
        print("Explicit native cleanup: shared tools, pipx environments and Runner profile may serve other installations.")
    elif args.include_pipx_runner:
        print("Explicit native cleanup: the unsuffixed Runner pipx environment and orphaned launcher.")
    else:
        print("Native tools and shared Runner profile kept (opt in with --include-native).")
    if args.include_component_checkouts:
        print("Explicit component cleanup: verified clean sibling repositories may be independent clones.")
    else:
        print("Sibling component checkouts kept (opt in with --include-component-checkouts).")
    if checkout:
        print(f"Remove the Git checkout, including its source files: {root}")
    elif os.path.lexists(root / ".git"):
        print(f"Git checkout kept because it could not be verified as a clean VardrSec clone: {root}")
    _show("Remove verified clean component checkouts", components)
    _show("Component checkouts kept because they could contain local work", kept_components)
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
    if connection is not None:
        print("Remove this installation's saved Runner credential from the current user's secure store. The Map API key remains active until explicitly revoked.")
    if registered:
        print("Remove the current user's vardrsec PowerShell command for this checkout, including vardrrunner if registered.")
    _show("Remove this installation's Linux commands", linux_registered)
    for package in packages:
        _show(f"Packages in the pipx {package[0]} environment", package)
    _show("Orphaned pipx launchers", [path for path, _ in launchers])
    _show("Standalone Windows VardrGate files", [path for path, _ in standalone_gate])
    if profile:
        print(f"Remove the VardrRunner profile, including settings and local files: {profile}")
    for tool in uninstall_files.COMPONENT_PACKAGES:
        if not any(package[0] == tool for package in packages) and (executable := shutil.which(tool)) and (
            not standalone_gate or Path(executable).resolve() != standalone_gate[0][0].resolve()
        ) and not any(Path(executable).resolve() == path.resolve() for path, _ in launchers) and not any(
            Path(executable).resolve() == path.resolve() for path in linux_registered
        ):
            print(f"Separately installed executable requires removal through its original install method: {executable}")
    if exported is not None:
        print("Public CA SHA-256: " + hashlib.sha256(exported).digest().hex(":").upper())
    if exported is not None or (docker and (docker.proxy_id or docker.proxy_volume)):
        if args.remove_ca_trust:
            print("Explicit CA cleanup: remove this exact CA from the host trust stores. "
                  "This can break HTTPS for other installations sharing it.")
            if sys.platform == "win32":
                print("CA cleanup includes both CurrentUser and LocalMachine Root stores.")
        else:
            print("Keep host CA trust because another installation may share this CA.")
            print("To remove that trust during uninstall, explicitly add --remove-ca-trust "
                  "after checking other installations.")
    if not (docker or files.files or files.caches or exported or packages or launchers or standalone_gate or
            profile or registered or linux_registered or checkout or components):
        print("No installed distribution state found.")
        return
    if args.dry_run:
        print("Preview only. No changes made.")
        return
    deleting = (*components, root) if checkout else components
    if any(Path.cwd().resolve().is_relative_to(path) for path in deleting):
        raise ValueError("Change to a folder outside this checkout, then run vardrsec uninstall again.")
    if not args.yes:
        try:
            confirmed = input("Permanently uninstall the items above? [y/N] ").strip().lower()
        except EOFError:
            confirmed = ""
        if confirmed not in ("y", "yes"):
            print("Uninstall cancelled.")
            return
    certificate, matches_proxy_export = verified_ca(docker, exported, args.ca_sha256, command)
    # A copied checkout can contain another installation's public certificate.
    # Orphan proof requires the operator's independently recorded fingerprint.
    verified_orphan_ca = matches_proxy_export and args.ca_sha256 is not None
    if docker:
        uninstall_docker.authorize(root, project, docker, verified_orphan_ca=verified_orphan_ca, run=run_docker)
    if _connection_record(root) != connection:
        raise ValueError("Runner connection changed since the preview. Run uninstall again.")
    if connection is not None:
        import runner_connection
        # Keep the installation and binding intact when its secure store cannot
        # be updated. This precedes all trust, Docker and file destruction.
        runner_connection.disconnect(root, quiet=True)
        if os.path.lexists(root / uninstall_files.CONNECTION_FILE):
            raise ValueError("Runner connection cleanup did not finish; installation retained.")
        files = replace(files, files=tuple(name for name in files.files
                                          if name != uninstall_files.CONNECTION_FILE))
    if certificate is not None and args.remove_ca_trust:
        uninstall_trust.remove_trust(certificate)
    if docker:
        uninstall_docker.remove(root, project, expected=docker, verified_orphan_ca=verified_orphan_ca, run=run_docker)
    if certificate is not None and exported is not None:
        (root / "trust" / "root.crt").unlink()
        files = replace(files, files=tuple(name for name in files.files if name != "trust/root.crt"))
    for package in packages:
        uninstall_files.remove_pipx_package(package)
    if launchers or packages:
        uninstall_files.remove_pipx_launchers(launchers, package_names=tuple(package[0] for package in packages))
    if standalone_gate:
        uninstall_files.remove_windows_gate(standalone_gate)
    if profile:
        uninstall_files.remove_runner_profile(profile)
    for path in components:
        uninstall_files.remove_checkout(path, path.name)
    uninstall_files.remove_files(root, files)
    if registered:
        _powershell_command(root, "Remove")
    if linux_registered:
        linux_command.remove(root, linux_registered)
    if docker:
        (root / uninstall_docker.RETRY).unlink(missing_ok=True)
    if certificate is not None and not args.remove_ca_trust:
        print("Host CA trust was left unchanged. CA SHA-256: " +
              hashlib.sha256(certificate).digest().hex(":").upper())
    return checkout


def main(root, argv):
    parser = argparse.ArgumentParser(
        prog="vardrsec uninstall",
        description="Remove the selected installation and its stored data.\n"
                    "Run outside the installation folder. Host CA trust, independent native tools\n"
                    "and sibling component checkouts are preserved unless explicitly selected.",
        epilog="Examples:\n"
               "  vardrsec uninstall --dry-run\n"
               "  vardrsec uninstall\n"
               "  vardrsec uninstall --remove-ca-trust --dry-run\n"
               "  vardrsec uninstall --include-native --include-component-checkouts --dry-run",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--installation", type=Path, metavar="FOLDER",
                        help="Uninstall an older distribution from its installation folder")
    parser.add_argument("--dry-run", action="store_true", help="Preview the installation and resources to remove")
    parser.add_argument("-y", "--yes", action="store_true", help="Skip the VardrSec uninstall confirmation")
    parser.add_argument("--remove-ca-trust", action="store_true",
                        help="Also remove the verified CA from host trust stores; other installations sharing it may lose trust")
    parser.add_argument("--include-native", action="store_true",
                        help="Also remove verified user-wide native VardrSec tools and the shared Runner profile")
    parser.add_argument("--include-component-checkouts", action="store_true",
                        help="Also remove verified clean sibling VardrMap, VardrRunner and VardrGate clones")
    parser.add_argument("--include-pipx-runner", action="store_true", help=argparse.SUPPRESS)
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
    root = root.resolve()
    lock = root / ".update-lock"
    if os.path.lexists(lock):
        _regular(lock, 1024)
    try:
        with nullcontext() if args.dry_run else updater.installation_lock(root):
            checkout = uninstall(root, args)
        if checkout is not None:
            if checkout:
                uninstall_files.remove_checkout(root)
            print("VardrSec uninstalled.")
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(f"Uninstall stopped: {error}. Correct the problem and rerun uninstall.") from None
