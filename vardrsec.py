"""Distribution lifecycle and installation readiness; component diagnostics remain in Runner."""

import argparse
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
import platform
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
import uuid

if __name__ == "__main__" and sys.argv[1:2] in (["uninstall"], ["status"], ["version"], ["doctor"]):
    sys.dont_write_bytecode = True

from installation_mode import (
    FULL_RUNNER_SETUP_GUIDE, MARKER, compose_files, read_mode, read_project, validate_runner_subnet, write_mode,
)

ROOT = Path(__file__).resolve().parent
SOURCE_STATUS_ARGS = ("status", "--porcelain", "--untracked-files=all", "--ignored")


def run(*args, **kwargs):
    if kwargs.get("text"):
        kwargs.setdefault("encoding", "utf-8")
    try:
        from dashboard_dispatcher_service import watch_subprocess_options
        for name, value in watch_subprocess_options().items():
            kwargs.setdefault(name, value)
        return subprocess.run(args, cwd=ROOT, check=kwargs.pop("check", True), **kwargs)
    except FileNotFoundError:
        raise ValueError(
            f"Required command {args[0]!r} is unavailable. Install it and follow docs/installation.md."
        ) from None


def require_command(name):
    if not shutil.which(name):
        raise ValueError(
            f"Required command {name!r} is unavailable. Install it and follow docs/installation.md."
        )


def build_images(*, mapless, environment):
    applications = ("api", "web", "proxy", "runner")
    receipt = environment.get("VARDRSEC_DATABASE_RECEIPT")
    if not mapless and receipt is not None:
        if not receipt or not standard_full_compose():
            raise ValueError("Database image reuse requires a receipt path and the shipped Full Compose file")
        # Restored installations ship only their lifecycle helpers. The bundle
        # reader is needed solely for an explicit fresh Full build.
        from database_image import select_verified

        model = json.loads(compose("--profile", "tools", "config", "--format", "json",
                                   env=environment, capture_output=True, text=True).stdout)
        if set(model.get("services", {})) != {"db", *applications}:
            raise ValueError("Database image reuse requires the shipped Full service set")
        verified_db = select_verified(ROOT, Path(receipt), model)
        print(f"Using qualified PostgreSQL image {verified_db}. Building the four application images.", flush=True)
        if environment.get("VARDRMAP_SOURCE_REVISION"):
            # Loading the final database on a fresh engine does not warm the
            # native compiler stages. Run the pinned frontend's Node checks
            # on their own before those stages compete for the same CPU.
            # A separate tag keeps the intermediate stage out of runtime aliases.
            stage_image = "vardrsec-web-build:" + uuid.uuid4().hex
            overlay = {"services": {"web": {"image": stage_image, "build": {"target": "build"}}}}
            print("Checking the pinned frontend before native compilation.", flush=True)
            check_build_sources(environment)
            compose("-f", "-", "--profile", "tools", "build", "web",
                    input=json.dumps(overlay), text=True, env=environment)
            run("docker", "image", "rm", "--no-prune", stage_image, env=environment)
        check_build_sources(environment)
        compose("--profile", "tools", "build", *applications, env=environment)
        return verified_db
    # The Full database source build runs a bounded 4 GiB TCG guest. Build it
    # before parallel application/toolchain compilation.
    check_build_sources(environment)
    if not mapless:
        print("Building the database first. An uncached build runs Debian package tests "
              "in a 4 GiB guest and can take tens of minutes.", flush=True)
        compose("--profile", "tools", "build", "db", env=environment)
        # The database build can take minutes. Check the component inputs again.
        check_build_sources(environment)
        if standard_full_compose():
            compose("--profile", "tools", "build", *applications, env=environment)
            return
    compose("--profile", "tools", "build", env=environment)


def build_prerequisites():
    require_command("docker")
    try:
        version = run(
            "docker", "compose", "version", "--short", capture_output=True, text=True
        ).stdout.strip()
    except subprocess.CalledProcessError:
        raise ValueError(
            "Docker Compose is unavailable. Install the Compose plugin; see docs/installation.md."
        ) from None
    match = re.match(r"v?(\d+)\.(\d+)", version)
    if not match or tuple(map(int, match.groups())) < (2, 17):
        raise ValueError(
            "Compose 2.17+ is required for named build contexts. Update Compose and retry build."
        )
    try:
        system = run(
            "docker", "info", "--format", "{{.OSType}}", capture_output=True, text=True
        ).stdout.strip()
    except subprocess.CalledProcessError:
        raise ValueError(
            "Cannot access Docker. Check that Engine/Desktop is running and your account has daemon access; see docs/installation.md."
        ) from None
    if system != "linux":
        raise ValueError(
            "VardrSec requires Linux containers. Select Linux containers in Docker Desktop before building."
        )


def compose(*args, **kwargs):
    selected = compose_files(ROOT, mode=kwargs.pop("installation_mode", None))
    if kwargs.pop("controlled", False):
        selected.append(ROOT / "compose.local-worker.json")
    flags = [part for path in selected for part in ("-f", str(path))]
    project = read_project(ROOT)
    if project:
        flags += ["-p", project]
    return run("docker", "compose", *flags, *args, **kwargs)


def map_source_revision():
    """Attribute only a clean managed Map checkout used by the resolved build."""
    try:
        model = json.loads(compose("config", "--format", "json", capture_output=True,
                                   text=True).stdout)
        source = ROOT / ".sources" / "map"
        build = model["services"]["web"]["build"]
        context = build["context"]
        if Path(context).resolve() != (source / "frontend").resolve():
            return ""
        if (build.get("dockerfile", "Dockerfile") != "Dockerfile"
                or build.get("dockerfile_inline") or build.get("additional_contexts")):
            return ""
        for path in (source.parent, source, source / "frontend", source / ".git"):
            _refuse_source_link(path)
        if not (source / ".git").is_dir():
            return ""
        _require_source_git_binding(source)
        item = json.loads((ROOT / "versions.json").read_text(encoding="utf-8"))["components"]["map"]
        revision = item["commit"]
        if item["repository"] != "VardrSec/VardrMap" or not re.fullmatch("[0-9a-f]{40}", revision):
            return ""
        head = run("git", "-C", str(source), "rev-parse", "HEAD", capture_output=True, text=True).stdout.strip()
        dirty = run("git", "-C", str(source), *SOURCE_STATUS_ARGS,
                    capture_output=True, text=True).stdout.strip()
        return revision if head == revision and not dirty else ""
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        # Custom or unverifiable builds retain the explicitly labeled repository
        # link. Never display configuration output: it may contain credentials.
        return ""


# Exact shipped Full model, normalized for checkout line endings. Updating the
# model requires reviewing this fresh-install boundary alongside its tests.
STANDARD_FULL_SHA256 = "8d1a4894f1a7c0963e70606019d7b99b6a64f1347d8f6062bdc3f8fc96b3e030"
STANDARD_MAPLESS_SHA256 = "80653a1435ab148ec6943a4145e0a0d52675a51a3f2eef245c95100cfc921e6f"


def standard_full_compose():
    path = ROOT / "compose.yaml"
    try:
        return (stat.S_ISREG(path.lstat().st_mode) and
                hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest() == STANDARD_FULL_SHA256)
    except OSError:
        return False


def require_standard_fresh_layout():
    error = (
        "Fresh install requires the shipped Full Compose layout and standard .env selection. "
        "Preserve existing state; use the reviewed recovery procedure for an existing installation "
        "or a separate clean standard checkout for a new installation."
    )
    try:
        if os.path.lexists(ROOT / ".env") or os.path.lexists(ROOT / ".active-images.json"):
            raise ValueError(error)
        if any(key.startswith("COMPOSE_") and key != "COMPOSE_PROJECT_NAME" for key in os.environ):
            raise ValueError(error)
        if not standard_full_compose():
            raise ValueError(error)
    except OSError:
        raise ValueError(error) from None


def configuration_values():
    project = os.environ.get("COMPOSE_PROJECT_NAME")
    if project is not None and not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project):
        raise ValueError("COMPOSE_PROJECT_NAME must be a lowercase project name of at most 63 characters")
    return {
        "HTTPS_PORT": "8443",
        # Keep a fresh installation's build aliases separate from other projects.
        # Existing .env files retain their original development aliases.
        "VARDRSEC_IMAGE_TAG": "local-" + uuid.uuid4().hex,
        **({"COMPOSE_PROJECT_NAME": project} if project is not None else {}),
        **{name: secrets.token_hex(32) for name in (
            "POSTGRES_PASSWORD", "POSTGRES_APP_PASSWORD", "BACKEND_JWT_SECRET", "AUTH_SECRET"
        )},
    }


def configure(prepared=None):
    if prepared is not None:
        # Recheck immediately before exclusive publication; this is not a claim
        # of protection from arbitrary concurrent filesystem/environment writers.
        require_standard_fresh_layout()
    path = ROOT / ".env"
    try:
        if os.path.lexists(path):
            raise FileExistsError
        values = configuration_values() if prepared is None else prepared
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise FileExistsError(
            "Existing .env preserved. Skip configure for an existing installation; do not reset credentials to repair startup. See docs/installation.md."
        ) from None
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        for name, value in values.items():
            output.write(f"{name}={value}\n")
    (ROOT / "trust").mkdir(exist_ok=True)
    print("Created .env without displaying secrets. Keep it private and back it up.")


def _refuse_source_link(path):
    """Refuse observed links in the managed cache; not a concurrent-race guarantee."""
    try:
        info = path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Linked source cache refused; preserve it and use a fresh source directory")


def _require_source_git_binding(path):
    """Refuse observed Git worktree/metadata redirects without rewriting config."""
    try:
        result = run(
            "git", "-C", str(path), "rev-parse", "--show-toplevel", "--absolute-git-dir", "--git-common-dir",
            capture_output=True, text=True, check=False, timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Cannot validate source Git binding; preserve the source directory") from None
    reported = result.stdout.splitlines()
    expected = (path.resolve(), (path / ".git").resolve())
    if result.returncode != 0 or len(reported) != 3 or any(
        not Path(value).is_absolute() or Path(value) != wanted
        for value, wanted in zip(reported[:2], expected)
    ) or Path(reported[2]) not in {Path(".git"), expected[1]}:
        raise ValueError("Source Git binding differs from the managed cache; preserve the source directory")


def sources(*, mapless=False):
    names = ("runner", "gate") if mapless else ("map", "runner", "gate")
    _component_sources(names, prepare=True)


def check_build_sources(environment):
    """Validate the managed checkouts used by this build, including named contexts."""
    model = json.loads(compose("--profile", "tools", "config", "--format", "json",
                               env=environment, capture_output=True, text=True).stdout)
    contexts = set()
    for service in model["services"].values():
        if "build" in service:
            build = service["build"]
            contexts.add(build["context"])
            contexts.update(build.get("additional_contexts", {}).values())
    # Compose normalizes local contexts to absolute paths. Keep the lexical
    # path for cache-link refusal and the resolved one for aliases into a cache.
    local_paths = {path for context in contexts if (path := Path(context)).is_absolute()}
    paths = local_paths | {path.resolve() for path in local_paths}
    names = [name for name in ("map", "runner", "gate")
             if any(path.is_relative_to(ROOT / ".sources" / name) for path in paths)]
    if names:
        _component_sources(names, prepare=False)


def _component_sources(names, *, prepare):
    require_command("git")
    manifest = json.loads((ROOT / "versions.json").read_text(encoding="utf-8"))
    cache = ROOT / ".sources"
    _refuse_source_link(cache)
    # Inspect all selected paths before the first Git call, including .git files
    # that redirect Git to an external worktree/metadata directory.
    for name in names:
        _refuse_source_link(cache / name)
        metadata = cache / name / ".git"
        _refuse_source_link(metadata)
        if metadata.exists() and not metadata.is_dir():
            raise ValueError("External Git metadata refused; preserve it and use a fresh source directory")
    # Validate every existing repository before preparing any selected component.
    for name in names:
        if (cache / name / ".git").is_dir():
            _require_source_git_binding(cache / name)
    for name in names:
        item = manifest["components"][name]
        repo, revision = item["repository"], item["commit"]
        if (
            repo
            != {
                "map": "VardrSec/VardrMap",
                "runner": "VardrSec/VardrRunner",
                "gate": "VardrSec/VardrGate",
            }[name]
        ):
            raise ValueError("Unexpected component repository")
        if not re.fullmatch("[0-9a-f]{40}", revision):
            raise ValueError("A full source commit is required")
        path = ROOT / ".sources" / name
        if path.exists() and not path.is_dir():
            raise ValueError(
                f"{name} source path is not a directory; preserve it and use a fresh source directory"
            )
        if (path / ".git").exists():
            head = run(
                "git",
                "-C",
                str(path),
                "rev-parse",
                "HEAD",
                capture_output=True,
                text=True,
                check=False,
            )
            dirty = run(
                "git",
                "-C",
                str(path),
                *SOURCE_STATUS_ARGS,
                capture_output=True,
                text=True,
            ).stdout.strip()
            if dirty or (head.returncode == 0 and head.stdout.strip() != revision):
                raise ValueError(
                    f"{name} source differs from the pin; preserve it and use a fresh source directory"
                )
            if head.returncode == 0:
                continue
            if not prepare:
                raise ValueError(f"{name} has no checked-out revision; run sources before building")
            # Retry an interrupted initial fetch only when no user files exist.
            if (
                not (path / ".git").is_dir()
                or (path / ".git").is_symlink()
                or any(item.name != ".git" for item in path.iterdir())
            ):
                raise ValueError(
                    f"{name} has no checked-out revision but contains files; preserve it and use a fresh source directory"
                )
        else:
            if not prepare:
                raise ValueError(f"{name} source checkout is missing; run sources before building")
            if path.exists() and any(path.iterdir()):
                raise ValueError(
                    f"{name} source directory is not empty; preserve it and use a fresh source directory"
                )
            path.mkdir(parents=True, exist_ok=True)
            run("git", "-C", str(path), "init")
            _require_source_git_binding(path)
        run(
            "git",
            "-C",
            str(path),
            "fetch",
            "--depth=1",
            f"https://github.com/{repo}.git",
            revision,
        )
        # Linux image builds verify source bytes, including on Windows hosts.
        run("git", "-C", str(path), "-c", "core.autocrlf=input", "checkout", "--detach", "FETCH_HEAD")


# Help metadata separates daily distribution management from less common
# operations. Both groups feed the existing flat execution parser.
CLI_PRIMARY_GROUPS = (
    ("Setup", {
        "install": "Set up a new Full or Mapless installation in a separate checkout.",
        "finish-setup": "Finish certificate trust, sign-in and installation contact setup (Full only).",
        "connect": "Save a manually generated Runner key for advanced access or recovery (Full only).",
        "disconnect": "Remove this user's saved Runner connection (Full only).",
    }),
    ("Management", {
        "status": "Show observed installation health and remaining setup.",
        "doctor": "Check distribution and toolkit prerequisites.",
        "version": "Show installed image identities and required source versions.",
        "start": "Start Full services or prepare the Mapless Runner.",
        "stop": "Stop services and keep their data.",
    }),
    ("Maintenance", {
        "update": "Back up the installation, rehearse the update, then apply it.",
        "backup": "Back up the installation and its data.",
        "restore": "Restore a backup into a separate installation.",
        "uninstall": "Remove this installation and its stored data.",
    }),
)

CLI_ADVANCED_GROUPS = (
    ("Account and certificate setup (Full only)", {
        "bootstrap": "Create the first local account.",
        "export-ca": "Export the public root certificate.",
    }),
    ("Component access and execution", {
        "runner": "Pass a command to the installed VardrRunner.",
        "worker": "Manage the optional local worker (Full only; explicit opt-in).",
        "mcp-config": "Print the local Runner configuration for an MCP client.",
    }),
    ("Backup and update recovery", {
        "seal-backup": "Encrypt an existing backup.",
        "unseal-backup": "Decrypt an encrypted backup.",
        "cancel-update": "Cancel a pending update.",
    }),
    ("Build and maintenance", {
        "configure": "Create the local configuration for a Full installation.",
        "sources": "Fetch the pinned component sources.",
        "build": "Build the distribution's container images.",
        "database-role": "Prepare the database account used by the API (Full only).",
        "source-notices": "Collect license notices from the component sources.",
    }),
)

CLI_GROUPS = CLI_PRIMARY_GROUPS + CLI_ADVANCED_GROUPS
CLI_COMMANDS = {name: summary for _, group in CLI_GROUPS for name, summary in group.items()}
CLI_FULL_ONLY = frozenset({"finish-setup", "connect", "disconnect", "bootstrap", "export-ca", "worker",
                           "configure", "database-role"})

CLI_EXAMPLES = {
    "install": (
        "Use a fresh checkout for each installation mode. Full is the default.\n"
        "Full includes Map, Runner, Gate, PostgreSQL and the local HTTPS proxy.\n"
        "Mapless includes Runner and Gate only. Existing state is not overwritten.",
        "vardrsec install --full\n"
        "vardrsec install --mapless",
    ),
    "start": ("Retains existing data. Does not start scans or a managed worker.", "vardrsec start"),
    "stop": ("Retains volumes. Stop and reconcile a separately enabled worker first.", "vardrsec stop"),
    "status": ("Inspect existing installation resources without starting containers.\n"
               "Unobserved toolkit or authentication checks remain unknown.\n"
               "No repairs, certificate enrollment or update discovery is performed.",
               "vardrsec status\nvardrsec status --details\nvardrsec status --json"),
    "doctor": ("Check installation health and run a fixed toolkit diagnostic.\n"
               "The selected image and existing state are inspected read-only; no assessment runs.\n"
               "Full verifies installation contact or the configured manual Runner key.\n"
               "Use --details for all checks or --json for the distribution schema 1 report.\n"
               "Use vardrrunner doctor for the original component diagnostic contract.",
               "vardrsec doctor\nvardrsec doctor --details\nvardrsec doctor --json"),
    "version": ("Report source requirements separately from observed frozen image identities.\n"
                "Missing provenance and compatible update availability remain unknown offline.",
                "vardrsec version\nvardrsec version --json"),
    "configure": ("Full only. Creates local secrets and refuses to replace an existing .env.", "vardrsec configure"),
    "sources": ("Fetches the pinned sources without resetting local changes.", "vardrsec sources\nvardrsec sources --mapless"),
    "build": ("Build in a separate workspace if the installed images are frozen.", "vardrsec build"),
    "database-role": ("Full only. An existing database may require a backup before changing its role.",
                      "vardrsec database-role\nvardrsec database-role --backup backup-dir"),
    "export-ca": ("Full only. Exports the public CA, not the private key; does not enroll trust.", "vardrsec export-ca"),
    "finish-setup": ("Full only. Certificate enrollment requires explicit consent.", "vardrsec finish-setup"),
    "connect": ("Full only, for advanced manual access or recovery. Generate a Runner key in Map Settings and paste it at the hidden prompt.\n"
                "Verifies this installation and Runner scope before saving in your host credential store.\n"
                "Windows uses Credential Manager; Ubuntu needs an unlocked Secret Service keyring.\n"
                "No plaintext fallback, worker enrollment or assessment execution is performed.",
                "vardrsec connect\nvardrsec connect --replace"),
    "disconnect": ("Remove only this user's protected connection for this installation.\n"
                   "Works with services stopped. Revoke the API key separately in Map Settings.\n"
                   "Retains Runner identity, assessment data and separate managed-worker credentials.",
                   "vardrsec disconnect"),
    "bootstrap": ("Full only. The default username is operator. Enter the password privately.",
                  "vardrsec bootstrap --username operator"),
    "backup": ("Protect backups: they can contain credentials and assessment data.",
               "vardrsec backup --destination backup-dir\n"
               "vardrsec backup --destination encrypted-backup.age --recipient AGE_RECIPIENT"),
    "restore": ("Restore into a new folder and a distinct project; use a trusted backup.",
                "vardrsec restore --backup backup-dir --destination restored --project vardrsec-restore-demo"),
    "seal-backup": ("Use an age recipient; see docs/encrypted-backups.md.",
                    "vardrsec seal-backup --backup backup-dir --destination sealed.age --recipient AGE_RECIPIENT"),
    "unseal-backup": ("Use the corresponding private age identity; protect the decrypted output.",
                      "vardrsec unseal-backup --backup sealed.age --destination unsealed --identity identity.txt"),
    "update": ("Use the controlled update procedure in docs/updates.md; do not update by reinstalling.",
               "vardrsec update --candidate candidate.json --backup backup-dir --destination rehearsal-dir "
               "--project vardrsec-restore-demo"),
    "cancel-update": ("Cancel the pending controlled update; see docs/updates.md.", "vardrsec cancel-update"),
    "runner": (
        "Put distribution options before -- and Runner arguments after it.\n"
        "After --, optionally pass --env NAME before Runner's command; never pass secret values.\n"
        "In Windows PowerShell, quote the separator as '--'.\n"
        "Controlled execution requires reviewed input documents and an empty Runner command.\n"
        "Registered commands also support vardrrunner --host --help.\n"
        "See docs/mapless.md or docs/installation.md before executing assessments.",
        "vardrsec runner -- --help\n"
        "vardrsec runner -- workspace --help\n"
        "vardrsec runner '--' --help    (Windows PowerShell)",
    ),
}


def add_cli_options(parser, command=None):
    """Register the existing options, or just the relevant ones for a help view."""
    def option(flag, commands, *, required_for=(), group=None, **kwargs):
        if command is not None and command not in commands:
            return
        if command is None:
            kwargs["help"] = argparse.SUPPRESS
        elif command in required_for:
            kwargs["required"] = True
        (parser if group is None else group).add_argument(flag, **kwargs)

    option("--json", ("status", "doctor", "version"), action="store_true",
           help="Write the versioned distribution JSON report")
    option("--details", ("status", "doctor"), action="store_true", help="Include every check and its observed detail")
    option("--replace", ("connect",), action="store_true",
           help="Verify a replacement key before replacing the saved connection")
    option("--reconnect", ("finish-setup",), action="store_true",
           help="Authenticate the owner and replace the exact revoked contact credential")
    option("--username", ("install", "finish-setup", "bootstrap"), default="operator",
           help="Local account name (default: operator); Full only")
    option("--generate-password", ("bootstrap",), action="store_true",
           help="Bootstrap with a securely generated password, shown once")
    option("--destination", ("backup", "restore", "update", "seal-backup", "unseal-backup"),
           required_for=("backup", "restore", "update", "seal-backup", "unseal-backup"), type=Path,
           help="Destination path for the backup, restore, rehearsal or encrypted output")
    option("--backup", ("database-role", "restore", "update", "seal-backup", "unseal-backup"),
           required_for=("restore", "update", "seal-backup", "unseal-backup"), type=Path,
           help="Backup path; for database-role, the required safety backup of an existing database")
    option("--project", ("restore", "update"), required_for=("restore", "update"),
           help="New, distinct Compose project (vardrsec-restore-NAME)")
    option("--candidate", ("update",), required_for=("update",), type=Path,
           help="Path to the reviewed candidate JSON manifest")
    option("--recipient", ("backup", "seal-backup"), required_for=("seal-backup",),
           help="age encryption recipient")
    option("--identity", ("unseal-backup",), required_for=("unseal-backup",), type=Path,
           help="Path to the private age identity for decryption")
    option("--input-directory", ("runner",), type=Path,
           help="Flat host input directory, staged read-only at /inputs")
    option("--output-directory", ("runner",), type=Path,
           help="New private host directory receiving /exports after completion")
    option("--authority-volume", ("runner",),
           help="Private issuer volume, only for workspace authority-init/authorize; never execution")
    option("--network-grant", ("runner",), type=Path,
           help="Ordinary Full queue only: read-only destination grant for one job")
    option("--target-network", ("runner",),
           help="Ordinary Full queue only: isolated bridge for a granted target")
    option("--controlled", ("runner",), action="store_true",
           help="Explicit one-job contained local execution")
    option("--runner-subnet", ("install", "start"),
           help="Mapless only: optional unused private IPv4 /24 for the Runner bridge")
    if command in (None, "install", "sources"):
        modes = parser.add_mutually_exclusive_group()
        option("--full", ("install",), group=modes, action="store_true",
               help="Install the complete platform (default)")
        option("--mapless", ("install", "sources"), group=modes, action="store_true",
               help=("Fetch only Runner and Gate sources" if command == "sources"
                     else "Install standalone Runner and Gate without Map, database or proxy"))


def colorize_cli_help(text):
    """Style an already formatted help message without changing its alignment."""
    cyan, amber, reset = "\033[36m", "\033[33m", "\033[0m"
    lines = []
    for line in text.split("\n"):
        if line.startswith(("usage:", "Installation mode:")):
            label, rest = line.split(":", 1)
            line = cyan + label + ":" + reset + rest
        elif line and not line[0].isspace() and (
            line.endswith(":") or line.startswith("VardrSec - ")
        ):
            line = cyan + line + reset
        elif re.match(r"^  \S", line):
            field, *rest = re.split(r"( {2,})", line[2:], maxsplit=1)
            first = field.split()[0]
            if first in CLI_COMMANDS or first == "vardrsec" or first.startswith("-"):
                line = "  " + amber + field + reset + "".join(rest)
        lines.append(line)
    return "\n".join(lines)


@contextmanager
def cli_help_colors(stream):
    """Use ANSI only for an interactive terminal that supports it."""
    if ("NO_COLOR" in os.environ or os.environ.get("TERM") == "dumb"
            or not stream.isatty()):
        yield False
        return
    if os.name != "nt":
        yield True
        return

    # Older Windows consoles need virtual terminal processing enabled. Change
    # only the output handle, only while printing terminal output, and restore its mode.
    try:
        import ctypes
        import msvcrt
        from ctypes import wintypes

        console = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = wintypes.HANDLE(msvcrt.get_osfhandle(stream.fileno()))
        mode = wintypes.DWORD()
        enabled = bool(console.GetConsoleMode(handle, ctypes.byref(mode)))
        changed = enabled and not (mode.value & 0x0004)
        if changed:
            enabled = bool(console.SetConsoleMode(handle, wintypes.DWORD(mode.value | 0x0004)))
    except (ImportError, AttributeError, OSError, ValueError):
        yield False
        return
    try:
        yield enabled
    finally:
        if enabled and changed:
            try:
                stream.flush()
            finally:
                console.SetConsoleMode(handle, mode)


class CLIHelpParser(argparse.ArgumentParser):
    """Apply the same palette to distribution help, not to data or errors."""

    def __init__(self, *args, **kwargs):
        # Python 3.14+ can color argparse output itself; use one palette only.
        if sys.version_info >= (3, 14):
            kwargs["color"] = False
        super().__init__(*args, **kwargs)

    def print_help(self, file=None):
        stream = sys.stdout if file is None else file
        message = self.format_help()
        with cli_help_colors(stream) as enabled:
            stream.write(colorize_cli_help(message) if enabled else message)


def show_command_help(command):
    notes, examples = CLI_EXAMPLES[command]
    usage = "%(prog)s [options] -- [Runner arguments]" if command == "runner" else None
    parser = CLIHelpParser(
        prog=f"vardrsec {command}", usage=usage,
        description=f"{CLI_COMMANDS[command]}\n\n{notes}",
        epilog="Examples:\n  " + examples.replace("\n", "\n  "),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    add_cli_options(parser, command)
    parser.print_help()


def cli_help_mode():
    """Discover a recorded mode for help only; an absent or invalid marker is neutral."""
    if not (os.path.lexists(ROOT / MARKER) or os.path.lexists(ROOT / ".active-images.json")):
        return None
    try:
        return read_mode(ROOT)
    except (OSError, ValueError):
        # Help must remain available even when the installation needs recovery.
        return None


def cli_overview(*, advanced=False, mode=None):
    """Render discovery without changing which commands the parser accepts."""
    width = max(map(len, CLI_COMMANDS))
    sections = []
    for title, group in CLI_ADVANCED_GROUPS if advanced else CLI_PRIMARY_GROUPS:
        visible = [
            f"  {name:<{width}}  {summary}"
            for name, summary in group.items()
            if mode != "mapless" or name not in CLI_FULL_ONLY
        ]
        if visible:
            sections.append(title + ":\n" + "\n".join(visible))
    groups = "\n\n".join(sections)
    mode_label = f"Installation mode: {mode.title()}.\n\n" if mode else ""
    if advanced:
        return (
            "VardrSec - Advanced commands\n\n"
            + mode_label
            + "Additional setup, component access and recovery operations.\n"
            "Call these commands directly; advanced is a help index, not an execution prefix.\n\n"
            f"Commands:\n{groups}\n\n"
            "Examples:\n"
            "  vardrrunner --host --help        Registered Runner host options\n"
            "  vardrsec runner -- --help        Runner help (Ubuntu)\n"
            "  vardrsec runner '--' --help      Runner help (PowerShell)\n"
            "  vardrsec cancel-update --help    Update recovery options\n\n"
            "Run vardrsec <command> --help for command-specific options.\n"
            "Return to vardrsec --help for installation and daily management."
        )
    if mode == "full":
        next_step = (
            "Full: run vardrsec finish-setup if certificate trust, sign-in or installation contact is pending.\n"
            "Setup enrolls installation contact automatically. Run vardrsec doctor to verify it and continue in the VardrMap dashboard.\n"
            "In Full, click Run in VardrMap to authorize selected work. See docs/installation.md.\n"
        )
    elif mode == "mapless":
        next_step = (
            "Mapless: after diagnostics, work through the bundled Runner.\n"
            "After command registration, use vardrrunner --help.\n"
            "For staged host files or controlled execution, use vardrrunner --host --help.\n"
            "Use .\\runner.ps1 --help (PowerShell) or ./runner.sh --help (Ubuntu) from this checkout.\n"
            "Follow docs/mapless.md for the first assessment.\n"
        )
    else:
        next_step = (
            "Full: web workspace with Map and the bundled Runner/Gate toolkit.\n"
            "Mapless: standalone Runner/Gate toolkit; no Map account or API key.\n"
            "Choose one mode and follow docs/installation.md or docs/mapless.md.\n"
        )
    examples = (
        "  vardrsec install --full       Install the complete platform\n"
        "  vardrsec install --mapless    Install without Map\n"
        if mode is None else ""
    )
    return (
        "VardrSec - Distribution Manager\n\n"
        + mode_label + next_step + "\n"
        "Examples:\n"
        + examples
        + "  vardrsec doctor               Run installation diagnostics\n"
        "  vardrsec uninstall --dry-run  Preview removal (no changes)\n\n"
        f"Commands:\n{groups}\n\n"
        "Advanced:\n"
        "  vardrsec advanced --help      Additional setup, component and recovery commands\n\n"
        "Run vardrsec <command> --help for command-specific options and examples.\n"
        "Use separate checkouts for Full and Mapless."
    )


def verify_component_installation():
    """Refuse ambiguous or unpinned installations before a registered Runner invocation."""
    from uninstall import installed_project

    mode = read_mode(ROOT)
    files = compose_files(ROOT)
    selection = ROOT / (".active-images.mapless.json" if mode == "mapless" else ".active-images.json")
    if selection not in files or len(files) != 2:
        raise ValueError("VardrRunner requires a completed, frozen VardrSec installation. See the installation guide.")
    info = selection.lstat()
    if (not stat.S_ISREG(info.st_mode) or selection.is_symlink()
            or getattr(info, "st_file_attributes", 0) & 0x400 or info.st_size > 16384):
        raise ValueError("VardrRunner requires a regular frozen image selection.")
    record = json.loads(selection.read_text(encoding="utf-8"))
    services = record.get("services") if isinstance(record, dict) else None
    expected = {"runner"} if mode == "mapless" else {"db", "api", "web", "proxy", "runner"}
    if (not isinstance(services, dict) or set(services) != expected
            or any(not isinstance(item, dict) or set(item) != {"image"}
                   or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(item["image"]))
                   for item in services.values())):
        raise ValueError("VardrRunner requires the frozen component image IDs.")
    project = installed_project(ROOT)
    if not project or (mode == "mapless" and read_project(ROOT) != project):
        raise ValueError("VardrRunner requires an unambiguous installed Compose project.")
    if any(key.upper().startswith("COMPOSE_") and key.upper() != "COMPOSE_PROJECT_NAME"
           for key in os.environ):
        raise ValueError("Clear Compose environment overrides before using the registered VardrRunner.")
    if os.environ.get("COMPOSE_PROJECT_NAME", project) != project:
        raise ValueError("The shell selects a different Compose project. Clear COMPOSE_PROJECT_NAME first.")
    model = json.loads(compose("--profile", "tools", "config", "--format", "json",
                               capture_output=True, text=True).stdout)
    if (model.get("name") != project or set(model.get("services", {})) != expected
            or any(model["services"][name].get("image") != item["image"]
                   for name, item in services.items())
            or model.get("volumes", {}).get("runner-state", {}).get("name") != project + "_runner-state"):
        raise ValueError("The effective Compose configuration differs from the installed toolkit or project.")
    run("docker", "image", "inspect", services["runner"]["image"], capture_output=True)


def registered_runner_arguments(arguments):
    """Adapt the registered command; only --host opts into distribution-side options."""
    if arguments[:1] != ["--host"]:
        return ["runner", "--", *arguments]
    parser = CLIHelpParser(
        prog="vardrrunner --host",
        usage="%(prog)s [options] -- [Runner arguments]",
        description=("Stage host files or select an existing guarded execution mode.\n"
                     "Only distribution options go before --. Runner arguments and optional\n"
                     "--env NAME references go after it. Never pass secret values.\n"
                     "Quote the separator as '--' in Windows PowerShell."),
        epilog="Use vardrrunner --help for Runner's own commands and options.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    add_cli_options(parser, "runner")
    arguments = arguments[1:]
    if not arguments:
        parser.print_help()
        raise SystemExit(0)
    if "--" not in arguments:
        parser.parse_args(arguments)  # Allow help, reject unknown host options.
        parser.error("separate Runner arguments with -- (quote it as '--' in Windows PowerShell)")
    separator = arguments.index("--")
    parser.parse_args(arguments[:separator])
    return ["runner", *arguments]


def main():
    component_cli = sys.argv[1:2] == ["--runner-cli"]
    if component_cli:
        # Reuse the existing distribution parser, installation guard and dispatch.
        sys.argv[1:] = registered_runner_arguments(sys.argv[2:])
    if sys.argv[1:2] == ["advanced"]:
        # Discovery only; existing commands retain their direct invocation syntax.
        parser = CLIHelpParser(
            prog="vardrsec advanced",
            description=cli_overview(advanced=True, mode=cli_help_mode()),
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        parser.parse_args(sys.argv[2:])
        parser.print_help()
        return
    if sys.argv[1:2] == ["uninstall"]:
        import uninstall

        return uninstall.main(ROOT, sys.argv[2:])
    if sys.argv[1:2] == ["mcp-config"]:
        argparse.ArgumentParser(
            prog="vardrsec mcp-config",
            description="Print the stdio client configuration for local Runner metadata.",
            epilog="Example: vardrsec mcp-config",
        ).parse_args(sys.argv[2:])
        server = {
            "command": sys.executable,
            "args": [str(ROOT / "vardrsec.py"), "runner", "--", "mcp", "--standalone"],
        }
        print(json.dumps({"mcpServers": {"vardrrunner-local": server}}, indent=2))
        return
    if sys.argv[1:2] in (["dashboard-dispatch-once"], ["dashboard-dispatch-watch"]):
        argparse.ArgumentParser(
            prog="vardrsec " + sys.argv[1],
            description="Development-only controlled dashboard authorization handoff.",
        ).parse_args(sys.argv[2:])
        from dashboard_dispatch import dispatch_once
        if sys.argv[1] == "dashboard-dispatch-watch":
            import time
            from dashboard_dispatcher_service import watch_lock
            try:
                with watch_lock(ROOT) as acquired:
                    if not acquired:
                        return
                    while True:
                        if not (ROOT / ".runner-connection.json").is_file():
                            return
                        try:
                            dispatch_once(ROOT)
                        except Exception:
                            # A lost response or failed launch is never redeemed a
                            # second time. A later poll may accept a different job.
                            time.sleep(5)
                        else:
                            time.sleep(3)
            except KeyboardInterrupt:
                return
        elif not dispatch_once(ROOT):
            print("No dashboard authorization is awaiting this installation.")
        return
    if sys.argv[1:2] == ["source-notices"]:
        import source_notices

        source_notices.main(sys.argv[2:], root=ROOT)
        return
    if sys.argv[1:2] == ["worker"]:
        if read_mode(ROOT) == "mapless":
            raise ValueError("Mapless has no Map queue worker; use runner --controlled for an explicitly authorized local job")
        # Host primitives own the installation lock. The ordinary outer guard
        # must not acquire it again, and no normal startup enters this branch.
        import worker_cli

        result = worker_cli.main(sys.argv[2:], installation=ROOT)
        if result:
            raise SystemExit(result)
        return
    # Only display distribution help before the Runner separator. In particular,
    # runner -- --help must still reach Runner, not this help view.
    argv = sys.argv[1:]
    command = argv[0] if argv else None
    if command in CLI_EXAMPLES:
        options = argv[1:]
        if "--" in options:
            options = options[:options.index("--")]
        if "-h" in options or "--help" in options:
            show_command_help(command)
            raise SystemExit(0)
    if command in ("status", "doctor", "version"):
        # Read-only reports do not create the updater's lock file. Doctor owns
        # only its fixed temporary observer, never a service or assessment job.
        parser = CLIHelpParser(prog="vardrsec " + command, allow_abbrev=False)
        add_cli_options(parser, command)
        report_args = parser.parse_args(argv[1:])
        import distribution_health

        result = distribution_health.main(ROOT, command, json_output=report_args.json,
                                          details=getattr(report_args, "details", False),
                                          terminal_colors=cli_help_colors)
        if result:
            raise SystemExit(result)
        return
    parser = CLIHelpParser(
        prog="vardrsec",
        usage="%(prog)s <command> [options]",
        description=cli_overview(mode=cli_help_mode() if argv in (["-h"], ["--help"]) else None),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("action", metavar="COMMAND", choices=CLI_COMMANDS, help=argparse.SUPPRESS)
    add_cli_options(parser)
    if argv in (["--full"], ["--mapless"]):
        parser.error(f"{argv[0]} requires install. Example: vardrsec install {argv[0]}")
    args, extra = parser.parse_known_args()
    if args.action == "runner":
        # Everything after `--` belongs to Runner, so none of its options can be
        # taken as one of ours (for example `--destination`).
        if "--" not in sys.argv[2:]:
            parser.error(
                "separate Runner's arguments with --, for example: "
                "vardrsec runner -- --help (quote the separator as '--' in Windows PowerShell)"
            )
        args.runner_args = extra
    elif extra:
        if args.action in ("connect", "disconnect"):
            parser.error("Connection commands accept no credential arguments. Use vardrsec connect and its hidden prompt.")
        parser.error("unrecognized arguments: " + " ".join(extra))
    if args.json or args.details:
        parser.error("Reporting options require status, doctor or version; put Runner options after --")
    if args.generate_password and args.action != "bootstrap":
        parser.error("--generate-password is only valid with bootstrap")
    if args.replace and args.action != "connect":
        parser.error("--replace is only valid with connect")
    if args.recipient is not None and args.action not in ("backup", "seal-backup"):
        parser.error("--recipient is only valid with backup or seal-backup")
    if args.network_grant and args.action != "runner":
        parser.error("--network-grant requires runner")
    if args.target_network and args.action != "runner":
        parser.error("--target-network requires runner")
    if args.action != "runner" and (args.input_directory or args.output_directory or args.controlled or args.authority_volume):
        parser.error("Input, output, authority-volume and controlled options require runner")
    selected = read_mode(ROOT)
    if args.full and (args.action != "install" or selected == "mapless"):
        parser.error("--full requires install in a Full or clean checkout; preserve Mapless state in its original installation")
    if args.runner_subnet:
        if args.action not in ("install", "start") or not (selected == "mapless" or args.mapless):
            parser.error("--runner-subnet is only valid with Mapless install/start")
        validate_runner_subnet(args.runner_subnet)
    if args.mapless and args.action != "sources":
        if args.action == "install":
            if (ROOT / MARKER).exists() and selected != "mapless":
                parser.error("Use a separate checkout for a Mapless installation; preserve existing Full state")
        elif selected != "mapless":
            parser.error("Install Mapless first with install --mapless; existing Full state is retained")
    if args.action in ("update", "cancel-update"):
        return dispatch(args, parser)
    import updater

    with updater.operation_guard(ROOT, args.action):
        if component_cli:
            if not local_journal_command(selected, runner_invocation(args.runner_args)[1]):
                verify_component_installation()
            args.component_cli = True
        result = dispatch(args, parser)
    if args.action == "install":
        # Show the same primary help after a successful install, not after a
        # failed or interrupted core build. Full onboarding may still be pending.
        mode = "mapless" if selected == "mapless" or args.mapless else "full"
        parser.description = cli_overview(mode=mode)
        print()
        if os.name != "nt":
            print("If commands are not registered, use python3 vardrsec.py from this checkout.")
            print()
        parser.print_help()
    return result


INSTALL_STEPS = ("configure", "sources", "build", "database-role", "start", "export-ca")


def full_browser_address(model):
    ports = [
        str(port.get("published", ""))
        for port in model.get("services", {}).get("proxy", {}).get("ports", [])
        if port.get("host_ip") == "127.0.0.1" and port.get("protocol", "tcp") == "tcp"
    ]
    if len(ports) == 1 and re.fullmatch(r"[0-9]{1,5}", ports[0]) and 0 < int(ports[0]) <= 65535:
        return f"https://localhost:{ports[0]}"
    return "the proxy's published HTTPS address (see `docker compose ps proxy`)"


def select_full_installation(verified_db=None):
    """Freeze a fresh Full install before its first stateful startup."""
    import ipaddress
    import recovery

    path = ROOT / ".active-images.json"
    network_keys = {"APPLICATION_SUBNET", "APPLICATION_IP_RANGE", "PROXY_IP"}

    def model(environment=None):
        return json.loads(compose("--profile", "tools", "config", "--format", "json",
                                  capture_output=True, text=True, env=environment).stdout)

    def application(configuration):
        entry = configuration["networks"]["application"]["ipam"]["config"][0]
        return (entry["subnet"], entry["ip_range"],
                configuration["services"]["proxy"]["networks"]["application"]["ipv4_address"])

    current = model()
    if set(current["services"]) != recovery.SERVICES:
        raise ValueError("Full installation requires the shipped five-service model")
    project = current["name"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project):
        raise ValueError("Invalid Full installation project")
    file_environment = {key: value for key, value in os.environ.items()
                        if key not in network_keys | {"COMPOSE_PROJECT_NAME"}}
    if os.path.lexists(path):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or path.is_symlink()
                or getattr(info, "st_file_attributes", 0) & 0x400 or info.st_size > 16384):
            raise ValueError("Frozen Full image selection must be a small regular file")
        selected = json.loads(path.read_text(encoding="utf-8"))
        if (not isinstance(selected, dict) or set(selected) != {"services", "networks"}
                or not isinstance(selected["services"], dict)
                or set(selected["services"]) != recovery.SERVICES
                or not isinstance(selected["networks"], dict)
                or set(selected["networks"]) != {"database", "runner"}):
            raise ValueError("Existing Full selection is not an interrupted fresh installation")
        for service, definition in selected["services"].items():
            if (not isinstance(definition, dict) or set(definition) != {"image"}
                    or not recovery.IMAGE_ID.fullmatch(str(definition["image"]))):
                raise ValueError("Frozen Full selection requires exact image IDs")
            if service == "db" and verified_db is not None and definition["image"] != verified_db:
                raise ValueError("Frozen database image differs from the verified receipt; refusing startup")
            run("docker", "image", "inspect", definition["image"], capture_output=True)
        subnets = [ipaddress.ip_network(validate_runner_subnet(application(current)[0]))]
        for definition in selected["networks"].values():
            try:
                subnet = validate_runner_subnet(definition["ipam"]["config"][0]["subnet"])
            except (KeyError, TypeError, IndexError):
                raise ValueError("Invalid frozen Full network selection") from None
            if definition != {"ipam": {"config": [{"subnet": subnet}]}}:
                raise ValueError("Invalid frozen Full network selection")
            subnets.append(ipaddress.ip_network(subnet))
        if any(left.overlaps(right) for index, left in enumerate(subnets) for right in subnets[index + 1:]):
            raise ValueError("Frozen Full networks overlap")
        persisted = model(file_environment)
        if persisted["name"] != project or application(persisted) != application(current):
            raise ValueError("Persist the matching Full project and application network before resuming")
        return full_browser_address(current)

    images = {}
    for service in sorted(recovery.SERVICES):
        image = run("docker", "image", "inspect", "--format", "{{.Id}}",
                    current["services"][service]["image"], capture_output=True, text=True).stdout.strip()
        if not recovery.IMAGE_ID.fullmatch(image):
            raise ValueError("Cannot freeze the built Full image set")
        if service == "db" and verified_db is not None and image != verified_db:
            raise ValueError("Database image changed after receipt verification; refusing startup")
        images[service] = {"image": image}
    assignments = {match[1] for match in re.finditer(
        r"(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", (ROOT / ".env").read_text(encoding="utf-8"))}
    explicit = bool(network_keys & (assignments | set(os.environ)))
    subnet_text, ip_range, proxy_ip = application(current)
    subnet_text = validate_runner_subnet(subnet_text)
    if explicit:
        subnet = recovery.available_subnet(subnet_text)
    else:
        try:
            subnet = recovery.available_subnet(subnet_text)
        except ValueError as error:
            if "overlaps" not in str(error):
                raise
            subnet = recovery.available_subnet()
            prefix = str(subnet.network_address).rsplit(".", 1)[0]
            ip_range, proxy_ip = prefix + ".128/25", prefix + ".2"
    if (not ipaddress.ip_network(ip_range, strict=True).subnet_of(subnet)
            or ipaddress.ip_address(proxy_ip) not in subnet):
        raise ValueError("Full application address range and proxy must belong to its subnet")
    database = recovery.available_subnet(reserved=(subnet,))
    runner = recovery.available_subnet(reserved=(subnet, database))
    with (ROOT / ".env").open("a", encoding="utf-8") as output:
        output.write(f"\nCOMPOSE_PROJECT_NAME={project}\nAPPLICATION_SUBNET={subnet}\n"
                     f"APPLICATION_IP_RANGE={ip_range}\nPROXY_IP={proxy_ip}\n")
    persisted = model(file_environment)
    if persisted["name"] != project or application(persisted) != (str(subnet), ip_range, proxy_ip):
        raise ValueError("Full project/network selection was not durably configured; startup refused")
    recovery.json_write(path, {"services": images, "networks": {
        name: {"ipam": {"config": [{"subnet": str(value)}]}}
        for name, value in (("database", database), ("runner", runner))}})
    return full_browser_address(current)


def install_mapless(args, parser):
    """Prepare the existing toolkit and stopped state container, without Map."""
    error = "Mapless install requires the shipped layout in a separate checkout; preserve existing installation state"
    if any(os.path.lexists(ROOT / name) for name in (".env", ".active-images.json", ".active-images.mapless.json")):
        raise ValueError(error)
    if any(key.startswith("COMPOSE_") and key != "COMPOSE_PROJECT_NAME" for key in os.environ):
        raise ValueError(error)
    model = ROOT / "compose.mapless.json"
    info = model.lstat()
    if (not stat.S_ISREG(info.st_mode) or model.is_symlink()
            or getattr(info, "st_file_attributes", 0) & 0x400
            or hashlib.sha256(model.read_bytes().replace(b"\r\n", b"\n")).hexdigest() != STANDARD_MAPLESS_SHA256):
        raise ValueError(error)
    build_prerequisites()
    if has_installation_data(mapless=True):
        raise ValueError("Installation volumes already exist. Use start, runner or backup; install will not overwrite their state")
    require_command("git")
    write_mode(ROOT, "mapless")
    sources(mapless=True)
    build_images(mapless=True, environment=dict(os.environ))
    select_mapless_image(getattr(args, "runner_subnet", None))
    compose("--profile", "tools", "create", "--no-build", "runner")
    print("Mapless installed. Runner is stopped; no Map, database, proxy, job or background worker was started. See docs/mapless.md for authorization, execution and export.")


def select_mapless_image(subnet=None):
    """Keep installed image/project selection and optional bridge configuration together."""
    import updater

    path = ROOT / ".active-images.mapless.json"
    record = None
    if os.path.lexists(path):
        compose_files(ROOT)  # Refuse malformed or broadened selections first.
        record = json.loads(path.read_text(encoding="utf-8"))
        if subnet is None:
            return
        selected = record.get("networks", {}).get("runner", {}).get("ipam", {}).get("config", [])
        if selected and selected[0]["subnet"] == validate_runner_subnet(subnet):
            return
    model = json.loads(compose(
        "--profile", "tools", "config", "--format", "json", capture_output=True, text=True,
    ).stdout)
    if record is None:
        image = run("docker", "image", "inspect", "--format", "{{.Id}}",
                    model["services"]["runner"]["image"], capture_output=True, text=True).stdout.strip()
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
            raise ValueError("Cannot pin the built toolkit image; preserve the interrupted installation")
        record = {"name": model["name"], "services": {"runner": {"image": image}}}
    if subnet is not None:
        subnet = validate_runner_subnet(subnet)
        names = run("docker", "network", "ls", "--format", "{{.Name}}",
                    capture_output=True, text=True).stdout.splitlines()
        if model["networks"]["runner"]["name"] in names:
            raise ValueError("The existing Runner network is preserved; subnet selection requires an installation without that network")
        # Reuse recovery's inventory before publishing an unusable selection.
        import recovery
        recovery.available_subnet(subnet)
        record["networks"] = {"runner": {"ipam": {"config": [{"subnet": subnet}]}}}
    updater.save(path, record)


_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def runner_invocation(arguments):
    """Split `[--env NAME]... [--] COMMAND...` into Compose `-e` flags and Runner's argv.

    `--env NAME` passes one variable from the caller's environment, such as an
    identity token a reviewed case references. Only the name reaches the command
    line; Compose reads the value from this process's environment.
    """
    flags, rest = [], list(arguments)
    if rest and rest[0] == "--":
        rest.pop(0)
    while rest and (rest[0] == "--env" or rest[0].startswith("--env=")):
        item = rest.pop(0)
        if item == "--env":
            if not rest:
                raise ValueError("--env needs a variable name")
            name = rest.pop(0)
        else:
            name = item.split("=", 1)[1]
        if not _ENV_NAME.fullmatch(name):
            raise ValueError(f"--env takes an environment variable name, not {name!r}")
        flags += ["-e", name]
    if rest and rest[0] == "--":
        rest.pop(0)
    return flags, rest


def _stage_runner_inputs(inputs, staged, *, controlled):
    from recovery import open_input_directory, open_regular

    with open_input_directory(inputs) as directory_fd:
        names = os.listdir(inputs if directory_fd is None else directory_fd)
        if controlled and set(names) != {
            "approval.json", "contract.json", "plan.json", "case.json", "execution.json", "trust.json"
        }:
            raise ValueError("Controlled input must contain exactly the six public authorization documents")
        for name in names:
            if name in ("signing.key", "authority.json"):
                raise ValueError("Private issuer files are not execution inputs")
            path = inputs / name if directory_fd is None else name
            limit = 16 * 1024 * 1024
            with open_regular(path, directory_fd=directory_fd) as source:
                if os.fstat(source.fileno()).st_size > limit:
                    raise ValueError("Runner input exceeds 16 MiB")
                data = source.read(limit + 1)
            if len(data) > limit:
                raise ValueError("Runner input exceeds 16 MiB")
            destination = staged / name
            destination.write_bytes(data)
            destination.chmod(0o644)


def stage_network_grant(source, destination):
    source = source.expanduser()
    info = source.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Network grant must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(source, flags), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("Network grant changed during staging")
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("Network grant exceeds 64 KiB")
    # The image's packet-policy parser validates all fields before queue access.
    destination.write_bytes(data)
    destination.chmod(0o444)


def _queue_docker():
    """Use one local Linux daemon throughout address discovery and launch."""
    endpoint = os.environ.get("DOCKER_HOST")
    context = os.environ.get("DOCKER_CONTEXT")
    if context or not endpoint:
        context = context or run("docker", "context", "show", text=True, capture_output=True, timeout=15).stdout.strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", context):
            raise ValueError("Cannot identify the Docker context for queued jobs")
        endpoint = run("docker", "context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}",
                       text=True, capture_output=True, timeout=15).stdout.strip()
        docker = ("docker", "--context", context)
    else:
        docker = ("docker", "--host", endpoint)
    if not endpoint.startswith(("unix:///", "npipe:////./pipe/")) or run(
        *docker, "info", "--format", "{{.OSType}}", text=True, capture_output=True, timeout=15
    ).stdout.strip() != "linux":
        raise ValueError("Queued job network enforcement requires a local Linux Docker Engine")
    return docker


def _host_addresses():
    if os.name == "nt":
        shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        output = run(str(shell), "-NoProfile", "-NonInteractive", "-Command",
                     "Get-NetIPAddress -ErrorAction Stop | Select-Object -ExpandProperty IPAddress",
                     text=True, capture_output=True, timeout=20).stdout
        entries = output.splitlines()
    elif sys.platform == "linux":
        output = run("ip", "-j", "address", "show", text=True, capture_output=True, timeout=20).stdout
        entries = [address["local"] for interface in json.loads(output) for address in interface["addr_info"]
                   if address["family"] in ("inet", "inet6")]
    else:
        raise ValueError("Host address discovery for queued jobs supports Windows and Linux")
    if not entries or len(entries) > 2048:
        raise ValueError("Cannot establish the host addresses for queued jobs")
    addresses = {ipaddress.ip_address(value.strip().split("%", 1)[0]) for value in entries}
    if not any(not address.is_loopback and not address.is_unspecified for address in addresses):
        raise ValueError("Cannot establish a host interface address for queued jobs")
    return {str(ipaddress.ip_network(address)) for address in addresses}


def _queue_infrastructure(docker, model):
    """Protect local interfaces, bridge gateways, and the installation's control plane."""
    networks = model["networks"]
    if set(networks) != {"application", "database", "runner"}:
        raise ValueError("Queued jobs require the selected Full network layout")
    expected = {definition["name"] for definition in networks.values()}
    if expected != {model["name"] + "_" + name for name in networks}:
        raise ValueError("Queued jobs require project-owned Full bridges")
    ids = run(*docker, "network", "ls", "--filter", "driver=bridge", "--no-trunc", "--format", "{{.ID}}",
              text=True, capture_output=True, timeout=20).stdout.split()
    if not ids or len(ids) > 512 or not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in ids):
        raise ValueError("Cannot establish the Docker bridge inventory for queued jobs")
    protected = _host_addresses()
    observed = set()
    template = '{{.Name}} {{with index .Labels "com.docker.compose.project"}}{{.}}{{else}}-{{end}} {{json .IPAM.Config}}'
    # Keep each Docker command below Windows command-line limits.
    for index in range(0, len(ids), 64):
        batch = ids[index:index + 64]
        rows = run(*docker, "network", "inspect", "--format", template, *batch,
                   text=True, capture_output=True, timeout=20).stdout.splitlines()
        if len(rows) != len(batch):
            raise ValueError("Incomplete Docker bridge inventory for queued jobs")
        for row in rows:
            name, project, config = row.split(" ", 2)
            entries = json.loads(config) or []
            if name in expected:
                if project != model["name"] or not entries:
                    raise ValueError("Cannot verify the installed platform bridge subnets")
                observed.add(name)
            for entry in entries:
                if gateway := entry.get("Gateway"):
                    protected.add(str(ipaddress.ip_network(ipaddress.ip_address(gateway))))
                if name in expected:
                    protected.add(str(ipaddress.ip_network(entry["Subnet"])))
    if observed != expected or len(protected) > 2048:
        raise ValueError("Incomplete protected address inventory for queued jobs")
    return ",".join(sorted(protected))


def _queue_target_network(docker, model, name):
    """Pin an operator-owned internal bridge and protect all of its destinations."""
    project = model["name"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name):
        raise ValueError("Invalid target network name")
    if name in {item["name"] for item in model["networks"].values()}:
        raise ValueError("The target network cannot be an installation bridge")
    details = json.loads(run(*docker, "network", "inspect", name, "--format", "{{json .}}",
                             text=True, capture_output=True, timeout=20).stdout)
    network_id = details.get("Id")
    if (details.get("Name") != name or not isinstance(network_id, str)
            or not re.fullmatch(r"[0-9a-f]{64}", network_id)
            or details.get("Driver") != "bridge" or details.get("Scope") != "local"
            or details.get("Internal") is not True
            or details.get("Labels") != {"com.vardrsec.target-project": project,
                                          "com.vardrsec.target-network": "isolated"}
            or details.get("IPAM", {}).get("Driver") != "default"):
        raise ValueError("Target network must be a labeled, local internal bridge")
    entries = details["IPAM"].get("Config")
    if not isinstance(entries, list) or not 1 <= len(entries) <= 8:
        raise ValueError("Cannot establish every target network subnet")
    try:
        subnets = {ipaddress.ip_network(item["Subnet"], strict=True) for item in entries}
        if any(subnet.prefixlen == 0 for subnet in subnets):
            raise ValueError("A target network cannot cover every address")
        core_names = [item["name"] for item in model["networks"].values()]
        core_rows = run(*docker, "network", "inspect", "--format", "{{json .IPAM.Config}}", *core_names,
                        text=True, capture_output=True, timeout=20).stdout.splitlines()
        if len(core_rows) != len(core_names):
            raise ValueError("Cannot establish installed bridge subnets")
        core = [ipaddress.ip_network(item["Subnet"], strict=True)
                for row in core_rows for item in (json.loads(row) or [])]
        if any(subnet.overlaps(installed) for subnet in subnets for installed in core):
            raise ValueError("Target network overlaps an installation bridge")
    except (KeyError, TypeError) as exc:
        raise ValueError("Cannot establish every target network subnet") from exc
    attached = details.get("Containers") or {}
    if not isinstance(attached, dict) or len(attached) > 64:
        raise ValueError("Cannot establish target network attachments")
    for container_id in attached:
        labels = json.loads(run(*docker, "container", "inspect", container_id, "--format", "{{json .Config.Labels}}",
                                text=True, capture_output=True, timeout=20).stdout) or {}
        if labels.get("com.docker.compose.project") == project:
            raise ValueError("Installation containers cannot share the target network")
    return network_id, {str(subnet) for subnet in subnets}


def guarded_queue_run(private, retention, mounts, command, environment_names, *, export_volume=None,
                      target_network=None, has_grant=False, connection=None,
                      dashboard_grant=False, expected_target_id=None):
    """Start only the fixed firewall bootstrap using the selected local Runner image."""
    if read_mode(ROOT) != "full" or command[:2] not in (["jobs", "run"], ["jobs", "run-request"]):
        raise ValueError("The queue network bootstrap requires a Full queue invocation")
    if command[1] == "run-request" and (not connection or environment_names
                                        or (has_grant or target_network) and not dashboard_grant):
        raise ValueError("An exact request requires the installation's private local handoff")
    if dashboard_grant and (command[1] != "run-request" or not connection or not has_grant
                            or not target_network or not expected_target_id):
        raise ValueError("A dashboard network grant requires one verified target bridge")
    if target_network and not has_grant:
        raise ValueError("A target network requires an exact job network grant")
    job_options = {
        "VARDRRUNNER_ALLOW_PRIVATE_TARGETS", "VARDRRUNNER_DENY_TARGETS", "VARDRRUNNER_ALLOW_DENIED_TARGETS",
        "VARDRRUNNER_MAX_TARGETS", "VARDRRUNNER_MAX_ARTIFACT_MB", "VARDRRUNNER_MAX_CONCURRENT_JOBS",
        "VARDRRUNNER_MIN_FREE_DISK_MB", "VARDRRUNNER_TOOL_TIMEOUT",
    }
    if any((name.upper().startswith(("VARDRRUNNER_", "PYTHON", "LD_")) and name not in job_options) or name.upper() in {
        "VARDRMAP_URL", "VARDRMAP_API_KEY", "REQUESTS_CA_BUNDLE", "VARDR_QUEUE_INPUT_JSON", "PATH", "HOME"
    } for name in environment_names):
        raise ValueError("Queued job --env cannot override the runtime, network policy or management endpoint")
    docker = _queue_docker()
    model = json.loads(compose("--profile", "tools", "config", "--format", "json",
                               text=True, capture_output=True, timeout=30).stdout)
    service = model["services"]["runner"]
    project = model["name"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project):
        raise ValueError("Invalid Full installation project for queued jobs")
    image = run(*docker, "image", "inspect", service["image"], "--format", "{{.Id}}",
                text=True, capture_output=True, timeout=20).stdout.strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("Cannot identify the local Runner image for queued jobs")
    state = model["volumes"]["runner-state"]
    if state != {"name": project + "_runner-state"}:
        raise ValueError("Queued jobs require the installed Runner state volume")
    process_env = {key: value for key, value in os.environ.items() if not key.upper().startswith("COMPOSE_")}
    # Keep the real project/service labels for maintenance inventory. The
    # single-service model must never treat the installed core as removable.
    process_env.update(COMPOSE_REMOVE_ORPHANS="0", COMPOSE_IGNORE_ORPHANS="1")
    for key in ("VARDRMAP_URL", "VARDRMAP_API_KEY", "REQUESTS_CA_BUNDLE"):
        process_env[key] = service["environment"][key]
    if connection:
        import connection_transport
        from runner_connection import binding_for_observer

        observer, protected_key, ca_sha256 = connection
        if (model["name"] != observer.project or image != observer.images["runner"]
                or process_env["VARDRMAP_URL"] != binding_for_observer(observer)["backend"]):
            raise ValueError("The queue installation changed after connection verification")
        process_env.pop("VARDRMAP_API_KEY", None)
    process_env["VARDRRUNNER_INFRA_NETWORKS"] = _queue_infrastructure(docker, model)
    target_id, target_subnets = _queue_target_network(docker, model, target_network) if target_network else (None, set())
    if dashboard_grant and target_id != expected_target_id:
        raise ValueError("The dashboard target bridge changed before launch")
    ranges = os.environ.get("VARDRRUNNER_PROTECTED_NETWORKS", "")
    if len(ranges) > 16384:
        raise ValueError("Too many operator-protected network ranges")
    protected = {str(ipaddress.ip_network(item.strip())) for item in ranges.split(",") if item.strip()}
    protected.update(target_subnets)
    process_env["VARDRRUNNER_PROTECTED_NETWORKS"] = ",".join(sorted(protected))
    if len(process_env["VARDRRUNNER_PROTECTED_NETWORKS"]) > 16384:
        raise ValueError("Too many protected network ranges")
    values = {key: os.environ[key] for key in environment_names if key in os.environ}
    envelope = json.dumps(values, separators=(",", ":"))
    if len(envelope.encode()) > 65536:
        raise ValueError("Queued job environment exceeds the staging limit")
    # The bootstrap pops this inert envelope after dropping privilege. Tools
    # receive only their existing allowlisted environment and no mounted copy.
    process_env["VARDR_QUEUE_INPUT_JSON"] = envelope
    spec = {
        "services": {"runner": {
            "image": image, "user": "0:0", "working_dir": "/",
            "entrypoint": ["/usr/local/bin/python", "-I", "-B", "-m", "vardrrunner.egress_bootstrap"],
            "cap_drop": ["ALL"], "cap_add": ["NET_ADMIN", "SETUID", "SETGID", "SETPCAP"],
            "security_opt": ["no-new-privileges:true"],
            "environment": ["VARDRMAP_URL", "VARDRMAP_API_KEY", "REQUESTS_CA_BUNDLE",
                            "VARDRRUNNER_INFRA_NETWORKS", "VARDRRUNNER_PROTECTED_NETWORKS", "VARDR_QUEUE_INPUT_JSON"],
            "networks": ["runner"],
            "volumes": [
                {"type": "volume", "source": "runner-state", "target": "/home/runner/.vardrmap"},
                {"type": "bind", "source": str(ROOT / "trust"), "target": "/trust", "read_only": True},
            ],
        }},
        "networks": {"runner": {"external": True, "name": model["networks"]["runner"]["name"]}},
        "volumes": {"runner-state": state},
    }
    if connection:
        connection_name = retention[retention.index("--name") + 1]
        runner = spec["services"]["runner"]
        runner["entrypoint"] = ["/usr/local/bin/python", "-I", "-B", "-c", connection_transport.QUEUE_SOURCE]
        runner["environment"].remove("VARDRMAP_API_KEY")
        runner["labels"] = {"com.vardrsec.connection": connection_name}
    if target_id:
        spec["networks"]["target"] = {"external": True, "name": target_id}
        spec["services"]["runner"]["networks"].append("target")
    selection = Path(private) / "queue.json"
    selection.write_text(json.dumps(spec), encoding="utf-8")
    empty_env = Path(private) / "compose.env"
    empty_env.touch(exist_ok=False)
    if export_volume:
        run(*docker, "volume", "create", export_volume, capture_output=True)
    try:
        if connection:
            return connection_transport.run(
                [*docker, "compose", "--env-file", str(empty_env), "-f", str(selection), "-p", project,
                 "run", *retention, "--no-deps", "--pull", "never", *mounts, "runner", *command],
                docker=docker, name=connection_name, image=image, backend=process_env["VARDRMAP_URL"],
                key=protected_key, ca_sha256=ca_sha256,
                user="0:0", cwd=ROOT, env=process_env,
            )
        return run(*docker, "compose", "--env-file", str(empty_env), "-f", str(selection), "-p", project, "run", *retention,
                   "--no-deps", "--pull", "never", *mounts, "runner", *command, env=process_env, check=False)
    except BaseException:
        if export_volume:
            print(f"Queue launch interrupted. Export volume {export_volume} retained for inspection.", file=sys.stderr)
        raise


def local_journal_command(mode, command):
    return (mode == "full" and len(command) >= 2 and command[0] == "audit"
            and command[1] in ("list", "show", "export-run"))


def journal_installation(*, expected_binding=None):
    from distribution_health import Observer, ObservationError
    from runner_connection import _binding_digest, active_desktop_contact, inspect_connection
    from uninstall import exported_ca

    observer = Observer(ROOT)
    try:
        if not observer.installation():
            raise ValueError("Journal recovery requires a verified frozen Full installation.")
        observer.engine_and_model()
        contact = inspect_connection(ROOT)
        if expected_binding is not None and (
            not active_desktop_contact(contact) or _binding_digest(contact["binding"]) != expected_binding
        ):
            raise ValueError("The original installation contact is unavailable for Ordinary evidence.")
        if contact:
            ca = exported_ca(ROOT)
            endpoint = observer.model["services"]["runner"]["environment"]["VARDRMAP_URL"]
            if (not ca or hashlib.sha256(ca).hexdigest() != contact["binding"]["ca_sha256"]
                    or endpoint != contact["binding"]["backend"]):
                raise ValueError("Saved connection binding differs from this installation.")
        observer.image_inventory()
        observer.runner_state_volume()
        if "runner" not in observer.observed_images or not observer.state_volume:
            raise ValueError("The installed Runner image or its existing state volume could not be verified.")
    except ObservationError as error:
        raise ValueError("Cannot verify the local Docker Engine for journal recovery.") from error
    return observer


# Run only the pinned audit command. Its normal list/show constructor can migrate a
# journal; even a read-only SQLite WAL connection may need writable sidecars.
# Give Runner a private view of run metadata. Original files stay mounted read-only.
JOURNAL_READ_SOURCE = r'''
import json
from pathlib import Path
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
from uuid import NAMESPACE_URL, uuid5
from typer.main import get_command
from vardrrunner import config
from vardrrunner.cli import audit_app
from vardrrunner.journal import SCHEMA_VERSION

verb, *args = sys.argv[1:]
receipt_match = None
ordinary_receipt_match = None
verify_witness_only = verb == "--check-ordinary-local-witness"
if verb in ("--match-ordinary-receipt", "--match-ordinary-controlled-request",
            "--match-ordinary-local-witness", "--check-ordinary-local-witness"):
    witness_required = verb in ("--match-ordinary-local-witness", "--check-ordinary-local-witness")
    match_request = verb != "--match-ordinary-receipt"
    job, engagement, origin, binding, association, state, *args = args
    request_id = args.pop(0) if match_request else None
    verb, *args = args
    if verb != "export-run":
        sys.exit("An Ordinary receipt selects only a single-run export.")
    ordinary_receipt_match = (job, engagement, origin, binding, association, state, request_id, witness_required)
if verb == "--match-receipt":
    job, engagement, origin, association, verb, *args = args
    if verb != "export-run":
        sys.exit("A managed receipt selects only a single-run export.")
    receipt_match = (job, engagement, origin, association)
if verb not in ("list", "show", "export-run"):
    sys.exit("Unsupported local audit operation.")
if not verify_witness_only:
    cmd = get_command(audit_app).commands[verb]
    # Keep Runner's option validation, help and exit handling around the local read.
    audit_callback = cmd.callback

def recover(**params):
    state = Path("/home/runner/.vardrmap")
    source = state / "runner-journal.sqlite3"
    def identity(path):
        try:
            s = path.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
            sys.exit("Unsafe retained journal file.")
        return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns

    def snapshot():
        return tuple(identity(Path(str(source) + suffix)) for suffix in ("", "-wal", "-journal"))

    original = snapshot()
    identity(Path(str(source) + "-shm"))
    if original[0] is None or original[2] is not None:
        sys.exit("Journal missing or awaiting rollback recovery.")
    # A closed WAL database has no sidecars. SQLite immutable mode works then,
    # provided the file and absence of sidecars are rechecked across the read.
    uri = source.as_uri() + ("?mode=ro&immutable=1" if original[1] is None else "?mode=ro")
    config.JOURNAL_FILE = Path(scratch) / "journal.sqlite3"
    with sqlite3.connect(config.JOURNAL_FILE, uri=True) as view:
        view.execute("PRAGMA trusted_schema=OFF")
        view.execute("ATTACH DATABASE ? AS retained", (uri,))
        view.execute("BEGIN")
        if (view.execute("PRAGMA retained.user_version").fetchone()[0] != SCHEMA_VERSION or
                view.execute("SELECT type FROM retained.sqlite_schema WHERE name='runs'").fetchone() != ("table",)):
            sys.exit("Unsupported retained journal schema.")
        if receipt_match:
            for table in ("managed_claim_intents", "authorization_contracts"):
                if view.execute("SELECT type FROM retained.sqlite_schema WHERE name=?", (table,)).fetchone() != ("table",):
                    sys.exit("Retained managed claim unavailable.")
            matches = view.execute("""
                SELECT r.run_id FROM retained.runs r
                JOIN retained.managed_claim_intents c
                  ON c.run_id=r.run_id AND c.job=r.job_id AND c.backend=r.backend_url
                JOIN retained.authorization_contracts a
                  ON (a.issuer,a.contract,a.job,a.attempt,a.fence)=(c.issuer,c.contract,c.job,c.attempt,c.fence)
                WHERE r.job_id=? AND r.engagement_id=? AND r.backend_url=? AND c.association_sha256=?
                  AND c.attempt=? AND c.consumption_acknowledged=1 AND a.consumed=1
                LIMIT 2""", (*receipt_match, params["run_id"])).fetchall()
            if len(matches) != 1:
                print("No unique retained run matches this execution receipt.", file=sys.stderr)
                sys.exit(43)
            params["run_id"] = matches[0][0]
            from vardrrunner.journal import TERMINAL_PHASES
            phase, pid = view.execute("SELECT phase,pid FROM retained.runs WHERE run_id=?", matches[0]).fetchone()
            if phase not in {p.value for p in TERMINAL_PHASES} or pid is not None:
                print("Evidence is held until Runner records a terminal outcome.", file=sys.stderr)
                sys.exit(42)
        if ordinary_receipt_match:
            if view.execute("SELECT type FROM retained.sqlite_schema WHERE name='ordinary_recovery'").fetchone() != ("table",):
                print("No Ordinary recovery association is retained.", file=sys.stderr)
                sys.exit(43)
            job, engagement, origin, binding, association, map_state, request_id, witness_required = ordinary_receipt_match
            matches = view.execute("""
                SELECT r.phase, r.pid, r.status, r.command_profile FROM retained.runs r
                JOIN retained.ordinary_recovery a ON a.run_id = r.run_id
                WHERE r.run_id = ? AND r.job_id = ? AND r.engagement_id = ? AND r.backend_url = ?
                  AND a.installation_binding = ? AND a.association_sha256 = ?
                LIMIT 2""", (params["run_id"], job, engagement, origin, binding, association)).fetchall()
            if len(matches) != 1:
                print("No unique retained run matches this Ordinary receipt.", file=sys.stderr)
                sys.exit(43)
            expected = {"completed": ("done", "done"), "failed": ("failed", "failed"),
                        "cancelled": ("interrupted", "cancelled")}.get(map_state)
            phase, pid, status, command_profile = matches[0]
            if pid is not None or (phase, status) != expected:
                print("Evidence is held until the exact terminal outcomes agree.", file=sys.stderr)
                sys.exit(42)
            try:
                profile = json.loads(command_profile)
                if type(profile) is not dict:
                    raise ValueError
                if witness_required:
                    if profile.get("ordinary_evidence_verification") != "local-journal-v1":
                        raise ValueError
                elif "ordinary_evidence_verification" in profile:
                    raise ValueError
                canonical_request = str(uuid5(NAMESPACE_URL, f"urn:vardrmap:job-run-request:{job}"))
                if request_id is not None and request_id != canonical_request:
                    raise ValueError
                provenance = {
                    "request_id": request_id, "installation_binding": binding,
                    "association_sha256": association,
                }
                if witness_required:
                    if (request_id is None or map_state not in ("completed", "failed")
                            or "controlled" in profile or profile.get("claim_token_required") is not True
                            or profile.get("ordinary_evidence") != provenance):
                        raise ValueError
                elif ("ordinary_evidence" in profile
                      and (request_id is None or profile.get("controlled") is not True
                           or profile["ordinary_evidence"] != provenance)):
                    raise ValueError
                if witness_required:
                    from hashlib import sha256
                    from hmac import compare_digest
                    from re import fullmatch

                    table = view.execute(
                        "SELECT type FROM retained.sqlite_schema WHERE name='ordinary_claim_witness'"
                    ).fetchone()
                    if table != ("table",):
                        raise ValueError
                    witnesses = view.execute(
                        "SELECT nonce FROM retained.ordinary_claim_witness WHERE run_id=? LIMIT 2",
                        (params["run_id"],),
                    ).fetchall()
                    if len(witnesses) != 1 or not fullmatch(r"[0-9a-f]{64}", witnesses[0][0]):
                        raise ValueError
                    commitment = json.dumps(
                        ["vardrsec-ordinary-claim-evidence-v1", request_id, job, engagement, origin, binding,
                         params["run_id"], witnesses[0][0]],
                        ensure_ascii=True, separators=(",", ":"),
                    ).encode("ascii")
                    if not compare_digest(sha256(commitment).hexdigest(), association):
                        raise ValueError
            except (sqlite3.Error, TypeError, ValueError):
                print("The retained Ordinary run does not match the observed request.", file=sys.stderr)
                sys.exit(43)
            if params.get("verify_witness_only"):
                if not witness_required or snapshot() != original:
                    sys.exit("Ordinary evidence verification did not complete.")
                return
            view.execute("CREATE TABLE ordinary_recovery (run_id TEXT PRIMARY KEY, "
                         "installation_binding TEXT NOT NULL, association_sha256 TEXT NOT NULL)")
            view.execute("INSERT INTO ordinary_recovery VALUES (?, ?, ?)", (params["run_id"], binding, association))
        query = "CREATE TABLE runs AS SELECT * FROM retained.runs"
        if verb == "list":
            engagement = params["engagement_id"]
            view.execute(query + " WHERE (? IS NULL OR engagement_id=?) AND (? IS NULL OR started_at>=?)"
                         " ORDER BY started_at DESC LIMIT ?",
                         (engagement, engagement, params["since"], params["since"], params["limit"]))
        else:
            view.execute(query + " WHERE run_id=?", (params["run_id"],))
        view.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        if verb == "export-run":
            output = params["output"]
            if Path("/exports") not in output.parents or ".." in output.parts:
                sys.exit("Choose a new directory under /exports.")
            row = view.execute("SELECT run_dir FROM runs").fetchone()
            if row and (not row[0] or (state / "runs") not in Path(row[0]).parents or ".." in Path(row[0]).parts):
                sys.exit("Artifact directory does not belong to the retained runs.")
    view.close()
    if snapshot() != original:
        sys.exit("Journal changed during lookup. Retry the local read.")
    audit_callback(**params)
    if verb == "export-run" and snapshot() != original:
        sys.exit("Journal changed during export. The copy was not transferred.")

with TemporaryDirectory() as scratch:
    if verify_witness_only:
        run_id, = args
        recover(run_id=run_id, verify_witness_only=True)
    else:
        cmd.callback = recover
        cmd.main(args=args, prog_name="vardrrunner audit " + verb)
'''


def run_local_journal(installation, retention, flags, arguments, *, capture_output=False):
    return run(*installation.docker, "run", *retention, "--pull", "never", "--network", "none",
               "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
               "--user", "10001:10001", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777",
               "--env", "HOME=/tmp", "--mount",
               f"type=volume,src={installation.state_volume},dst=/home/runner/.vardrmap,readonly,volume-nocopy",
               *flags, "--entrypoint", "/usr/local/bin/python", installation.images["runner"],
               "-I", "-B", "-c", JOURNAL_READ_SOURCE, *arguments, check=False, capture_output=capture_output)


def verify_ordinary_witness(run_id, match):
    installation = journal_installation(expected_binding=match[3])
    result = run_local_journal(
        installation, ["--rm"], [], ("--check-ordinary-local-witness", *match, "export-run", run_id),
        capture_output=True,
    )
    if result.returncode:
        raise ValueError("Local evidence for this Ordinary request could not be verified.")


def _dashboard_target_grant(observer, request, private):
    """Open only an exact HTTP port on this installation's isolated target bridge."""
    raw = request["target"]
    targets = raw if isinstance(raw, list) else [raw]
    destinations = []
    addresses = []
    for target in targets:
        parsed = urlsplit(target)
        try:
            address = ipaddress.ip_address(parsed.hostname if parsed.hostname else target)
        except ValueError:
            continue  # Public DNS targets use the existing no-grant path.
        if not address.is_private:
            continue
        if (parsed.scheme not in {"http", "https"} or parsed.hostname is None
                or address.is_loopback or address.is_link_local):
            raise ValueError("Local automatic targets require an HTTP URL on an isolated target bridge")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        destinations.append({"address": str(address), "protocol": "tcp", "port": port})
        addresses.append(address)
    if not destinations:
        return [], None, None
    if len(destinations) > 256:
        raise ValueError("Dashboard target grant exceeds the per-job destination limit")
    name = observer.project + "-target"
    network_id, subnets = _queue_target_network(observer.docker, observer.model, name)
    networks = [ipaddress.ip_network(subnet) for subnet in subnets]
    if any(not any(address in subnet for subnet in networks) for address in addresses):
        raise ValueError("Dashboard target is outside the isolated target bridge")
    path = Path(private) / "dashboard-grant.json"
    path.write_text(json.dumps({"job_id": request["job_id"], "destinations": destinations}), encoding="ascii")
    path.chmod(0o444)
    return ["--volume", f"{path}:/run/vardr-egress/grant.json:ro"], name, network_id


def open_ordinary_request(observer, request, key):
    """Open the verified Full request using a separately supplied Runner key."""
    from connection_runtime import KEY
    from runner_connection import _binding_digest, binding_for_observer

    if (Path(observer.root) != ROOT or _binding_digest(binding_for_observer(observer)) != request["binding"]
            or not KEY.fullmatch(key)):
        raise ValueError("The request or Runner key does not match this installation.")
    command = ["jobs", "run-request", request["job_id"], request["engagement_id"],
               request["binding"], request["requested_at"]]
    retention = ["--rm", "--name", "vardrsec-connection-" + uuid.uuid4().hex]
    dashboard = bool(re.fullmatch(r"vmap_dashboard_[A-Za-z0-9_-]{43}", key))
    if dashboard:
        retention.append("-T")
    with tempfile.TemporaryDirectory(prefix="vardrsec-request-") as private:
        mounts, target_network, target_id = (_dashboard_target_grant(observer, request, private)
                                             if dashboard else ([], None, None))
        result = guarded_queue_run(
            private, retention, mounts, command, [], target_network=target_network,
            has_grant=bool(target_network), dashboard_grant=bool(target_network),
            expected_target_id=target_id, connection=(observer, key, hashlib.sha256(observer.ca).hexdigest()),
        )
    if result.returncode:
        raise ValueError("Runner did not complete the local request. Review the terminal message.")


def invoke_runner(args, *, receipt_match=None, ordinary_receipt_match=None):
    """Transfer selected files without exposing a host home or private issuer to tools."""
    flags, command = runner_invocation(args.runner_args)
    component_cli = getattr(args, "component_cli", False)
    controlled = getattr(args, "controlled", False)
    queue = command[:2] == ["jobs", "run"] and read_mode(ROOT) == "full"
    environment_names = flags[1::2] if queue else []
    if queue:
        flags = []
    inputs = getattr(args, "input_directory", None)
    output = getattr(args, "output_directory", None)
    authority = getattr(args, "authority_volume", None)
    grant = getattr(args, "network_grant", None)
    target_network = getattr(args, "target_network", None)
    wants_recovery = queue and "--ordinary-recovery" in command and not any(
        flag in command for flag in ("--help", "-h")
    )
    if wants_recovery and (not inputs or not grant or "--controlled" not in command):
        raise ValueError("Ordinary evidence association needs local review and the existing guarded selected-job controls.")
    if grant and (controlled or command[:2] != ["jobs", "run"] or read_mode(ROOT) != "full"):
        raise ValueError("--network-grant requires an ordinary Full queue invocation")
    if target_network and (not grant or controlled or not queue):
        raise ValueError("--target-network requires a grant and an ordinary Full queue invocation")
    if controlled and (not inputs or command or authority):
        raise ValueError("Controlled execution requires a public --input-directory, no authority volume, and an empty command after --")
    if authority:
        if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", authority)
                or command[:2] not in (["workspace", "authority-init"], ["workspace", "authorize"])):
            raise ValueError("Issuer volumes are available only to workspace authority-init and authorize")
        flags += ["--volume", f"{authority}:/issuer"]
    if output is not None:
        output = output.expanduser().resolve()
        if os.path.lexists(output) or not output.parent.is_dir():
            raise ValueError("Export destination must be new with an existing parent; execution was not started")
    offline = local_journal_command(read_mode(ROOT), command)
    if receipt_match is not None and ordinary_receipt_match is not None:
        raise ValueError("Choose one recovery receipt.")
    ordinary_arguments = ()
    expected_ordinary_binding = None
    if ordinary_receipt_match is not None:
        if len(ordinary_receipt_match) == 6:
            ordinary_arguments = ("--match-ordinary-receipt", *ordinary_receipt_match)
        elif len(ordinary_receipt_match) == 7:
            ordinary_arguments = ("--match-ordinary-controlled-request", *ordinary_receipt_match)
        elif len(ordinary_receipt_match) == 8 and ordinary_receipt_match[-1] == "local-journal-v1":
            ordinary_arguments = ("--match-ordinary-local-witness", *ordinary_receipt_match[:-1])
            expected_ordinary_binding = ordinary_receipt_match[3]
        else:
            raise ValueError("Invalid Ordinary recovery receipt")
    if (receipt_match is not None or ordinary_receipt_match is not None) and not (
            offline and command[:2] == ["audit", "export-run"] and output):
        raise ValueError("A recovery receipt requires a local single-run export.")
    docker = ("docker",)
    if offline:
        if flags or inputs or authority or controlled or grant or target_network:
            raise ValueError("Local journal recovery accepts no environment, inputs, authority or network grants.")
        if not any(arg in ("--help", "-h") for arg in command) and (command[1] == "export-run") != bool(output):
            raise ValueError("Use --output-directory only with a single-run journal export.")
        installation = journal_installation(expected_binding=expected_ordinary_binding)
        docker = installation.docker
    connection = None
    # Help, the local console and standalone workspace operations retain their
    # original terminal behavior without fetching a Map credential. Explicit
    # connected operations preserve stdin through the private runtime handoff.
    if (not offline and not controlled and read_mode(ROOT) == "full" and command and command[0] not in ("workspace", "--help", "-h", "--version")
            and not any(flag in command for flag in ("--help", "-h"))
            and os.path.lexists(ROOT / ".runner-connection.json")):
        if command[0] in ("login", "logout", "init"):
            raise ValueError("Manage this saved Full connection with vardrsec connect or vardrsec disconnect; independent Runner authentication is separate")
        if any(name.upper() in {"VARDRMAP_API_KEY", "VARDRMAP_URL", "REQUESTS_CA_BUNDLE", "PATH", "HOME",
                               "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR"}
               or name.upper().startswith(("LD_", "PYTHON")) for name in flags[1::2]):
            raise ValueError("A saved Runner connection cannot be combined with endpoint, credential or Python environment overrides")
        import runner_connection

        if command == ["heartbeat"] and not flags and inputs is None and output is None and not grant:
            record = runner_connection.inspect_connection(ROOT)
            if record and record["schema_version"] == 2:
                if record["stage"] != "active":
                    raise ValueError("Contact enrollment is pending. Resume finish-setup.")
                observer = runner_connection.observe(ROOT, expected_contact=record)
                desktop_link = runner_connection.verify_registered_contact_link(ROOT, record)
                runner_connection.check_contact(observer, record, report=True, desktop_link=desktop_link)
                print("Map acknowledged this installation's contact.")
                return subprocess.CompletedProcess(command, 0)
        connection = runner_connection.for_runner(ROOT)
    with tempfile.TemporaryDirectory(prefix="vardrsec-input-") as private:
        if grant:
            staged_grant = Path(private) / "network-grant.json"
            stage_network_grant(grant, staged_grant)
            flags += ["--volume", f"{staged_grant}:/run/vardr-egress/grant.json:ro"]
            if not wants_recovery and not any(
                option.partition("=")[0] in {"--controlled", "--yes", "-y", "--help", "-h"} for option in command[2:]
            ):
                from runner_connection import ordinary_queue_evidence

                evidence_document = ordinary_queue_evidence(ROOT, staged_grant)
                if evidence_document is not None:
                    evidence = Path(private) / "ordinary.json"
                    try:
                        with evidence.open("x", encoding="ascii") as evidence_file:
                            json.dump(evidence_document, evidence_file, separators=(",", ":"))
                        evidence.chmod(0o444)
                    except (OSError, ValueError, subprocess.SubprocessError):
                        print("Local evidence correlation is unavailable for this request.", file=sys.stderr)
                    else:
                        flags += ["--volume", f"{evidence}:/run/vardr-evidence/ordinary.json:ro"]
        if inputs is not None:
            inputs = inputs.expanduser().resolve(strict=True)
            if not inputs.is_dir():
                raise ValueError("Input directory does not exist")
            staged = Path(private) / "inputs"
            staged.mkdir(mode=0o755)
            staged.chmod(0o755)
            _stage_runner_inputs(inputs, staged, controlled=controlled)
            if wants_recovery:
                from runner_connection import binding_for_observer, observe, _binding_digest

                # Use the trusted checkout and CA identity, not a value supplied by the caller.
                try:
                    proof_file = staged / "ordinary-recovery.json"
                    with proof_file.open("rb") as proof:
                        document = json.loads(proof.read(4097))
                    if proof_file.stat().st_size > 4096:
                        raise ValueError
                    local_binding = binding_for_observer(observe(ROOT))
                    if (document["installation"]["binding"] != _binding_digest(local_binding)
                            or document["origin"] != local_binding["backend"]):
                        raise ValueError
                except (OSError, KeyError, TypeError, ValueError):
                    raise ValueError("Ordinary evidence association belongs to a different or unavailable installation.") from None
            # The 0700 host parent protects these copies from other host users.
            # Only its child is mounted, read-only; source permissions stay intact.
            flags += ["--volume", f"{staged}:{'/run/vardr-local' if controlled else '/inputs'}:ro"]
        name = "vardrsec-invocation-" + uuid.uuid4().hex if output else None
        export_volume = "vardrsec-export-" + uuid.uuid4().hex if output else None
        if export_volume:
            if not queue:
                run(*docker, "volume", "create", export_volume, capture_output=True)
            flags += ["--volume", f"{export_volume}:/exports"]
        retention = ["--name", name] if name else ["--rm"]
        connection_name = name or ("vardrsec-connection-" + uuid.uuid4().hex if connection else None)
        if connection and not name:
            retention += ["--name", connection_name]
        if offline:
            managed_arguments = ("--match-receipt", *receipt_match) if receipt_match is not None else ()
            result = run_local_journal(installation, retention, flags,
                                       (*managed_arguments, *ordinary_arguments, *command[1:]))
        elif queue:
            result = guarded_queue_run(private, retention, flags, command, environment_names,
                                       export_volume=export_volume, target_network=target_network,
                                       has_grant=bool(grant), **({"connection": connection} if connection else {}))
        else:
            # A bare registered command must override Compose's default
            # ["--help"] with an explicit empty CLI invocation. Runner still
            # decides whether stdin/stdout allow its interactive console.
            runner_command = ["--local"] if controlled else (command or (["--"] if component_cli else []))
            if connection:
                import connection_transport

                observer, protected_key, ca_sha256 = connection
                selected = [arg for path in compose_files(ROOT) for arg in ("-f", str(path))]
                result = connection_transport.run(
                    [*observer.docker, "compose", *selected, "-p", observer.project, "run", *retention,
                     "--no-deps", "--pull", "never", "--user", "10001:10001", "--entrypoint", "/usr/local/bin/python",
                     "--label", "com.vardrsec.connection=" + connection_name, *flags,
                     "runner", "-I", "-B", "-c", connection_transport.RUNNER_SOURCE, *runner_command],
                    docker=observer.docker, name=connection_name, image=observer.images["runner"],
                    backend=runner_connection.binding_for_observer(observer)["backend"],
                    key=protected_key, ca_sha256=ca_sha256,
                    user="10001:10001", cwd=ROOT, env=runner_connection._environment(),
                )
            else:
                result = compose(
                    "run", *retention, "--no-deps", *(["--pull", "never"] if component_cli else []),
                    *flags, "runner", *runner_command,
                    **({"controlled": True} if controlled else {}), check=False,
                )
        if (receipt_match is not None or ordinary_receipt_match is not None) and result.returncode in (42, 43):
            # These refusals occur before the exporter creates any evidence.
            run(*docker, "rm", name)
            run(*docker, "volume", "rm", export_volume)
            raise ValueError("Local evidence was not exported.")
        if result.returncode:
            if name:
                print(f"Invocation stopped with retained container {name} and export volume {export_volume}; inspect audit evidence before recovery. No automatic replay.", file=sys.stderr)
            raise subprocess.CalledProcessError(result.returncode, "Runner invocation")
        if output:
            output.mkdir(mode=0o700)
            try:
                # Default docker cp gives the invoking host user ownership; keep
                # the stopped container if transfer fails rather than rerun a job.
                run(*docker, "cp", f"{name}:/exports/.", str(output))
            except BaseException:
                print(f"Execution completed; export transfer failed. Retained container: {name}; export volume: {export_volume}. Do not replay the job.", file=sys.stderr)
                raise
            run(*docker, "rm", name)
            run(*docker, "volume", "rm", export_volume)
            print(f"Export copied to {output}. Runner journal and original evidence remain in Runner state.")


def installation_volume_names(environment=None, *, mapless=False):
    """Resolve the existing Full layout with installation interpolation semantics.

    Compose remains the trusted configuration reader. Never surface its output:
    env_file and literal configuration may still contain secrets. This validates
    only the selected Compose model, not unrelated native/external state or races.
    """
    error = "Cannot resolve supported installation state mappings; installation refused"
    try:
        result = compose(
            "--profile", "*", "config", "--format", "json",
            capture_output=True, text=True, check=False, timeout=30, env=environment,
            **({"installation_mode": "mapless"} if mapless else {}),
        )
        if result.returncode != 0:
            raise ValueError(error)
        model = json.loads(result.stdout)
        project = model["name"]
        if not isinstance(project, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project):
            raise ValueError(error)
        if mapless and len(project) > 63:
            raise ValueError(error)
        volumes = model["volumes"]
        expected = {"runner-state"} if mapless else {"database", "runner-state", "proxy-data", "proxy-config"}
        if set(volumes) != expected:
            raise ValueError(error)
        for name, definition in volumes.items():
            # Custom names, external volumes and driver mappings are unsupported.
            if definition != {"name": f"{project}_{name}"}:
                raise ValueError(error)
        services = model["services"]
        mounts = {
            "db": [("volume", "database", "/var/lib/postgresql", False)],
            "runner": [
                ("volume", "runner-state", "/home/runner/.vardrmap", False),
                ("bind", str(ROOT / "trust"), "/trust", True),
            ],
            "proxy": [
                ("bind", str(ROOT / "Caddyfile"), "/etc/caddy/Caddyfile", True),
                ("volume", "proxy-data", "/data", False),
                ("volume", "proxy-config", "/config", False),
            ],
            "api": [], "web": [],
        }
        if mapless:
            mounts = {"runner": [("volume", "runner-state", "/home/runner/.vardrmap", False)]}
        if set(services) != set(mounts):
            raise ValueError(error)
        for service, expected_mounts in mounts.items():
            observed = []
            for mount in services[service].get("volumes", []):
                if set(mount) - {"type", "source", "target", "read_only", "bind", "volume"}:
                    raise ValueError(error)
                if mount.get("volume", {}) != {} or mount.get("bind", {}) not in ({}, {"create_host_path": True}):
                    raise ValueError(error)
                observed.append((mount["type"], mount["source"], mount["target"], mount.get("read_only", False)))
            if sorted(observed) != sorted(expected_mounts):
                raise ValueError(error)
        names = {definition["name"] for definition in volumes.values()}
        # A Mapless install must also refuse to adopt an existing Full project's
        # state; shared Runner state is not an implicit migration mechanism.
        if mapless:
            names.update(f"{project}_{name}" for name in ("database", "proxy-data", "proxy-config"))
        return names
    except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError):
        raise ValueError(error) from None


def has_installation_data(configuration=None, *, mapless=False):
    """Recognize selected Full state volumes; unresolved mappings/inventory refuse."""
    # Process values have the same precedence over the prospective .env as they
    # will after exclusive creation. Never modify the process environment itself.
    environment = None if configuration is None else {**configuration, **os.environ}
    names = installation_volume_names(environment, **({"mapless": True} if mapless else {}))
    try:
        result = subprocess.run(
            ["docker", "volume", "ls", "--format", "{{.Name}}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("Cannot inspect installation volumes; installation refused") from None
    if result.returncode != 0:
        raise ValueError("Cannot inspect installation volumes; installation refused")
    return bool(names & set(result.stdout.splitlines()))

INSTALL_NEXT = """
Installed. Remaining manual steps (they change your machine, so they are never automatic):
  1. Trust the public CA after checking the fingerprint above:
       sudo install -m 0644 trust/root.crt /usr/local/share/ca-certificates/vardrsec-local.crt
       sudo update-ca-certificates
     Firefox keeps its own store; see docs/installation.md. Restart the browser.
  2. Create the first account:  python3 vardrsec.py bootstrap --username operator
  3. Open {browser_address} and sign in. See "Organize your first engagement" in docs/installation.md.
  4. From a desktop terminal, run vardrsec finish-setup to connect as the account owner.
  5. Run vardrsec doctor and resolve any remaining setup before assessments.
No scans were started."""


def installation_instructions(browser_address="https://localhost:8443"):
    if os.name == "nt":
        return f"""
Installed. Remaining manual steps in PowerShell:
  1. Compare the public CA fingerprint above before explicitly trusting it:
       $cert = Import-Certificate -FilePath .\\trust\\root.crt -CertStoreLocation Cert:\\CurrentUser\\Root
       $cert.Thumbprint
     Record the thumbprint for removal. Firefox keeps its own store; see docs/installation.md.
  2. Create the first account:  python vardrsec.py bootstrap --username operator
  3. Open {browser_address} and sign in. See "Organize your first engagement" in docs/installation.md.
  4. From a desktop terminal, run vardrsec finish-setup to connect as the account owner.
  5. Run vardrsec doctor and resolve any remaining setup before assessments.
No scans were started."""
    if sys.platform == "darwin":
        return "Installed. Follow docs/installation.md for explicit macOS CA enrollment, then run python3 vardrsec.py bootstrap --username operator. No scans were started."
    return INSTALL_NEXT.format(browser_address=browser_address)


def interactive_trust_provider():
    if not (sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()):
        return None
    if sys.platform == "win32" and (ROOT / "windows_trust.py").is_file():
        from windows_trust import offer_trust
        return offer_trust
    if sys.platform == "linux" and (ROOT / "ubuntu_trust.py").is_file():
        try:
            release = platform.freedesktop_os_release()
        except OSError:
            return None
        if release.get("ID") == "ubuntu" and release.get("VERSION_ID") == "24.04":
            from ubuntu_trust import offer_trust
            return offer_trust
    return None


def verify_browser_ca(browser_address):
    match = re.fullmatch(r"https://localhost:([0-9]{1,5})", browser_address)
    if not match or not 1 <= int(match[1]) <= 65535:
        raise ValueError("Finish setup requires a published localhost HTTPS port. See docs/installation.md.")
    exported = ssl.PEM_cert_to_DER_cert((ROOT / "trust/root.crt").read_text(encoding="ascii"))
    with tempfile.TemporaryDirectory() as directory:
        live = Path(directory) / "proxy-root.crt"
        compose("cp", "proxy:/data/caddy/pki/authorities/local/root.crt", str(live),
                capture_output=True, text=True, timeout=15)
        live_der = ssl.PEM_cert_to_DER_cert(live.read_text(encoding="ascii"))
    if exported != live_der:
        raise ValueError("The exported CA differs from the running proxy. Check the installation and export its CA again.")
    # Verify that the local HTTPS server presents a valid localhost chain to this
    # particular root before offering to add it to a broader trust store.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(exported))
    with socket.create_connection(("127.0.0.1", int(match[1])), timeout=10) as connection:
        with context.wrap_socket(connection, server_hostname="localhost"):
            pass
    return exported


def bootstrap_account(username, *, generated=False):
    compose("exec", *(["-T"] if generated else []), "api", "python", "-m", "local_accounts",
            "init", "--username", username, *(["--generate-password"] if generated else []))


def register_contact_link(record):
    import runner_connection as connection

    try:
        return connection.contact_link(
            ROOT, record, verify_desktop=connection.active_desktop_contact(record),
        ) is True
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Settings host link unavailable: {error}", file=sys.stderr)
        return False


def refresh_contact_link(observer=None):
    import runner_connection as connection

    try:
        record = connection.inspect_connection(ROOT)
        if record is None or record["schema_version"] != 2:
            return
        desktop_link = register_contact_link(record)
        if record["stage"] == "active":
            current = observer if observer is not None else connection.observe(ROOT, expected_contact=record)
            connection.check_contact(current, record, report=True, desktop_link=desktop_link)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Installation contact could not be refreshed: {error}", file=sys.stderr)


def finish_full_setup(offer_trust, browser_address, username, *, reconnect=False):
    import webbrowser
    import getpass
    import warnings
    import runner_connection as connection
    from credential_store import get_store

    consented_ca = verify_browser_ca(browser_address)
    if not offer_trust(consented_ca):
        print("Certificate trust skipped. You can run finish-setup later.")
        return
    record = connection.inspect_connection(ROOT)
    observer = connection.observe(ROOT, expected_contact=record)
    if observer.ca != consented_ca or browser_address != f"https://localhost:{observer.port}":
        raise ValueError("The installation identity changed after certificate consent.")
    existing_active = record and record["schema_version"] == 2 and record["stage"] == "active" and not reconnect
    if record and record["schema_version"] == 1:
        connection.verify_and_report(observer, connection.key_for_observer(observer))
    else:
        if existing_active:
            connection.check_contact(observer, record, report=True, desktop_link=register_contact_link(record))
        elif observer.model["services"]["runner"].get("environment", {}).get("VARDRMAP_API_KEY"):
            raise ValueError("Clear the existing Runner environment credential before installation contact enrollment.")
        store = None if existing_active else get_store(record["provider"] if record else None, for_enrollment=True)
        client = connection.contact_client(observer)
        create = False
        if record is None and not reconnect:
            answer = input(f"Create the first account ({username}) and connect this installation? [Y/n]: ").strip().lower()
            create = answer in ("", "y", "yes")
            if not create and input(f"Sign in as {username} to enroll this installation? [y/N]: ").strip().lower() not in ("y", "yes"):
                print("Connection setup deferred.")
                return
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                while True:
                    password = getpass.getpass(f"Password for {username}: ")
                    if not create:
                        break
                    if not (15 <= len(password) <= 128 and password.strip()):
                        print("Choose a passphrase of 15–128 characters.")
                    elif password == getpass.getpass("Confirm password: "):
                        break
                    else:
                        print("Passwords do not match. Try again.")
            except getpass.GetPassWarning:
                raise ValueError("A private terminal is required for account setup.") from None
        try:
            if create:
                result = compose("exec", "-T", "api", "python", "-m", "local_accounts", "init",
                                 "--username", username, "--password-stdin", input=json.dumps(password).encode(),
                                 capture_output=True, check=False, timeout=60)
                if result.returncode:
                    raise ValueError("Account creation was not confirmed. Use a valid 15–128 character password or sign in as the existing owner.")
            with client.owner_session(username, password) as session:
                if not existing_active:
                    connection.enroll_contact(observer, store, session, reconnect=reconnect)
                connection.setup_runner_status(observer, session)
        finally:
            password = None
    if not existing_active:
        refresh_contact_link(observer)
    print("Installation contact verified. Click Run in VardrMap to authorize selected Full work.")
    if not record or record["schema_version"] == 2:
        print("Bundled Runner setup complete. VardrMap verified its first status report.")
    # Registration follows the installed API configuration and the selected
    # Full profile; a contact credential is never general execution authority.
    api_env = observer.model["services"]["api"].get("environment", {})
    if (api_env.get("VARDRMAP_AUTO_DISPATCH") == "1"
            and api_env.get("VARDRMAP_DASHBOARD_RUN_AUTHORITY") == "1"):
        if (ROOT / ".managed-worker.json").exists():
            raise ValueError("Managed Full cannot register the Full dashboard dispatcher.")
        import dashboard_dispatcher_service
        dashboard_dispatcher_service.register(ROOT)
        print("Full dispatcher registered for this user and started.")
    print(f"Sign in at {browser_address}", flush=True)
    if sys.platform == "win32" or os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        webbrowser.open(browser_address)
    print("In Map Settings, Connect Runner shows this installation's verified contact.")
    print("Platform and Runner Status may show Unknown until a configured Runner sends its first report.")
    print("Run vardrsec doctor for local diagnostics.")
    print(f"For bundled Runner setup: {FULL_RUNNER_SETUP_GUIDE}")


def dispatch(args, parser):
    mapless = read_mode(ROOT) == "mapless" or (args.action in ("install", "sources") and getattr(args, "mapless", False))
    if mapless and args.action in ("configure", "database-role", "bootstrap", "export-ca", "finish-setup", "connect", "disconnect"):
        raise ValueError(f"{args.action} is a Full installation operation; Mapless state is retained. See docs/mapless.md")
    if args.action == "install":
        if mapless:
            return install_mapless(args, parser)
        # One command for a brand-new checkout. It only chains the existing steps, in
        # order, and refuses to run over an existing installation's credentials.
        # Safe to rerun after an interruption: an existing .env is kept (never
        # regenerated), source checkouts are resumed and never reset, and image builds
        # reuse their cache. Any state volume may hold data or a retained CA;
        # refuse installation rather than treat partial state as empty.
        prospective = None
        build_checked = False
        if not os.path.lexists(ROOT / ".env"):
            require_standard_fresh_layout()
            require_command("git")
            build_prerequisites()
            build_checked = True
            prospective = configuration_values()
        if has_installation_data(configuration=prospective):
            parser.error(
                "This installation has been started before and may hold data. Use start, "
                "stop or the controlled updater; install is only for a new or interrupted install."
            )
        if prospective is not None:
            # A newly appeared file was not the configuration used by preflight;
            # never reinterpret this attempt as a resume with different secrets.
            require_standard_fresh_layout()
        elif not os.path.lexists(ROOT / ".env"):
            raise ValueError("Configuration disappeared during preflight; installation refused; preserve existing state")
        elif not os.path.lexists(ROOT / ".active-images.json"):
            build_prerequisites()
            build_checked = True
        published_db = None
        if build_checked:
            if "VARDRSEC_DATABASE_RECEIPT" in os.environ:
                from database_image import read_receipt

                read_receipt(ROOT, os.environ["VARDRSEC_DATABASE_RECEIPT"])
            elif standard_full_compose():
                from database_release import prepare

                published_db = prepare(ROOT)
        steps = list(INSTALL_STEPS)
        if prospective is None:
            print("Resuming: the existing .env is kept and its secrets are not regenerated.")
            steps.remove("configure")
        for step in steps:
            print(f"== {step}", flush=True)
            try:
                if step == "build" and os.path.lexists(ROOT / ".active-images.json"):
                    browser_address = select_full_installation()
                    print("Reusing the frozen Full image/network selection; build skipped.")
                    continue
                result = dispatch(argparse.Namespace(**{
                    **vars(args), "action": step,
                    "prepared_configuration": prospective if step == "configure" else None,
                    "build_prerequisites_checked": build_checked,
                    "published_db": published_db if step == "build" else None,
                }), parser)
                if step == "build":
                    browser_address = select_full_installation(verified_db=result)
            except Exception as error:
                python = "python" if os.name == "nt" else "python3"
                print(
                    f"\nInstall stopped at '{step}': {error}\n"
                    "Nothing was deleted and your credentials are untouched. Fix the cause "
                    f"(network, disk space, Docker) and run `{python} vardrsec.py install` again "
                    "to resume. If it stopped at database-role or later, the database volume "
                    f"exists: run the failed step yourself (`{python} vardrsec.py database-role`, "
                    "then `start` and `export-ca`).",
                    file=sys.stderr,
                )
                raise
        offer_trust = interactive_trust_provider()
        if offer_trust is None:
            print(installation_instructions(browser_address))
        else:
            print("Installed. Finish setup can verify your local certificate and open sign-in.", flush=True)
            try:
                finish_full_setup(offer_trust, browser_address, args.username)
            except (OSError, ValueError, EOFError, KeyboardInterrupt, subprocess.SubprocessError) as error:
                print(f"Installation succeeded. Finish setup stopped: {error}", file=sys.stderr)
                print("Run vardrsec.py finish-setup again or follow docs/installation.md.", file=sys.stderr)
    elif args.action in ("connect", "disconnect"):
        import runner_connection

        if args.action == "connect":
            return runner_connection.connect(ROOT, replace=getattr(args, "replace", False))
        return runner_connection.disconnect(ROOT)
    elif args.action == "finish-setup":
        offer_trust = interactive_trust_provider()
        if offer_trust is None:
            raise ValueError("Finish setup needs an interactive terminal on a supported host. See docs/installation.md.")
        model = json.loads(compose("config", "--format", "json", capture_output=True, text=True).stdout)
        finish_full_setup(offer_trust, full_browser_address(model), args.username, reconnect=getattr(args, "reconnect", False))
    elif args.action == "configure":
        configure(getattr(args, "prepared_configuration", None))
    elif args.action == "sources":
        sources(mapless=mapless)
    elif args.action == "build":
        if not mapless and os.path.lexists(ROOT / ".active-images.json"):
            raise ValueError("Full images are frozen; build in a separate workspace and use the controlled updater")
        if mapless and os.path.lexists(ROOT / ".active-images.mapless.json"):
            raise ValueError("Mapless images are frozen; build in a separate workspace and use the controlled updater")
        if not getattr(args, "build_prerequisites_checked", False):
            build_prerequisites()
        environment = dict(os.environ)
        if not mapless:
            environment["VARDRMAP_SOURCE_REVISION"] = map_source_revision()
        if getattr(args, "published_db", None) is not None:
            # Reuse the same receipt and freeze checks as an operator-supplied
            # image, including rechecking the recipe after source acquisition.
            with tempfile.TemporaryDirectory() as directory:
                receipt = Path(directory) / "published-database.json"
                receipt.write_text(json.dumps(args.published_db), encoding="utf-8")
                environment["VARDRSEC_DATABASE_RECEIPT"] = str(receipt)
                return build_images(mapless=False, environment=environment)
        return build_images(mapless=mapless, environment=environment)
    elif args.action == "database-role":
        import database_roles

        result = database_roles.apply(ROOT, backup=args.backup)
        if result["created_password"]:
            print("Added POSTGRES_APP_PASSWORD to .env (value not shown). Keep .env private.")
        print(
            "Application database role ready: the API will use non-superuser "
            f"{database_roles.APP}; {result['reassigned']} existing object(s) reassigned."
        )
    elif args.action == "start":
        if mapless:
            select_mapless_image(getattr(args, "runner_subnet", None))
            compose("--profile", "tools", "create", "--no-build", "runner")
            print("Mapless Runner prepared and stopped. Invoke runner explicitly; no background execution was started.")
            return
        frozen = os.path.lexists(ROOT / ".active-images.json")
        if not frozen:
            check_build_sources(os.environ.copy())
        image_flags = ("--no-build", "--pull", "never") if frozen else ()
        compose("up", "-d", *image_flags, "--wait", "--wait-timeout", "180", "db", "api", "web", "proxy")
        refresh_contact_link()
        import dashboard_dispatcher_service
        try:
            if dashboard_dispatcher_service.register_if_ready(ROOT):
                print("Full dispatcher ready for this installation.")
        except Exception as error:
            print(f"Full dispatcher registration needs attention: {error}", file=sys.stderr)
        print(
            "Services started. Export/enroll the CA before signing in. No scans were started."
        )
    elif args.action == "stop":
        compose("stop")
        print("Services stopped; volumes retained.")
    elif args.action == "export-ca":
        (ROOT / "trust").mkdir(exist_ok=True)
        compose(
            "cp", "proxy:/data/caddy/pki/authorities/local/root.crt", "trust/root.crt"
        )
        # Caddy's public certificate is root-only inside its storage. Runner's
        # different UID must be able to read this public Linux bind-mount export.
        (ROOT / "trust" / "root.crt").chmod(0o644)
        der = ssl.PEM_cert_to_DER_cert(
            (ROOT / "trust/root.crt").read_text(encoding="utf-8")
        )
        fingerprint = hashlib.sha256(der).hexdigest().upper()
        print(
            "Public CA SHA256 fingerprint: "
            + ":".join(fingerprint[i : i + 2] for i in range(0, len(fingerprint), 2))
        )
        print(
            "Exported only the public root certificate. Follow docs/installation.md to enroll trust explicitly."
        )
    elif args.action == "bootstrap":
        bootstrap_account(args.username, generated=args.generate_password)
    elif args.action == "runner":
        # The installed image set (.active-images.json after an update or restore)
        # is selected by compose(), unlike a plain `docker compose run`.
        invoke_runner(args)
    elif args.action in ("backup", "restore"):
        import recovery

        if args.destination is None:
            parser.error("--destination is required")
        if args.action == "backup":
            if args.recipient is not None:
                import backup_crypto

                backup_crypto.encrypted_backup(ROOT, args.destination, args.recipient)
            else:
                recovery.backup(ROOT, args.destination)
        else:
            if args.backup is None or not args.project:
                parser.error(
                    "restore requires --backup and a new --project vardrsec-restore-NAME"
                )
            recovery.restore(ROOT, args.backup, args.destination, args.project)
    elif args.action in ("update", "cancel-update"):
        import updater

        if args.action == "cancel-update":
            updater.cancel(ROOT)
        else:
            if not all((args.candidate, args.backup, args.destination, args.project)):
                parser.error(
                    "update requires --candidate, --backup, --destination and --project"
                )
            updater.update(
                ROOT, args.candidate, args.backup, args.destination, args.project
            )
    elif args.action in ("seal-backup", "unseal-backup"):
        import backup_crypto

        if args.backup is None or args.destination is None:
            parser.error("--backup and --destination are required")
        if args.action == "seal-backup":
            if args.recipient is None:
                parser.error("seal-backup requires --recipient")
            backup_crypto.seal(args.backup, args.destination, args.recipient)
        else:
            if args.identity is None:
                parser.error("unseal-backup requires --identity")
            backup_crypto.unseal(args.backup, args.destination, args.identity)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, FileExistsError) as exc:
        raise SystemExit(str(exc)) from None
    except subprocess.CalledProcessError as exc:
        raise SystemExit(exc.returncode) from None
