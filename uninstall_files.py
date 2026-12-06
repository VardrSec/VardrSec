"""Identify and remove distribution files and dedicated pipx tools."""

from dataclasses import dataclass
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import zipfile

from installation_mode import MARKER


# Keep installation identity until all filesystem work that can fail has finished.
IDENTITY = (".active-images.json", ".active-images.mapless.json", MARKER, ".env")
CONNECTION_FILE = ".runner-connection.json"
FILES = (".last-update.json", ".update-state.json", ".update-private.yaml",
         "restore-receipt.json", ".managed-worker.json", CONNECTION_FILE)
SOURCES = {"map": "VardrMap", "runner": "VardrRunner", "gate": "VardrGate"}
COMPONENT_PACKAGES = tuple(name.lower() for name in SOURCES.values())
# The original VardrGate v0.1.0 release documents, verified against the tagged source.
GATE_RELEASE_DOCS = {
    "LICENSE": "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
    "README.md": "842c43db89c707738a261cc2802a8f16b1e5ff2a9c03681ea2620828056f61ed",
}


@dataclass(frozen=True)
class FilePlan:
    files: tuple
    caches: tuple
    retained: tuple


def _kind(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return "absent"
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        return "link"
    if stat.S_ISREG(info.st_mode):
        return "file"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    return "special"


def _clean_component(path, pin):
    if _kind(path / ".git") != "directory":
        return False
    # The installer fetches a single commit and checks it out detached. Even
    # a clean worktree may have saved branches, tags, stashes or linked worktrees.
    if os.path.lexists(path / ".git" / "worktrees"):
        return False

    def git(*args):
        return subprocess.run(
            ["git", "--no-optional-locks", "-c", "core.fsmonitor=false",
             "-C", str(path), *args], check=True, capture_output=True,
        ).stdout.strip()

    try:
        toplevel = Path(os.fsdecode(git("rev-parse", "--show-toplevel")))
        git_dir = Path(os.fsdecode(git("rev-parse", "--absolute-git-dir")))
        if toplevel != path or git_dir != path / ".git":
            return False
        head = git("rev-parse", "HEAD").decode("ascii")
        if not re.fullmatch(r"[0-9a-f]{40}", head):
            return False
        if head != pin:
            # Pulling new distribution code may update the pin without replacing
            # its old cached checkout. Git retains the installer's exact fetch.
            fetched = path / ".git" / "FETCH_HEAD"
            expected = f"{head}\t\t'{head}' of https://github.com/VardrSec/{SOURCES[path.name]}"
            if (_kind(fetched) != "file" or fetched.stat().st_size > 1024
                    or fetched.read_bytes().rstrip(b"\r\n") != expected.encode("ascii")):
                return False
        return (not git("for-each-ref", "--count=1", "--format=%(refname)")
                and not git("status", "--porcelain", "--untracked-files=all", "--ignored"))
    except (OSError, subprocess.CalledProcessError):
        return False


def _worker_note(root):
    description = "External managed-worker preparation, credentials and admission files"
    try:
        pointer = root / ".managed-worker.json"
        if pointer.stat().st_size > 16384:
            return description
        preparation = Path(json.loads(pointer.read_bytes())["preparation"])
        if preparation.is_absolute() and preparation.name == "preparation.json":
            return f"{description} (see {str(preparation)!r})"
    except (TypeError, KeyError, ValueError, OSError):
        pass
    return description


def inspect_files(root):
    root = Path(root).resolve(strict=True)
    files, caches, retained = [], [], []

    def inspect_file(name):
        kind = _kind(root / name)
        if kind == "file":
            if name == ".env":
                path = root / name
                if path.stat().st_size > 1024 * 1024:
                    retained.append(".env (unexpected size)")
                    return
                text = path.read_text(encoding="utf-8-sig")
                keys = set(re.findall(r"(?m)^\s*(?:export\s+)?(\w+)\s*=", text))
                if not {"POSTGRES_PASSWORD", "BACKEND_JWT_SECRET", "AUTH_SECRET"} <= keys:
                    retained.append(".env (not a recognized Full installation configuration)")
                    return
            files.append(name)
        elif kind != "absent":
            retained.append(f"{name} (unexpected type)")

    for name in FILES:
        inspect_file(name)
    if ".managed-worker.json" in files:
        retained.append(_worker_note(root))

    for directory in (".sources", "trust", "__pycache__"):
        path = root / directory
        kind = _kind(path)
        if kind == "absent":
            continue
        if kind != "directory":
            retained.append(f"{directory} (unexpected type)")
            continue
        entries = sorted(path.iterdir())
        pins = {}
        if directory == ".sources" and entries:
            manifest = root / "versions.json"
            if _kind(manifest) == "file":
                pins = json.loads(manifest.read_bytes())["components"]
        for entry in entries:
            name = entry.relative_to(root).as_posix()
            if name == "trust/root.crt":
                inspect_file(name)
            elif directory == "__pycache__" and entry.suffix == ".pyc" and (
                root / (entry.name.split(".")[0] + ".py")
            ).is_file():
                inspect_file(name)
            elif (directory == ".sources" and entry.name in SOURCES and _kind(entry) == "directory"
                  and _clean_component(entry, pins.get(entry.name, {}).get("commit", ""))):
                caches.append(name)
            else:
                retained.append(f"{name} (user files or unverified cache)")

    for name in IDENTITY:
        inspect_file(name)
    return FilePlan(tuple(files), tuple(caches), tuple(retained))


def _readonly_git_file(func, path, error):
    # Git marks object files read-only on Windows. Never change permissions on
    # a link or a shared hardlink in order to remove it.
    if os.name == "nt" and isinstance(error[1], PermissionError) and func in (os.unlink, os.remove):
        item = Path(path)
        if _kind(item) == "file" and item.stat().st_nlink == 1:
            item.chmod(stat.S_IREAD | stat.S_IWRITE)
            func(path)
            return
    raise error[1]


def remove_files(root, plan):
    root = Path(root).resolve(strict=True)
    if os.path.lexists(root / CONNECTION_FILE):
        raise ValueError("Disconnect the saved Runner credential before removing installation files.")
    current = inspect_files(root)
    # Imports during Docker or native trust cleanup can create additional
    # bytecode after preview. All other observed files must still agree.
    def durable(plan):
        return tuple(f for f in plan.files if not f.startswith("__pycache__/")), plan.caches, plan.retained

    if durable(current) != durable(plan):
        raise ValueError("Installation files changed since the preview. Run uninstall again.")
    for name in plan.caches:
        shutil.rmtree(root / name, onerror=_readonly_git_file)
    for name in current.files:
        if name not in IDENTITY:
            (root / name).unlink()
    for directory in ("trust", ".sources", "__pycache__"):
        path = root / directory
        if _kind(path) == "directory":
            try:
                path.rmdir()
            except OSError as exc:
                if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                    raise
    for name in IDENTITY:
        if name in plan.files:
            (root / name).unlink()


def inspect_pipx_packages():
    """List matching pipx environments, including parallel installations with suffixes."""
    if not shutil.which("pipx"):
        return ()
    result = subprocess.run(["pipx", "list", "--json"], check=True, capture_output=True)
    packages = []
    try:
        venvs = json.loads(result.stdout)["venvs"]
        if not isinstance(venvs, dict):
            raise ValueError
        for name, venv in sorted(venvs.items()):
            metadata = venv.get("metadata", {})
            main = metadata.get("main_package", {})
            package = main.get("package")
            if name not in COMPONENT_PACKAGES and package not in COMPONENT_PACKAGES:
                continue
            injected = metadata.get("injected_packages", {})
            if (package not in COMPONENT_PACKAGES or name != package + main.get("suffix", "")
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name)
                    or not isinstance(injected, dict)
                    or not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", item) for item in injected)):
                raise ValueError
            packages.append((name, *sorted(injected)))
        return tuple(packages)
    except (AttributeError, TypeError, KeyError, ValueError):
        raise ValueError("Cannot identify a dedicated pipx VardrSec component environment. Review pipx list first.") from None


def remove_pipx_package(expected):
    package = expected[0]
    current = next((item for item in inspect_pipx_packages() if item[0] == package), None)
    if current:
        if current != expected:
            raise ValueError(f"The pipx {package} environment changed. Review uninstall again.")
        subprocess.run(["pipx", "uninstall", package], check=True)
        if any(item[0] == package for item in inspect_pipx_packages()):
            raise ValueError(f"pipx still lists {package} after uninstall.")


def _pipx_directory(variable):
    result = subprocess.run(["pipx", "environment", "--value", variable], check=True,
                            capture_output=True, text=True, timeout=15)
    value = Path(result.stdout.strip())
    if not value.is_absolute():
        raise ValueError(f"pipx returned an invalid {variable} directory.")
    return value


def _orphaned_launcher(path, venvs):
    if _kind(path) != "file" or path.stat().st_nlink != 1 or path.stat().st_size > 1024 * 1024:
        return None
    data = path.read_bytes()
    if not data.startswith(b"MZ"):
        return None
    shebang = re.search(rb'#!(?:"([^"\r\n]+)"|([^"\r\n]+))\r?\n(?=PK\x03\x04)', data)
    if not shebang:
        return None
    python = Path(os.fsdecode(shebang.group(1) or shebang.group(2)))
    environment = python.parent.parent
    if (not python.is_absolute() or environment.parent.resolve() != venvs.resolve()
            or environment.name.casefold() != path.stem.casefold()
            or python.parent.name.casefold() != "scripts" or python.name.casefold() != "python.exe"
            or os.path.lexists(environment)):
        return None
    try:
        with zipfile.ZipFile(path) as launcher:
            script = launcher.getinfo("__main__.py")
            if script.file_size > 4096 or script.flag_bits & 1:
                return None
            entrypoint = launcher.read(script)
    except (KeyError, OSError, RuntimeError, zipfile.BadZipFile):
        return None
    for package in COMPONENT_PACKAGES:
        if (environment.name.casefold().startswith(package)
                and re.search(rb"(?m)^from " + package.encode() + rb"\.[\w.]+ import \w+\r?$", entrypoint)):
            return hashlib.sha256(data).hexdigest()
    return None


def inspect_pipx_launchers():
    """Find Windows launchers whose dedicated pipx environment is already gone."""
    if os.name != "nt" or not shutil.which("pipx"):
        return ()
    directory = _pipx_directory("PIPX_BIN_DIR")
    if _kind(directory) != "directory":
        return ()
    venvs = _pipx_directory("PIPX_LOCAL_VENVS")
    candidates = [path for path in directory.glob("*.exe")
                  if path.stem.casefold().startswith(COMPONENT_PACKAGES)]
    return tuple((path, digest) for path in sorted(candidates)
                 if (digest := _orphaned_launcher(path, venvs)))


def remove_pipx_launchers(expected, *, package_names=()):
    current = dict(inspect_pipx_launchers())
    for path, digest in expected:
        if os.path.lexists(path) and current.get(path) != digest:
            raise ValueError(f"The pipx launcher changed during uninstall: {path}")
    # A selected pipx environment may leave its own launcher behind. Do not
    # sweep up newly discovered launchers for packages outside the removal plan.
    selected = dict(expected)
    names = {name.casefold() for name in package_names}
    for path, digest in current.items():
        if path.stem.casefold() in names:
            selected[path] = digest
    for path, digest in selected.items():
        if not os.path.lexists(path):
            continue
        if _kind(path) != "file" or _sha256(path) != digest:
            raise ValueError(f"The pipx launcher changed during uninstall: {path}")
        path.unlink()


def clean_checkout(root, files, repository="VardrSec"):
    """Recognize a normal clone with no work outside the planned removals."""
    if (_kind(root) != "directory" or _kind(root / ".git") != "directory"
            or _kind(root / ".git" / "worktrees") != "absent"):
        return False

    def git(*args):
        return subprocess.run(
            ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(root), *args],
            check=True, capture_output=True,
        ).stdout

    try:
        if Path(os.fsdecode(git("rev-parse", "--show-toplevel").strip())).resolve() != root:
            return False
        if Path(os.fsdecode(git("rev-parse", "--absolute-git-dir").strip())).resolve() != root / ".git":
            return False
        origin = git("config", "--local", "--get", "remote.origin.url").strip().lower()
        remote = f"vardrsec/{repository.lower()}".encode()
        if origin.removesuffix(b".git") not in (b"https://github.com/" + remote, b"git@github.com:" + remote):
            return False
        component = repository != "VardrSec"
        refs = ("--all", "--reflog") if component else ("--branches", "--tags")
        if git("rev-list", "HEAD", *refs, "--not", "--remotes=origin", "--max-count=1").strip():
            return False
        if git("stash", "list").strip():
            return False
        if any(entry[:1].islower() or entry.startswith(b"S ")
               for entry in git("ls-files", "-v", "-z").split(b"\0")):
            return False
        # A sibling's submodules can contain their own refs and local work.
        if component and any(entry.startswith(b"160000 ") for entry in git("ls-files", "--stage", "-z").split(b"\0")):
            return False
        allowed = set() if component else {*files.files, ".update-lock", ".uninstall-docker.json"}
        for entry in git("status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored").split(b"\0"):
            if not entry:
                continue
            name = os.fsdecode(entry[3:]).rstrip("/")
            if entry[:2] not in (b"??", b"!!") or (
                name not in allowed and not any(name == cache or name.startswith(cache + "/") for cache in files.caches)
            ):
                return False
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


def remove_checkout(root, repository="VardrSec"):
    if not clean_checkout(root, FilePlan((), (), ()), repository):
        raise ValueError("The Git checkout changed during uninstall. Review it before removing it.")
    shutil.rmtree(root, onerror=_readonly_git_file)


def inspect_component_checkouts(root):
    clean, kept = [], []
    for repository in SOURCES.values():
        path = root.parent / repository
        if _kind(path) != "directory" or _kind(path / ".git") == "absent":
            continue
        selected = clean if clean_checkout(path, FilePlan((), (), ()), repository) else kept
        selected.append(path)
    return tuple(clean), tuple(kept)


def runner_profile():
    profile = Path.home() / ".vardrmap"
    kind = _kind(profile)
    if kind not in ("directory", "absent"):
        raise ValueError(f"Expected a regular VardrRunner profile directory at {profile}.")
    return profile if kind == "directory" else None


def remove_runner_profile(profile):
    current = runner_profile()
    if current == profile:
        shutil.rmtree(profile, onerror=_readonly_git_file)


def inspect_windows_gate():
    """Recognize a per-user Gate release in the dedicated Windows Programs folder."""
    local_data = os.environ.get("LOCALAPPDATA")
    go = shutil.which("go.exe")
    if not local_data or not go:
        return ()
    programs = Path(local_data) / "Programs"
    directory = programs / "VardrGate"
    binary = directory / "vardrgate.exe"
    if not programs.is_absolute() or any(_kind(path) != "directory" for path in (programs, directory)):
        return ()
    if _kind(binary) != "file" or binary.stat().st_nlink != 1 or binary.stat().st_size > 64 * 1024 * 1024:
        return ()
    result = subprocess.run([go, "version", "-m", str(binary)], capture_output=True, timeout=15)
    metadata = {tuple(line.split()[:2]) for line in result.stdout.splitlines()[1:]}
    if result.returncode or (b"path", b"github.com/VardrSec/vardrgate/cmd/vardrgate") not in metadata:
        return ()
    files = [(binary, _sha256(binary))]
    for name, digest in GATE_RELEASE_DOCS.items():
        path = directory / name
        if _kind(path) == "file" and path.stat().st_size < 65536 and _sha256(path) == digest:
            files.append((path, digest))
    return tuple(files)


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def remove_windows_gate(expected):
    if expected != inspect_windows_gate():
        raise ValueError("The standalone VardrGate files changed. Review uninstall again.")
    # Remove the identifying executable last so an interrupted removal can retry.
    for path, _ in reversed(expected):
        path.unlink()
    directory = expected[0][0].parent
    if not any(directory.iterdir()):
        directory.rmdir()
