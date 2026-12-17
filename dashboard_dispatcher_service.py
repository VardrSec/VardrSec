"""Per-user Full dispatcher startup. No contact secret or Runner key is stored here."""

import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path
import subprocess
import sys


MARKER = "# VardrSec Full dashboard dispatcher v1"


def watch_subprocess_options():
    """Keep Docker children of the detached Windows watcher off the desktop."""
    if sys.platform == "win32" and sys.argv[1:2] == ["dashboard-dispatch-watch"]:
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


@contextmanager
def watch_lock(root):
    """Keep one Windows watcher per installation while its process is alive."""
    if sys.platform != "win32":
        yield True
        return
    import msvcrt

    path = Path(root) / ".dashboard-dispatch-watch-lock"
    if path.is_symlink():
        raise ValueError("Dispatcher watcher lock must be a regular file.")
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(descriptor, "r+b", buffering=0) as handle:
        if os.fstat(handle.fileno()).st_size == 0:
            handle.write(b"0")
        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def watcher_running(root):
    with watch_lock(root) as acquired:
        return not acquired


def _name(root):
    return "vardrsec-dispatch-" + hashlib.sha256(str(root.resolve()).encode()).hexdigest()[:16]


def _entry(root):
    if not (root / "vardrsec.py").is_file():
        raise ValueError("The Full dispatcher checkout is missing.")
    return [sys.executable, str(root / "vardrsec.py"), "dashboard-dispatch-watch"]


def _startup(root):
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if not appdata or not Path(appdata).is_dir():
            raise ValueError("The current Windows user's Startup directory is unavailable.")
        directory = Path(appdata) / "Microsoft/Windows/Start Menu/Programs/Startup"
        if not directory.is_dir():
            raise ValueError("The current Windows user's Startup directory is unavailable.")
        return directory / (_name(root) + ".vbs")
    if sys.platform == "linux":
        return Path.home() / ".config/systemd/user" / (_name(root) + ".service")
    raise ValueError("Automatic Full dispatch requires Windows or Linux.")


def _contents(root):
    command = _entry(root)
    if sys.platform == "win32":
        # WScript runs this in the current user's session without leaving a
        # console open at sign-in. No shell or credential value is embedded.
        if any(any(c in value for c in '%!"\r\n') for value in command):
            raise ValueError("The installation path cannot be used in Windows Startup.")
        quoted = '"' + command[0] + '" "' + command[1] + '" ' + command[2]
        return ("' " + MARKER[2:] + "\r\n"
                + 'CreateObject("WScript.Shell").Run "' + quoted.replace('"', '""') + '", 0, False\r\n')
    # systemd handles a quoted path as one argument; percent specifiers are
    # rejected because they are expanded even inside quotation marks.
    if any(any(c in value for c in '%"\\\r\n') for value in command):
        raise ValueError("The installation path cannot be used in a user service.")
    return (MARKER + "\n[Unit]\nDescription=VardrSec Full dashboard dispatcher\n"
            "[Service]\nType=simple\nExecStart=" + " ".join('"' + value + '"' for value in command)
            + "\nRestart=always\nRestartSec=5\n[Install]\nWantedBy=default.target\n")


def register(root):
    root = Path(root).resolve(strict=True)
    path = _startup(root)
    contents = _contents(root)
    if path.is_symlink():
        raise ValueError("Dispatcher startup entry must be a regular file.")
    if path.exists() and path.read_text(encoding="utf-8") != contents.replace("\r\n", "\n"):
        raise ValueError("A different dispatcher startup entry occupies this installation.")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not os.path.lexists(path):
        with path.open("x", encoding="utf-8", newline="") as out:
            out.write(contents)
        path.chmod(0o600)
    if sys.platform == "linux":
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True, timeout=20)
        subprocess.run(["systemctl", "--user", "enable", "--now", path.name], check=True, timeout=20)
    elif not watcher_running(root):
        # Startup launches at the next user sign-in; start now in the same
        # user session so Credential Manager remains scoped to the operator.
        # An existing startup entry does not prove its previous process survived.
        subprocess.Popen(_entry(root), cwd=root, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP)


def register_if_ready(root):
    """Activate Full dispatch after an existing protected contact is ready."""
    root = Path(root).resolve(strict=True)
    if (root / ".managed-worker.json").exists():
        return False
    import runner_connection
    import recovery

    record = runner_connection.inspect_connection(root)
    if (not isinstance(record, dict) or record.get("schema_version") != 2
            or record.get("stage") != "active"
            or not runner_connection.active_desktop_contact(record)):
        return False
    model = json.loads(recovery.compose(
        root, "config", "--format", "json", capture_output=True, text=True,
    ).stdout)
    environment = model["services"]["api"].get("environment", {})
    if (environment.get("VARDRMAP_AUTO_DISPATCH") != "1"
            or environment.get("VARDRMAP_DASHBOARD_RUN_AUTHORITY") != "1"):
        return False
    if runner_connection.inspect_connection(root) != record:
        raise ValueError("The Full installation contact changed during dispatcher registration.")
    register(root)
    return True


def remove(root):
    root = Path(root).resolve(strict=True)
    path = _startup(root)
    if not path.exists():
        return
    if (path.is_symlink() or not path.is_file()
            or path.read_text(encoding="utf-8") != _contents(root).replace("\r\n", "\n")):
        raise ValueError("Dispatcher startup entry changed; inspect it before removal.")
    if sys.platform == "linux":
        subprocess.run(["systemctl", "--user", "disable", "--now", path.name], check=True, timeout=20)
    path.unlink()
    if sys.platform == "linux":
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True, timeout=20)
