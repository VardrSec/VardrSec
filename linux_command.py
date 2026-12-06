"""Register the bundled CLI for one Linux user without editing shell profiles."""

import argparse
import json
import os
from pathlib import Path
import shlex
import stat
import sys
import tempfile

PREFIX = "# VardrSec Linux commands v1 "
NAMES = ("vardrsec", "vardrrunner")


def _bin_directory(*, create=False):
    home = Path.home().resolve(strict=True)
    for path in (home, home / ".local", home / ".local/bin"):
        if not os.path.lexists(path):
            if not create:
                return None
            path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o022):
            raise ValueError(f"Linux commands require a user-owned, non-writable-by-others directory: {path}")
    return path


def _script(installation, python):
    metadata = json.dumps({"installation": str(installation), "python": str(python)}, sort_keys=True)
    command = f"{shlex.quote(str(python))} {shlex.quote(str(Path(installation) / 'vardrsec.py'))}"
    return ("#!/bin/sh\n" + PREFIX + metadata + "\n"
            'case "${0##*/}" in\n'
            f'  vardrsec) exec {command} "$@" ;;\n'
            f'  vardrrunner) exec {command} --runner-cli "$@" ;;\n'
            '  *) exit 2 ;;\n'
            'esac\n').encode("utf-8")


def _binding(path):
    """Recognize only the exact generated regular file, never follow a link."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size > 16384):
                return None
            data = stream.read(16385)
        header = data.split(b"\n", 2)[1].decode("utf-8")
        if not header.startswith(PREFIX):
            return None
        binding = json.loads(header[len(PREFIX):])
        if (not isinstance(binding, dict) or set(binding) != {"installation", "python"}
                or any(not isinstance(value, str) or "\0" in value or not Path(value).is_absolute()
                       for value in binding.values())):
            return None
        if data == _script(**binding):
            return binding
    except (OSError, ValueError, IndexError):
        pass
    return None


def _runner_link(path):
    return path.is_symlink() and os.readlink(path) == NAMES[0]


def inspect(installation):
    """Return owned command paths, without creating directories or changing anything."""
    directory = _bin_directory()
    if directory is None:
        return ()
    primary, runner = (directory / name for name in NAMES)
    binding = _binding(primary)
    if not binding or binding["installation"] != str(Path(installation).resolve()):
        return ()
    return (primary, runner) if _runner_link(runner) else (primary,)


def remove(installation, expected):
    """Remove only the previewed registration, keeping other tools and directories."""
    if inspect(installation) != expected:
        raise ValueError("Linux command registration changed since the uninstall preview.")
    for path in reversed(expected):
        path.unlink()


def _publish(path, data, previous):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        staging = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), 0o700)
            if previous is None:
                # Atomic no-clobber creation even if another installer won the race.
                os.link(staging, path)
            else:
                if _binding(path) != previous:
                    raise ValueError("Linux command registration changed during setup.")
                os.replace(staging, path)
        finally:
            staging.unlink(missing_ok=True)


def register(installation, *, switch_installation=False):
    if sys.platform != "linux":
        raise ValueError("Linux command registration is available only on Linux.")
    installation = Path(installation).resolve(strict=True)
    python = Path(sys.executable).absolute()
    if not (installation / "vardrsec.py").is_file() or not python.is_file() or not os.access(python, os.X_OK):
        raise ValueError("Command registration requires the checkout and an executable Python.")
    directory = _bin_directory(create=True)
    primary, runner = (directory / name for name in NAMES)
    previous = _binding(primary)
    if os.path.lexists(primary) and previous is None:
        raise ValueError(f"An independent command already occupies {primary}.")
    if previous and previous["installation"] != str(installation) and not switch_installation:
        raise ValueError(f"The commands belong to {previous['installation']}. Use ./install.sh --register-command to switch.")
    if os.path.lexists(runner) and (not previous or not _runner_link(runner)):
        raise ValueError(f"An independent command already occupies {runner}.")
    for entry in os.get_exec_path():
        if Path(entry).resolve() == directory:
            continue
        for name in NAMES:
            candidate = Path(entry) / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                raise ValueError(f"An independent command already exists at {candidate}.")

    data = _script(installation, python)
    if previous is None:
        _publish(primary, data, None)
        try:
            runner.symlink_to(primary.name)
        except OSError:
            if _binding(primary) == {"installation": str(installation), "python": str(python)}:
                primary.unlink()
            raise
    else:
        if not os.path.lexists(runner):
            runner.symlink_to(primary.name)
        if previous != {"installation": str(installation), "python": str(python)} or not os.access(primary, os.X_OK):
            # Replacing the single binding switches both names together.
            _publish(primary, data, previous)
    return directory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--switch-installation", action="store_true")
    args = parser.parse_args()
    try:
        directory = register(Path(__file__).resolve().parent, switch_installation=args.switch_installation)
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from None
    print("Linux commands registered. Use vardrsec --help or vardrrunner --help.")
    if directory not in {Path(entry).resolve() for entry in os.get_exec_path()}:
        print('For this shell, run: export PATH="$HOME/.local/bin:$PATH"')
        print("No shell profile was modified.")


if __name__ == "__main__":
    main()
