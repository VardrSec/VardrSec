"""Deliver one host-held credential without taking the Runner terminal's stdin.

Docker's saved command/environment never contains the packet. A second, bounded
exec invocation writes it to a private FIFO inside the invocation container. The
FIFO lives in /dev/shm and is removed before Runner starts. Failed startup stops
only a verified invocation container; retained containers and evidence are not
deleted here.
"""

import json
import os
import re
import subprocess
import threading
import time

from connection_runtime import APPLY_SOURCE, packet
from dashboard_dispatcher_service import watch_subprocess_options


LABEL = "com.vardrsec.connection"
DELIVERED = "VARDRSEC_CONNECTION_DELIVERED\n"
STARTUP_TIMEOUT = 20.0
CONTROL_TIMEOUT = 3.0
SENDER_TIMEOUT = 5.0


class TransportError(ValueError):
    """Sanitized transport failure, suitable for the operator terminal."""


HANDOFF_SOURCE = r'''
import os as _ct_os
import stat as _ct_stat
import sys as _ct_sys
import time as _ct_time

def _ct_receive():
    directory = "/dev/shm/vardrsec-connection"
    directory_fd = fifo_fd = None
    created = fifo_created = False
    try:
        _ct_os.mkdir(directory, 0o700)
        created = True
        directory_fd = _ct_os.open(directory, _ct_os.O_RDONLY | _ct_os.O_DIRECTORY | _ct_os.O_NOFOLLOW)
        info = _ct_os.fstat(directory_fd)
        if info.st_uid != _ct_os.geteuid() or _ct_stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("private handoff directory required")
        _ct_os.mkfifo("credential", 0o600, dir_fd=directory_fd)
        fifo_created = True
        fifo_fd = _ct_os.open("credential", _ct_os.O_RDONLY | _ct_os.O_NONBLOCK | _ct_os.O_NOFOLLOW,
                              dir_fd=directory_fd)
        raw = bytearray()
        deadline = _ct_time.monotonic() + 20.0
        while _ct_time.monotonic() < deadline:
            try:
                chunk = _ct_os.read(fifo_fd, 1025 - len(raw))
            except BlockingIOError:
                chunk = None
            if chunk:
                raw.extend(chunk)
                if len(raw) > 1024:
                    raise ValueError("oversized credential packet")
            elif chunk == b"" and raw:
                # Sender flushes its nonsecret delivery marker before closing
                # this writer. Keep the original terminal stdin untouched.
                if raw[-1:] != b"\n" or raw.count(b"\n") != 1:
                    raise ValueError("incomplete credential packet")
                return bytes(raw[:-1])
            _ct_time.sleep(0.02)
        raise ValueError("credential handoff expired")
    finally:
        if fifo_fd is not None:
            _ct_os.close(fifo_fd)
        if fifo_created:
            _ct_os.unlink("credential", dir_fd=directory_fd)
        if directory_fd is not None:
            _ct_os.close(directory_fd)
        if created:
            _ct_os.rmdir(directory)

try:
    _connection_packet = _ct_receive()
except Exception:
    print("Runner credential handoff refused.", file=_ct_sys.stderr)
    raise SystemExit(2) from None
'''


SENDER_SOURCE = r'''
import errno as _ct_errno
import os as _ct_os
import stat as _ct_stat
import sys as _ct_sys
import time as _ct_time

def _ct_send():
    raw = _ct_sys.stdin.buffer.read(1025)
    if not 0 < len(raw) <= 1024 or raw[-1:] != b"\n" or raw.count(b"\n") != 1:
        raise ValueError("unsupported credential packet")
    deadline = _ct_time.monotonic() + 20.0
    while _ct_time.monotonic() < deadline:
        directory_fd = fifo_fd = None
        try:
            directory_fd = _ct_os.open("/dev/shm/vardrsec-connection",
                _ct_os.O_RDONLY | _ct_os.O_DIRECTORY | _ct_os.O_NOFOLLOW)
            directory = _ct_os.fstat(directory_fd)
            if directory.st_uid != _ct_os.geteuid() or _ct_stat.S_IMODE(directory.st_mode) != 0o700:
                raise ValueError("private handoff directory required")
            fifo_fd = _ct_os.open("credential", _ct_os.O_WRONLY | _ct_os.O_NONBLOCK | _ct_os.O_NOFOLLOW,
                                  dir_fd=directory_fd)
            fifo = _ct_os.fstat(fifo_fd)
            if (not _ct_stat.S_ISFIFO(fifo.st_mode) or fifo.st_uid != _ct_os.geteuid()
                    or _ct_stat.S_IMODE(fifo.st_mode) != 0o600 or fifo.st_nlink != 1):
                raise ValueError("private handoff FIFO required")
            if _ct_os.write(fifo_fd, raw) != len(raw):
                raise ValueError("incomplete credential handoff")
            print("VARDRSEC_CONNECTION_DELIVERED", flush=True)
            return
        except OSError as error:
            if error.errno not in (_ct_errno.ENOENT, _ct_errno.ENXIO, _ct_errno.EAGAIN):
                raise
        finally:
            if fifo_fd is not None:
                _ct_os.close(fifo_fd)
            if directory_fd is not None:
                _ct_os.close(directory_fd)
        _ct_time.sleep(0.05)
    raise ValueError("credential handoff expired")

try:
    _ct_send()
except Exception:
    print("Runner credential handoff refused.", file=_ct_sys.stderr)
    raise SystemExit(2) from None
'''


RUNNER_SOURCE = HANDOFF_SOURCE + APPLY_SOURCE + "\nfrom vardrrunner.cli import app\napp(prog_name='vardrrunner')\n"
QUEUE_SOURCE = HANDOFF_SOURCE + APPLY_SOURCE + "\nfrom vardrrunner.egress_bootstrap import main\nmain()\n"

INSPECT = ('{"id":{{json .Id}},"image":{{json .Image}},"name":{{json .Name}},"running":{{json .State.Running}},'
           '"label":{{json (index .Config.Labels "com.vardrsec.connection")}},'
           '"entrypoint":{{json .Config.Entrypoint}},"command":{{json .Config.Cmd}},'
           '"user":{{json .Config.User}},"environment":{{json .Config.Env}}}')


def _inspect(docker, name, image, backend, source, user, *, cwd, env, timeout=CONTROL_TIMEOUT):
    result = subprocess.run([*docker, "container", "inspect", name, "--format", INSPECT],
                            cwd=cwd, env=env, capture_output=True, text=True,
                            timeout=max(0.1, timeout), check=False, **watch_subprocess_options())
    if result.returncode:
        return None
    try:
        # Include room for the existing bounded queue input envelope and
        # protected-network lists. Raw metadata is never included in errors.
        if len(result.stdout) > 262144:
            raise ValueError
        value = json.loads(result.stdout)
        command = (value.get("entrypoint") or []) + (value.get("command") or [])
        environment = value.get("environment")
        if type(environment) is not list or any(type(item) is not str for item in environment):
            raise ValueError
        management = {}
        for item in environment:
            variable, separator, setting = item.partition("=")
            if variable in ("VARDRMAP_URL", "REQUESTS_CA_BUNDLE", "VARDRMAP_API_KEY"):
                if not separator or variable in management:
                    raise ValueError
                management[variable] = setting
        if (value.get("name") != "/" + name or value.get("label") != name or value.get("image") != image
                or re.fullmatch(r"[0-9a-f]{64}", value.get("id", "")) is None
                or type(value.get("running")) is not bool
                or value.get("user") != user
                or management.get("VARDRMAP_URL") != backend
                or management.get("REQUESTS_CA_BUNDLE") != "/trust/root.crt"
                or management.get("VARDRMAP_API_KEY", "") != ""
                or command[:5] != ["/usr/local/bin/python", "-I", "-B", "-c", source]):
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise TransportError("Runner credential handoff found a different container; no credential was sent.") from None
    return value


def _stop(client, docker, container_id, *, cwd, env):
    # A container ID becomes eligible only after exact name, ownership label,
    # identity and bootstrap verification. Never remove retained audit state.
    if container_id:
        try:
            subprocess.run([*docker, "kill", container_id], cwd=cwd, env=env,
                           capture_output=True, timeout=5, check=False, **watch_subprocess_options())
        except (OSError, subprocess.TimeoutExpired):
            pass
    if client.poll() is None:
        client.terminate()
        try:
            client.wait(timeout=5)
        except subprocess.TimeoutExpired:
            client.kill()
            client.wait(timeout=5)


def run(command, *, docker, name, image, backend, key, ca_sha256, user, cwd, env=None):
    """Run a fixed credential bootstrap with inherited terminal streams.

    The caller adds --name and --label com.vardrsec.connection=<name>, and uses
    RUNNER_SOURCE (10001:10001) or QUEUE_SOURCE (0:0) as Python's -c program.
    The actual container image must match the verified frozen image ID.
    Existing --rm/export retention choices remain owned by that caller.
    """
    if (not isinstance(name, str)
            or re.fullmatch(r"vardrsec-(?:connection|invocation)-[0-9a-f]{32}", name) is None
            or user not in ("10001:10001", "0:0") or not isinstance(image, str)
            or re.fullmatch(r"sha256:[0-9a-f]{64}", image) is None):
        raise TransportError("Invalid Runner credential handoff identity.")
    endpoint = re.fullmatch(r"https://vardrsec\.localhost:([0-9]{1,5})/backend", backend) if isinstance(backend, str) else None
    if endpoint is None or not 1 <= int(endpoint[1]) <= 65535:
        raise TransportError("Invalid Runner credential handoff endpoint.")
    if key is None or ca_sha256 is None:
        raise TransportError("Runner credential handoff requires a verified key and certificate binding.")
    payload = packet(key, ca_sha256)
    source = QUEUE_SOURCE if user == "0:0" else RUNNER_SOURCE
    environment = dict(os.environ if env is None else env)
    # An explicit blank overrides any legacy .env interpolation. Removing this
    # variable would allow Compose to resurrect that plaintext credential.
    environment["VARDRMAP_API_KEY"] = ""
    docker, command = list(docker), list(command)
    if any(key in item for item in [*docker, *command]):
        raise TransportError("Runner credentials cannot be supplied in command arguments.")
    try:
        if _inspect(docker, name, image, backend, source, user, cwd=cwd, env=environment) is not None:
            raise TransportError("Runner invocation name already exists; no credential was sent.")
        # Do not redirect stdin/stdout/stderr: Compose retains its existing TTY
        # detection and Runner keeps direct access to the operator's terminal.
        client = subprocess.Popen(command, cwd=cwd, env=environment, **watch_subprocess_options())
    except (OSError, subprocess.TimeoutExpired):
        raise TransportError("Runner credential handoff could not start Docker.") from None

    state = {"id": None, "delivered": False, "error": None}
    stop = threading.Event()
    ready = threading.Event()
    deadline = time.monotonic() + STARTUP_TIMEOUT

    def deliver():
        try:
            while not stop.is_set() and time.monotonic() < deadline:
                if client.poll() is not None:
                    break
                remaining = deadline - time.monotonic()
                value = _inspect(docker, name, image, backend, source, user, cwd=cwd, env=environment,
                                 timeout=min(CONTROL_TIMEOUT, remaining))
                if value is not None:
                    state["id"] = value["id"]
                    if value["running"] and not stop.is_set():
                        result = subprocess.run(
                            [*docker, "exec", "-i", "--user", user, value["id"],
                             "/usr/local/bin/python", "-I", "-B", "-c", SENDER_SOURCE],
                            input=payload, text=True, capture_output=True, cwd=cwd, env=environment,
                            timeout=max(0.1, min(SENDER_TIMEOUT, deadline - time.monotonic())), check=False,
                            **watch_subprocess_options(),
                        )
                        # Receiver waits for FIFO EOF, so the fixed marker is
                        # emitted before Runner can exit and stop docker-exec.
                        if result.stdout == DELIVERED:
                            state["delivered"] = True
                            return
                        raise TransportError("Runner credential handoff failed; inspect the invocation before retrying.")
                stop.wait(0.05)
            raise TransportError("Runner did not accept its credential before the startup deadline.")
        except (OSError, subprocess.TimeoutExpired, TransportError):
            state["error"] = "Runner credential handoff failed or timed out; inspect the invocation before retrying."
        finally:
            ready.set()

    worker = threading.Thread(target=deliver, name="vardrsec-credential-handoff", daemon=True)
    worker.start()
    try:
        while not ready.wait(0.1):
            if time.monotonic() > deadline + 1:
                raise TransportError("Runner credential handoff exceeded its startup deadline.")
        if not state["delivered"]:
            raise TransportError(state["error"] or "Runner credential handoff failed.")
        return subprocess.CompletedProcess(command, client.wait())
    except BaseException:
        stop.set()
        _stop(client, docker, state["id"], cwd=cwd, env=environment)
        raise
    finally:
        stop.set()
        worker.join(timeout=max(CONTROL_TIMEOUT, SENDER_TIMEOUT) + 1)
