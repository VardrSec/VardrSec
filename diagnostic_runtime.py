"""Contain one approved local diagnostic in an isolated, retained Docker container."""

import os
from pathlib import Path
import re
import stat
import subprocess
import uuid

import worker_host as host
import worker_prepare as preparation
import worker_runtime as runtime


_MOUNT = "/run/vardr-diagnostic"
_STATE = "/home/runner/.vardrmap"
_COMMAND = ["-I", "-m", "vardrrunner.local_diagnostic"]
_LABEL = "io.vardrsec.local-diagnostic"
_ZERO = "0001-01-01T00:00:00Z"
_EXIT_CODES = {"completed": 0, "stopped": 3, "failed": 1}
_IDENTITY = {"request_id", "engagement_id", "binding", "owner"}
_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError)


def _require(value):
    if not value:
        raise ValueError("diagnostic_runtime_refused")


def _response(state, result=None):
    return {"state": state, "result": result}


def _directory(path, *, mode=0o700):
    info = path.lstat()
    _require(stat.S_ISDIR(info.st_mode) and path.resolve(strict=True) == path
             and not getattr(info, "st_file_attributes", 0) & 0x400)
    if os.name != "nt":
        _require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == mode)


def _read(path, *, array=False, limit=8192):
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and not path.is_symlink() and info.st_nlink == 1
             and not getattr(info, "st_file_attributes", 0) & 0x400)
    if os.name != "nt":
        _require(info.st_uid == os.getuid() and not stat.S_IMODE(info.st_mode) & 0o077)
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    _require(len(raw) <= limit)
    return host._json(raw, array=array)


def _write(path, value, *, public=False):
    raw = host.canonical(value)
    _require(len(raw) <= 8192)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(raw)
        if public and os.name != "nt":
            os.fchmod(output.fileno(), 0o444)
        output.flush()
        os.fsync(output.fileno())
    if os.name != "nt":
        # Persist the directory entries before giving the Docker daemon authority.
        for directory in (path.parent, path.parent.parent):
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)


def _record(path, value):
    try:
        _write(path, value)
    except FileExistsError:
        _require(_read(path) == value)


_CHECK_ACL = r"""
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.Encoding]::UTF8
$acl = [IO.Directory]::GetAccessControl([Console]::ReadLine())
$sid = [Security.Principal.SecurityIdentifier]
$current = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$allowed = @($current,'S-1-5-18','S-1-5-32-544')
if ($acl.GetOwner($sid).Value -notin $allowed) { exit 1 }
foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
    if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed) { exit 1 }
}
"""


def _private_root(path):
    preparation._existing_private(path)
    if os.name == "nt":
        shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        checked = subprocess.run(
            [str(shell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _CHECK_ACL],
            input=(str(path) + "\n").encode(), capture_output=True, timeout=10, check=False,
        )
        _require(checked.returncode == 0)


def _identity(root, setup, client, request):
    root = Path(root).resolve(strict=True)
    private = Path(setup["private_root"])
    _require(Path(setup["installation"]).resolve(strict=True) == root
             and setup["context"] == client.context)
    _private_root(private)
    identifiers = {field: request[field] for field in _IDENTITY}
    host._uuid(identifiers["request_id"])
    host._uuid(identifiers["engagement_id"])
    host._hash(identifiers["binding"])
    _require(host._identifier(identifiers["owner"]) == setup["owner_id"])
    image = setup["worker_image"]
    _require(re.fullmatch(r"sha256:[0-9a-f]{64}", image))
    config_path = Path(setup["launch_config"])
    _require(config_path.parent == private)
    config = _read(config_path, limit=16384)
    daemon = host._identifier(config["daemon_id"])
    _require(config["local_endpoint"] == client.endpoint)
    installation = host.digest({"root": os.path.normcase(str(root)), "project": setup["project"]})
    volume = "vardr-diagnostic-" + installation[:40]
    name = volume + "-" + identifiers["request_id"]
    directory = private / ("diagnostic-" + identifiers["request_id"])
    _require(not any(ch in str(directory) for ch in ',\"\r\n'))
    metadata = {"identity": identifiers, "installation": installation, "daemon": daemon,
                "image": image, "name": name, "volume": volume}
    return root, directory, metadata


def _source_matches(source, expected):
    if os.path.normcase(source) == os.path.normcase(str(expected)):
        return True
    if os.name == "nt" and re.fullmatch(r"[A-Za-z]:", expected.drive):
        desktop = expected.drive[0].lower() + "/" + "/".join(expected.parts[1:])
        return source.casefold() in {("/run/desktop/mnt/host/" + desktop).casefold(),
                                     ("/host_mnt/" + desktop).casefold()}
    return False


def _approval(setup, metadata, expected, approval):
    _require(type(expected) is dict and set(expected) == _IDENTITY | {"issuer_id", "key_id", "public_key"}
             and {k: expected[k] for k in _IDENTITY} == metadata["identity"]
             and expected["issuer_id"] == setup["issuer_id"]
             and expected["key_id"] == setup["operator_key_id"])
    trust_path = Path(setup["public_trust"])
    _require(trust_path.parent == Path(setup["private_root"]))
    trusted = [row for row in _read(trust_path, array=True, limit=16384)
               if type(row) is dict and row["issuer_id"] == expected["issuer_id"] and row["key_id"] == expected["key_id"]
               and row["revoked"] is False and "approval" in row["purposes"] and "map" in row["origins"]]
    _require(len(trusted) == 1 and trusted[0]["public_key"] == expected["public_key"]
             and type(approval) is dict)
    _require(len(host.canonical(approval)) <= 8192)


class _Container:
    def __init__(self, root, directory, client, metadata, nonce):
        self.root = root
        self.directory = directory
        self.client = client
        self.metadata = metadata
        self.labels = {_LABEL: metadata["installation"], _LABEL + ".request": nonce}

    def docker(self, *args, timeout=12):
        return preparation._docker(self.client, self.root, *args, timeout=timeout)

    def daemon(self):
        value = self.docker("info", "--format", '{"id":{{json .ID}},"os":{{json .OSType}}}')
        _require(host._json(value) == {"id": self.metadata["daemon"], "os": "linux"})

    def _volume(self):
        raw = self.docker("volume", "inspect", "--format", "{{json .}}", self.metadata["volume"])
        row = host._json(raw)
        _require(row["Driver"] == row["Scope"] == "local" and row["Name"] == self.metadata["volume"]
                 and row["Options"] in (None, {}) and row["Labels"] == {_LABEL: self.labels[_LABEL]})

    def create(self):
        data = self.metadata
        self.daemon()
        self.docker("volume", "create", "--driver", "local", "--label", f"{_LABEL}={data['installation']}",
                    data["volume"])
        self._volume()
        self.daemon()
        labels = [item for key, value in self.labels.items() for item in ("--label", f"{key}={value}")]
        raw = self.docker(
            "container", "create", "--name", data["name"], "--pull", "never",
            "--network", "none", "--ipc", "private", "--cgroupns", "private", "--init=false",
            "--restart=no", "--no-healthcheck", "--read-only", "--user", "10001:10001",
            "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--stop-signal", "SIGTERM",
            "--pids-limit", "16", "--memory", "128m", "--cpus", "1",
            "--log-driver", "local", "--log-opt", "max-size=1m", "--log-opt", "max-file=1",
            "--log-opt", "compress=false",
            "--mount", f"type=volume,source={data['volume']},target={_STATE}",
            "--mount", f"type=bind,source={self.directory / 'public'},target={_MOUNT},readonly",
            *labels, "--entrypoint", "python", data["image"], *_COMMAND,
        )
        cid = raw.decode("ascii").strip()
        _require(re.fullmatch(r"[0-9a-f]{64}", cid))
        _record(self.directory / "container.json", {"id": cid})
        row = self.inspect(cid)
        _require(row["Status"] == "created" and row["StartedAt"] == _ZERO
                 and row["Running"] is False and row["Pid"] == 0)
        self.daemon()
        self.docker("container", "start", cid)

    def inspect(self, selector):
        # Project only lifecycle and isolation metadata. Avoid the full container
        # object and its environment, even on a foreign container name collision.
        fields = {"id": ".Id", "name": ".Name", "image": ".Image", "restart_count": ".RestartCount",
                  "state": ".State", "labels": ".Config.Labels", "entrypoint": ".Config.Entrypoint",
                  "command": ".Config.Cmd", "user": ".Config.User", "stop_signal": ".Config.StopSignal",
                  "network": ".HostConfig.NetworkMode", "pid": ".HostConfig.PidMode",
                  "ipc": ".HostConfig.IpcMode", "cgroup": ".HostConfig.CgroupnsMode",
                  "init": ".HostConfig.Init", "read_only": ".HostConfig.ReadonlyRootfs",
                  "privileged": ".HostConfig.Privileged", "cap_drop": ".HostConfig.CapDrop",
                  "cap_add": ".HostConfig.CapAdd", "security": ".HostConfig.SecurityOpt",
                  "restart": ".HostConfig.RestartPolicy.Name", "auto_remove": ".HostConfig.AutoRemove",
                  "binds": ".HostConfig.Binds", "volumes_from": ".HostConfig.VolumesFrom",
                  "mount_options": ".HostConfig.Mounts", "mounts": ".Mounts"}
        query = "{" + ",".join(f'"{key}":{{{{json {value}}}}}' for key, value in fields.items()) + "}"
        row = host._json(self.docker("container", "inspect", "--format", query, selector))
        data = self.metadata
        cid = row["id"]
        _require(re.fullmatch(r"[0-9a-f]{64}", cid) and selector in (cid, data["name"])
                 and row["name"] == "/" + data["name"] and row["image"] == data["image"]
                 and row["restart_count"] == 0
                 and all(row["labels"].get(k) == v for k, v in self.labels.items()))
        _require(row["entrypoint"] == ["python"] and row["command"] == _COMMAND
                 and row["user"] == "10001:10001" and row["stop_signal"] == "SIGTERM")
        _require(row["network"] == "none" and row["pid"] == "" and row["ipc"] == "private"
                 and row["cgroup"] == "private" and row["init"] is False and row["read_only"] is True
                 and row["privileged"] is False and row["cap_drop"] == ["ALL"] and not row["cap_add"]
                 and row["security"] in (["no-new-privileges=true"], ["no-new-privileges:true"])
                 and row["restart"] in ("", "no") and row["auto_remove"] is False
                 and not row["binds"] and not row["volumes_from"])
        options = {m["Target"]: m for m in row["mount_options"]}
        mounts = {m["Destination"]: m for m in row["mounts"]}
        _require(len(options) == len(row["mount_options"]) == len(mounts) == len(row["mounts"]) == 2
                 and set(options) == set(mounts) == {_MOUNT, _STATE})
        public, volume = options[_MOUNT], options[_STATE]
        _require(public["Type"] == "bind" and public["ReadOnly"] is True
                 and _source_matches(public["Source"], self.directory / "public")
                 and volume["Type"] == "volume" and volume["Source"] == data["volume"]
                 and volume.get("ReadOnly", False) is False)
        _require(mounts[_MOUNT]["Type"] == "bind" and mounts[_MOUNT]["RW"] is False
                 and _source_matches(mounts[_MOUNT]["Source"], self.directory / "public")
                 and mounts[_STATE]["Type"] == "volume" and mounts[_STATE]["RW"] is True
                 and mounts[_STATE]["Name"] == data["volume"])
        _require(type(row["state"]) is dict)
        return {**row["state"], "id": cid}

    def selector(self):
        try:
            row = _read(self.directory / "container.json")
        except FileNotFoundError:
            return self.metadata["name"]
        _require(set(row) == {"id"} and re.fullmatch(r"[0-9a-f]{64}", row["id"]))
        return row["id"]

    def logs(self, cid):
        raw = self.docker("container", "logs", "--tail", "3", cid)
        _require(len(raw) <= 4096)
        return [host._json(line) for line in raw.splitlines()]


def _terminal(rows, code, stopped):
    _require(code in _EXIT_CODES.values())
    _require(len(rows) in (1, 2) and (len(rows) == 1 or rows[0] == {"state": "running"}))
    event = rows[-1]
    _require(set(event) == {"state", "result"} and _EXIT_CODES[event["state"]] == code
             and (event["state"] != "stopped" or stopped)
             and (len(rows) == 2 or (event["state"] == "stopped" and stopped)))
    result = event["result"]
    _require(set(result) == {"checks_completed", "child_processes_started", "child_processes_reaped"}
             and all(type(value) is int and value in (0, 1) for value in result.values())
             and result["child_processes_started"] == result["child_processes_reaped"] == int(len(rows) == 2)
             and result["checks_completed"] <= result["child_processes_reaped"]
             and (event["state"] != "completed" or result["checks_completed"] == 1)
             and (event["state"] != "failed" or result["checks_completed"] == 0))
    return event


def _observe(container, stop):
    directory = container.directory
    terminal = directory / "terminal.json"
    try:
        saved = _read(terminal)
    except FileNotFoundError:
        saved = None
    if saved is not None:
        # Already verified from the same protected reservation. Keep the original
        # result even when Docker is offline or the terminal container is pruned.
        return _terminal(saved["rows"], saved["exit_code"], saved["requested_stop"])

    container.daemon()
    before = container.inspect(container.selector())
    cid, started_at = before["id"], before["StartedAt"]
    _record(directory / "container.json", {"id": cid})
    if before["Status"] == "created":
        # The original owner is the sole caller allowed to start a reservation.
        # A resume cannot know whether a lost CLI request was sent.
        return _response("uncertain")
    started = runtime._timestamp(started_at)
    _record(directory / "started.json", {"id": cid, "started_at": started_at})
    _require(not before["Paused"] and not before["Restarting"] and not before["Dead"])
    stop_path = directory / "stop.json"
    if before["Status"] == "running":
        _require(before["Running"] is True and type(before["Pid"]) is int and before["Pid"] > 0)
        if not stop:
            rows = container.logs(cid)
            _require(container.inspect(cid) == before)
            container.daemon()
            return _response("running" if rows and rows[0] == {"state": "running"} else "starting")
        _record(stop_path, {"id": cid, "started_at": started_at})
        container.daemon()
        _require(container.inspect(cid) == before)
        container.docker("container", "stop", "--timeout", "8", cid)
    exited = container.inspect(cid)
    _require(exited["StartedAt"] == started_at)
    if exited["Status"] == "running" and exited["Running"] is True:
        container.daemon()
        return _response("stopping" if stop else "running")
    _require(exited["Status"] == "exited" and exited["Running"] is False and exited["Pid"] == 0
             and not exited["Dead"] and not exited["OOMKilled"] and exited["Error"] == ""
             and runtime._timestamp(exited["FinishedAt"]) > started)
    raw = container.docker("container", "wait", cid).decode("ascii").strip()
    _require(re.fullmatch(r"[0-9]{1,3}", raw) and type(exited["ExitCode"]) is int
             and int(raw) == exited["ExitCode"])
    rows = container.logs(cid)
    try:
        requested = _read(stop_path) == {"id": cid, "started_at": started_at}
    except FileNotFoundError:
        requested = False
    value = _terminal(rows, exited["ExitCode"], requested)
    container.daemon()
    _require(container.inspect(cid) == exited)
    container.daemon()
    _record(terminal, {"rows": rows, "exit_code": exited["ExitCode"], "requested_stop": requested})
    return value


def observe_run(root, setup, client, request, *, stop=False):
    """Inspect only the exact original container or its verified retained result."""
    try:
        root, directory, metadata = _identity(root, setup, client, request)
        _directory(directory)
        reservation = _read(directory / "reservation.json")
        nonce = host._hash(reservation["nonce"])
        _require(reservation == {"metadata": metadata, "nonce": nonce})
        return _observe(_Container(root, directory, client, metadata, nonce), stop)
    except _ERRORS:
        return _response("uncertain")


def ensure_run(root, setup, client, request, expected, approval):
    """Give only the winner of a protected, single-use reservation launch authority."""
    try:
        root, directory, metadata = _identity(root, setup, client, request)
        _approval(setup, metadata, expected, approval)
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            return observe_run(root, setup, client, request)
        _directory(directory)
        public = directory / "public"
        public.mkdir(mode=0o700)
        if os.name != "nt":
            public.chmod(0o755)
        _directory(public, mode=0o755)
        nonce = host.digest({"nonce": uuid.uuid4().hex})
        _write(public / "expected.json", expected, public=True)
        _write(public / "approval.json", approval, public=True)
        _write(directory / "reservation.json", {"metadata": metadata, "nonce": nonce})
        _Container(root, directory, client, metadata, nonce).create()
    except _ERRORS:
        return _response("uncertain")
    return observe_run(root, setup, client, request)
