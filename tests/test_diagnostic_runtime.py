"""Exercise the fixed diagnostic reservation and exact Docker observations."""

from copy import deepcopy
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import diagnostic_runtime as diagnostics
import worker_host as host


class Docker:
    def __init__(self):
        self.daemon = "test-docker"
        self.offline = False
        self.lost_start = False
        self.lost_stop = False
        self.no_marker = False
        self.wait_code = None
        self.row = None
        self.labels = {}
        self.logs = []
        self.calls = []
        self.cid = "f" * 64
        self.in_create = None
        self.continue_create = None

    def _finish(self, state, exit_code, children=1, reaped=1):
        self.row["state"].update(Status="exited", Running=False, Pid=0, ExitCode=exit_code,
                                 FinishedAt="2026-12-10T12:01:00.999999999Z")
        self.logs.append({"state": state, "result": {
            "checks_completed": int(state == "completed"), "child_processes_started": children,
            "child_processes_reaped": reaped,
        }})

    def __call__(self, client, root, *argv, timeout=12):
        self.calls.append(argv[:2])
        if self.offline:
            raise OSError("Docker unavailable")
        if argv[0] == "info":
            value = {"id": self.daemon, "os": "linux"}
        elif argv[:2] == ("volume", "create"):
            key, value = argv[5].split("=", 1)
            self.labels[key] = value
            return argv[-1].encode()
        elif argv[:2] == ("volume", "inspect"):
            value = {"Driver": "local", "Scope": "local", "Name": argv[-1],
                     "Options": None, "Labels": self.labels}
        elif argv[:2] == ("container", "create"):
            if self.in_create:
                self.in_create.set()
                if not self.continue_create.wait(10):
                    raise OSError("Fixture did not continue")
            self.create(argv)
            return self.cid.encode()
        elif argv[:2] == ("container", "inspect"):
            if self.row is None:
                raise OSError("Container missing")
            value = self.row
        elif argv[:2] == ("container", "start"):
            if self.lost_start:
                raise OSError("Start reply lost")
            self.row["state"].update(Status="running", StartedAt="2026-12-10T12:00:00.888888888Z",
                                     Running=True, Pid=12345)
            if not self.no_marker:
                self.logs = [{"state": "running"}]
            return self.cid.encode()
        elif argv[:2] == ("container", "stop"):
            count = int(bool(self.logs))
            self._finish("stopped", 3, children=count, reaped=count)
            if self.lost_stop:
                self.offline = True
                raise OSError("Stop reply lost")
            return self.cid.encode()
        elif argv[:2] == ("container", "wait"):
            return str(self.row["state"]["ExitCode"] if self.wait_code is None else self.wait_code).encode()
        elif argv[:2] == ("container", "logs"):
            return b"\n".join(map(host.canonical, self.logs))
        else:
            raise AssertionError(argv)
        return host.canonical(value)

    def create(self, argv):
        def argument(key):
            return argv[argv.index(key) + 1]

        assert "--pull" in argv and argument("--pull") == "never"
        assert tuple(argv[-3:]) == ("-I", "-m", "vardrrunner.local_diagnostic")
        assert "--init=false" in argv and "--no-healthcheck" in argv and "--read-only" in argv
        assert "--cap-drop=ALL" in argv and "--security-opt=no-new-privileges:true" in argv
        assert "--pid" not in argv and "--privileged" not in argv
        mounts, options, labels = [], [], {}
        for index, option in enumerate(argv):
            if option == "--mount":
                spec = dict(part.split("=", 1) if "=" in part else (part, "")
                            for part in argv[index + 1].split(","))
                read_only = "readonly" in spec
                mount = {"Type": spec["type"], "Source": spec["source"],
                         "Destination": spec["target"], "RW": not read_only}
                if spec["type"] == "volume":
                    mount["Name"] = spec["source"]
                mounts.append(mount)
                options.append({"Type": mount["Type"], "Source": mount["Source"],
                                "Target": mount["Destination"], "ReadOnly": read_only})
            if option == "--label":
                key, value = argv[index + 1].split("=", 1)
                labels[key] = value
        self.row = {
            "id": self.cid, "name": "/" + argument("--name"), "image": argv[-4], "restart_count": 0,
            "state": {"Status": "created", "Running": False, "Pid": 0, "Paused": False,
                      "Restarting": False, "Dead": False, "StartedAt": diagnostics._ZERO,
                      "FinishedAt": diagnostics._ZERO, "ExitCode": 0, "OOMKilled": False,
                      "Error": ""},
            "labels": labels, "entrypoint": [argument("--entrypoint")], "command": list(argv[-3:]),
            "user": argument("--user"), "stop_signal": argument("--stop-signal"),
            "network": argument("--network"), "pid": "", "ipc": argument("--ipc"),
            "cgroup": argument("--cgroupns"), "init": False, "read_only": True,
            "privileged": False, "cap_drop": ["ALL"], "cap_add": None,
            "security": ["no-new-privileges:true"], "restart": "no",
            "auto_remove": False, "binds": None, "volumes_from": None,
            "mount_options": options, "mounts": mounts,
        }


class DiagnosticRuntimeTest(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name).resolve()
        private = self.root / "private"
        private.mkdir(mode=0o700)
        self.request = {
            "request_id": "2aabd7dd-6bd0-4c93-98ce-4df9ad9d9e7c",
            "engagement_id": "15d481a6-8a4b-442a-947d-33153024e7c4",
            "binding": "a" * 64, "owner": "local:operator",
        }
        self.proof = {**self.request, "issuer_id": "issuer", "key_id": "operator", "public_key": "key"}
        client = self.client = SimpleNamespace(context="fully-local", endpoint="unix:///var/run/docker.sock")
        self.setup = {
            "installation": str(self.root), "context": client.context, "project": "test",
            "worker_image": "sha256:" + "b" * 64, "owner_id": self.request["owner"],
            "private_root": str(private), "launch_config": str(private / "launch.json"),
            "public_trust": str(private / "trust.json"), "issuer_id": "issuer", "operator_key_id": "operator",
        }
        diagnostics._write(private / "launch.json", {"daemon_id": "test-docker", "local_endpoint": client.endpoint})
        diagnostics._write(private / "trust.json", [{"issuer_id": "issuer", "key_id": "operator",
                                                    "purposes": ["approval"], "origins": ["map"],
                                                    "revoked": False, "public_key": "key"}])
        # Managed Codex temp folders inherit additional sandbox ACLs on Windows.
        # The Docker fixture exercises reservation logic under a trusted parent.
        root_guard = patch.object(diagnostics, "_private_root", diagnostics.preparation._existing_private)
        root_guard.start()
        self.addCleanup(root_guard.stop)
        self.engine = Docker()
        wrapped = patch.object(diagnostics.preparation, "_docker", self.engine)
        wrapped.start()
        self.addCleanup(wrapped.stop)

    def launch(self, proof=None):
        return diagnostics.ensure_run(self.root, self.setup, self.client, self.request,
                                      self.proof if proof is None else proof, {"signed": True})

    def observe(self, *, stop=False):
        return diagnostics.observe_run(self.root, self.setup, self.client, self.request, stop=stop)

    def assertStarts(self, count):
        self.assertEqual(self.engine.calls.count(("container", "start")), count)
        self.assertEqual(self.engine.calls.count(("container", "create")), count)

    def test_concurrent_duplicate_has_one_launch(self):
        launch = self.engine
        launch.in_create, launch.continue_create = threading.Event(), threading.Event()
        returned = []
        first_click = threading.Thread(target=lambda: returned.append(self.launch()))
        first_click.start()
        try:
            self.assertTrue(launch.in_create.wait(10))
            self.assertEqual(self.launch()["state"], "uncertain")
        finally:
            launch.continue_create.set()
            first_click.join(10)
        self.assertEqual(returned, [{"state": "running", "result": None}])
        self.assertEqual(self.launch()["state"], "running")
        self.assertStarts(1)

    def test_untrusted_approval_cannot_reserve_or_touch_docker(self):
        for field, value in (("binding", "c" * 64), ("public_key", "different"), ("request_id", "bad")):
            with self.subTest(field=field):
                self.assertEqual(self.launch({**self.proof, field: value})["state"], "uncertain")
                self.assertFalse(self.engine.calls)
        self.assertEqual(self.launch()["state"], "running")

    def test_lost_start_leaves_created_container_without_retry(self):
        self.engine.lost_start = True
        self.assertEqual(self.launch()["state"], "uncertain")
        self.assertEqual(self.observe()["state"], "uncertain")
        self.assertEqual(self.launch()["state"], "uncertain")
        self.assertStarts(1)

    def test_running_requires_runner_marker(self):
        self.engine.no_marker = True
        self.assertEqual(self.launch()["state"], "starting")
        self.engine.logs = [{"state": "running"}]
        self.assertEqual(self.observe()["state"], "running")

    def test_lost_stop_is_uncertain_then_recovers_the_original_result(self):
        self.assertEqual(self.launch()["state"], "running")
        self.engine.lost_stop = True
        self.assertEqual(self.observe(stop=True)["state"], "uncertain")
        self.assertEqual(self.observe()["state"], "uncertain")
        self.engine.offline = False
        result = self.observe()
        self.assertEqual(result, {"state": "stopped", "result": {
            "checks_completed": 0, "child_processes_started": 1, "child_processes_reaped": 1,
        }})
        self.engine.offline = True
        self.assertEqual(self.observe(), result)
        self.assertStarts(1)
        self.assertEqual(self.engine.calls.count(("container", "stop")), 1)

    def test_stop_before_fork_needs_owned_stop_and_zero_children(self):
        self.engine.no_marker = True
        self.assertEqual(self.launch()["state"], "starting")
        self.assertEqual(self.observe(stop=True), {"state": "stopped", "result": {
            "checks_completed": 0, "child_processes_started": 0, "child_processes_reaped": 0,
        }})
        self.assertStarts(1)

    def test_unowned_stop_or_missing_running_marker_remains_uncertain(self):
        self.engine.no_marker = True
        self.assertEqual(self.launch()["state"], "starting")
        self.engine._finish("stopped", 3, children=0, reaped=0)
        self.assertEqual(self.observe()["state"], "uncertain")
        self.engine.logs.clear()
        self.engine._finish("completed", 0)
        self.assertEqual(self.observe()["state"], "uncertain")

    def test_no_terminal_for_invalid_process_identity_or_count(self):
        self.assertEqual(self.launch()["state"], "running")
        running = deepcopy(self.engine.row)
        for key, value in (("id", "0" * 64), ("image", "sha256:" + "0" * 64), ("pid", "host")):
            with self.subTest(key=key):
                self.engine.row[key] = value
                self.assertEqual(self.observe(stop=True)["state"], "uncertain")
                self.assertNotIn(("container", "stop"), self.engine.calls)
                self.engine.row = deepcopy(running)
        self.engine.daemon = "other"
        self.assertEqual(self.observe(stop=True)["state"], "uncertain")
        self.assertNotIn(("container", "stop"), self.engine.calls)
        self.engine.daemon = "test-docker"
        self.engine._finish("completed", 0, children=2, reaped=1)
        self.assertEqual(self.observe()["state"], "uncertain")
        self.assertStarts(1)

    def test_exit_requires_original_start_and_matching_docker_wait(self):
        self.assertEqual(self.launch()["state"], "running")
        self.engine._finish("completed", 0)
        original = self.engine.row["state"]["StartedAt"]
        self.engine.row["state"]["StartedAt"] = "2026-12-10T12:00:01Z"
        self.assertEqual(self.observe()["state"], "uncertain")
        self.engine.row["state"]["StartedAt"] = original
        self.engine.wait_code = 3
        self.assertEqual(self.observe()["state"], "uncertain")
        self.engine.wait_code = 0
        self.assertEqual(self.observe()["state"], "completed")
        self.assertStarts(1)


if __name__ == "__main__":
    unittest.main()
