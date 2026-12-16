"""Distribution observations with Docker/HTTPS as explicit external boundaries."""

from contextlib import redirect_stdout
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import distribution_health as health
import installation_mode
import vardrsec

ROOT = Path(__file__).resolve().parents[1]
SECRET = "vmap_" + "syntheticsecretvalue" * 3


def probe_result(mode, connection="ok"):
    row = lambda status="ok": {"status": status, "detail": "not a public message: " + SECRET}
    return {"schema_version": 1, "component": "vardrsec-runtime-probe", "observed_at": health.timestamp(),
            "runner_version": "0.55.0", "containment": row(),
            "tools": {name: row() for name in ("httpx", "subfinder", "dnsx", "naabu", "katana", "gau", "ffuf", "dalfox", "vardrgate")},
            "state": {"directory": row(), "journal": row("not_applicable"), "workspace": row("not_applicable")},
            "connection": row("not_applicable" if mode == "mapless" else connection)}


class DockerFixture:
    def __init__(self, root, mode):
        self.root, self.mode = root, mode
        self.calls = []
        self.service_names = ("runner",) if mode == "mapless" else (*health.CORE, "runner")
        self.images = {name: "sha256:" + str(index + 1) * 64 for index, name in enumerate(self.service_names)}
        self.image_info = {name: {"Id": image, "Config": {"User": "10001:10001", "Volumes": None}}
                           for name, image in self.images.items()}
        self.account = "t"
        self.volume_present = True
        self.missing_image = None
        self.probe = probe_result(mode)
        self.run_error = False
        installation_mode.write_mode(root, mode)
        for name in ("versions.json", "VERSION"):
            (root / name).write_bytes((ROOT / name).read_bytes())
        compose = root / ("compose.mapless.json" if mode == "mapless" else "compose.yaml")
        compose.write_text("{}")
        selection = {"services": {name: {"image": image} for name, image in self.images.items()}}
        if mode == "mapless":
            selection["name"] = "test-project"
        else:
            (root / ".env").write_text("POSTGRES_PASSWORD=synthetic\nBACKEND_JWT_SECRET=synthetic\nAUTH_SECRET=synthetic\nCOMPOSE_PROJECT_NAME=test-project\n")
        (root / (".active-images.mapless.json" if mode == "mapless" else ".active-images.json")).write_text(json.dumps(selection))
        runner = {"image": self.images["runner"], "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
                  "command": ["--help"], "networks": {"runner": None},
                  "volumes": [{"type": "volume", "source": "runner-state", "target": "/home/runner/.vardrmap"}]}
        if mode == "full":
            runner["environment"] = {"VARDRMAP_URL": "https://vardrsec.localhost:8443/backend",
                                     "VARDRMAP_API_KEY": SECRET, "REQUESTS_CA_BUNDLE": "/trust/root.crt"}
            runner["volumes"].append({"type": "bind", "source": str(root / "trust"), "target": "/trust", "read_only": True})
        self.model = {"name": "test-project", "services": {name: {"image": image} for name, image in self.images.items()},
                      "volumes": {"runner-state": {"name": "test-project_runner-state"}},
                      "networks": {"runner": {"name": "test-project_runner"}}}
        self.model["services"]["runner"] = runner
        self.containers = []
        for index, name in enumerate(("runner",) if mode == "mapless" else health.CORE):
            self.containers.append({"Id": hex(index + 10)[2:] * 64, "Image": self.images[name],
                "Config": {"Labels": {"com.docker.compose.service": name, "com.docker.compose.project": "test-project",
                                      "com.docker.compose.oneoff": "False"}},
                "State": {"Status": "created" if mode == "mapless" else "running",
                          "Health": {"Status": "healthy", "Log": [{"ExitCode": 0, "End": health.timestamp()}]}},
                "Mounts": [{"Type": "volume", "Name": "test-project_runner-state", "Destination": "/home/runner/.vardrmap"}],
                "NetworkSettings": {"Networks": {"test-project_runner": {"NetworkID": "network", "Aliases": ["vardrsec.localhost"]}}}})

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        command = list(args)
        if command[0] != "docker":
            raise AssertionError("Unexpected executable")
        command = command[3:] if command[1:2] in (["--context"], ["--host"]) else command[1:]
        output, code, error = None, 0, ""
        if command == ["context", "show"]:
            output = "default\n"
        elif command[:2] == ["context", "inspect"]:
            output = "unix:///var/run/docker.sock\n"
        elif command[:1] == ["info"]:
            output = "linux\n"
        elif command[:1] == ["compose"]:
            self.assert_readonly_compose(command)
            output = json.dumps(self.model)
        elif command[:2] == ["image", "inspect"]:
            service = next(name for name, image in self.images.items() if image == command[2])
            if service == self.missing_image:
                code, output, error = 1, "", "Error: No such image: synthetic"
            else:
                output = json.dumps([self.image_info[service]])
        elif command[:1] == ["ps"]:
            output = "\n".join(value["Id"] for value in self.containers)
        elif command[:1] == ["inspect"]:
            output = json.dumps(self.containers)
        elif command[:2] == ["volume", "inspect"]:
            if self.volume_present:
                output = json.dumps([{"Name": "test-project_runner-state", "Driver": "local", "Options": None,
                                      "Labels": {"com.docker.compose.project": "test-project", "com.docker.compose.volume": "runner-state"}}])
            else:
                output, code = "", 1
        elif command[:1] == ["exec"]:
            if command[-1] != health.ACCOUNT_QUERY:
                raise AssertionError("Unexpected database action")
            output = self.account
        elif command[:2] == ["network", "inspect"]:
            output = json.dumps([{"Id": "network", "Name": "test-project_runner", "Driver": "bridge",
                                  "Labels": {"com.docker.compose.project": "test-project", "com.docker.compose.network": "runner"}}])
        elif command[:1] == ["run"]:
            if self.run_error:
                raise subprocess.TimeoutExpired(args, 45, output=SECRET, stderr=SECRET)
            output = json.dumps(self.probe)
        elif command[:2] == ["rm", "-f"]:
            output = ""
        else:
            raise AssertionError("Unexpected Docker action: " + repr(command[:3]))
        return subprocess.CompletedProcess(args, code, stdout=output, stderr=error)

    @staticmethod
    def assert_readonly_compose(command):
        assert command[-3:] == ["config", "--format", "json"]


class DistributionHealthTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.connection_module = ModuleType("runner_connection")
        class ConnectionError(ValueError):
            def __init__(self, status):
                self.status = status
                super().__init__(SECRET)
        self.connection_module.ConnectionError = ConnectionError
        self.connection_module.inspect_connection = Mock(return_value=None)
        self.connection_module.check_contact = Mock()
        self.connection_module.key_for_observer = Mock(return_value=None)

    def fixture(self, mode="full"):
        self.docker = DockerFixture(self.root, mode)
        return self.docker

    def collect(self, *, diagnostic=False, versions_only=False, trusted=True):
        def https(observer):
            observer.port, observer.ca = 8443, b"synthetic-public-ca"
            observer.add("local HTTPS", "ok", "synthetic verified boundary", category="configuration")
            observer.add("API and database", "ok", "synthetic ready response", category="configuration")

        def trust(observer):
            observer.add("host CA trust", "ok" if trusted else "needs_setup", "synthetic trust observation", category="configuration")

        with (patch.dict(os.environ, {}, clear=True), patch.object(health.subprocess, "run", side_effect=self.docker),
              patch.dict(sys.modules, {"runner_connection": self.connection_module}),
              patch.object(health.Observer, "local_https", https), patch.object(health.Observer, "host_trust", trust)):
            return health.collect(self.root, diagnostic=diagnostic, versions_only=versions_only)

    def test_uninstalled_checkout_never_invokes_docker_or_creates_state(self):
        with patch.object(health.subprocess, "run") as run:
            report = health.collect(self.root)
        run.assert_not_called()
        self.assertFalse(report["healthy"])
        self.assertFalse(report["ready"])
        self.assertEqual(report["status"], "setup_incomplete")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_fresh_full_missing_key_is_one_connection_prerequisite(self):
        docker = self.fixture()
        docker.model["services"]["runner"]["environment"]["VARDRMAP_API_KEY"] = ""
        docker.probe["connection"]["status"] = "needs_setup"
        report = self.collect(diagnostic=True)
        self.assertTrue(report["healthy"])
        self.assertEqual(report["status"], "setup_incomplete")
        self.assertEqual(report["summary"]["fail"], 0)
        self.assertEqual([item["name"] for item in report["checks"] if item["status"] == "needs_setup"], ["Runner connection"])
        self.assertNotIn(SECRET, json.dumps(report))

    def test_contact_only_doctor_observes_without_injecting_a_job_key(self):
        docker = self.fixture()
        self.connection_module.inspect_connection.return_value = {"schema_version": 2, "stage": "active"}
        report = self.collect(diagnostic=True)
        checks = {item["name"]: item["status"] for item in report["checks"]}
        self.assertEqual(checks["Runner connection"], "ok")
        self.assertEqual(checks["Execution authorization"], "needs_setup")
        self.connection_module.check_contact.assert_called_once()
        self.connection_module.key_for_observer.assert_not_called()
        _, options = next((args, options) for args, options in docker.calls if "run" in args)
        self.assertIsNone(options["input"])

    def test_dashboard_observation_is_informational_and_never_claims_a_start(self):
        docker = self.fixture()
        baseline = self.collect(diagnostic=True)
        for authority, dispatch, expected in (
            ("0", "0", "Single jobs queue only"), ("0", "1", "Single jobs queue only"), ("1", "0", "Single jobs queue only"),
            ("1", "1", "Automatic start configured for eligible single jobs"), (None, "1", "Single-job configuration unknown"),
            ("1", SECRET, "Single-job configuration unknown"),
        ):
            with self.subTest(expected=expected):
                docker.model["services"]["api"]["environment"] = {
                    "VARDRMAP_DASHBOARD_RUN_AUTHORITY": authority,
                    "VARDRMAP_AUTO_DISPATCH": dispatch,
                }
                report = self.collect(diagnostic=True)
                observation = next(c for c in report["checks"] if c["name"] == "Dashboard jobs")
                self.assertFalse(observation["required"])
                self.assertEqual(observation["status"], "unknown")
                self.assertIn(expected, observation["detail"])
                self.assertIn("Pipelines queue only", observation["detail"])
                self.assertEqual(report["ready"], baseline["ready"])
                self.assertEqual(report["status"], baseline["status"])
                self.assertNotIn(SECRET, json.dumps(report))
                for output in (health.render(report), health.render_doctor(report)):
                    self.assertIn(observation["detail"], output)
                    self.assertIn("Execution unverified", output)

    def test_status_observes_dashboard_without_starting_runner(self):
        docker = self.fixture()
        report = self.collect()
        self.assertIn("Single-job configuration unknown", health.render(report, details=True))
        self.assertFalse(any("run" in args for args, _ in docker.calls))
        self.connection_module.check_contact.assert_not_called()

    def test_mapless_has_no_dashboard_check(self):
        self.fixture("mapless")
        report = self.collect(diagnostic=True)
        self.assertFalse(any(c["name"] == "Dashboard jobs" for c in report["checks"]))
        self.assertNotIn("Dashboard", health.render_doctor(report))

    def test_verified_contact_with_managed_setup_leaves_execution_unverified(self):
        self.fixture()
        (self.root / ".managed-worker.json").write_text("unverified pointer")
        self.connection_module.inspect_connection.return_value = {"schema_version": 2, "stage": "active"}

        checks = {item["name"]: item for item in self.collect(diagnostic=True)["checks"]}
        self.assertEqual(checks["Runner connection"]["status"], "ok")
        self.assertEqual(checks["Execution authorization"]["status"], "unknown")
        self.assertFalse(checks["Execution authorization"]["required"])
        self.connection_module.key_for_observer.assert_not_called()

    def test_status_distinguishes_local_contact_configuration_from_verification(self):
        self.fixture()
        (self.root / ".runner-connection.json").write_text("{}")
        record = {"schema_version": 2, "stage": "active"}
        self.connection_module.inspect_connection.return_value = record
        for stage, replacement, detail in (("active", None, "configured locally"), ("pending", None, "pending locally"),
                                           ("active", {"operation": "pending"}, "pending locally")):
            with self.subTest(stage=stage, replacement=replacement):
                record.update(stage=stage, replacement=replacement)
                check = next(c for c in self.collect()["checks"] if c["name"] == "Runner connection")
                self.assertEqual(check["status"], "unknown")
                self.assertIn(detail, check["detail"])
        self.connection_module.check_contact.assert_not_called()
        check = next(c for c in self.collect(diagnostic=True)["checks"] if c["name"] == "Runner connection")
        self.assertEqual(check["status"], "ok")
        self.assertIn("pending on this host", check["detail"])

    def test_connected_full_and_idle_mapless_can_be_ready(self):
        for mode in ("full", "mapless"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                self.root = Path(directory)
                self.fixture(mode)
                report = self.collect(diagnostic=True)
                self.assertTrue(report["healthy"], report)
                self.assertTrue(report["ready"], report)
                self.assertEqual(report["status"], "ready")
                if mode == "mapless":
                    self.assertFalse(any("exec" in args for args, _ in self.docker.calls))
                    self.assertEqual(next(c for c in report["checks"] if c["name"] == "Runner connection")["status"], "not_applicable")

    def test_status_is_readonly_and_retains_unknown_required_observations(self):
        self.fixture("mapless")
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        report = self.collect()
        self.assertTrue(report["healthy"])
        self.assertEqual(report["status"], "unknown")
        self.assertFalse(any("run" in args or "rm" in args or "exec" in args for args, _ in self.docker.calls))
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.iterdir()})

    def test_unknown_tool_check_and_unenrolled_trust_prevent_ready(self):
        docker = self.fixture()
        docker.probe["tools"]["httpx"]["status"] = "unknown"
        self.assertEqual(self.collect(diagnostic=True)["status"], "unknown")
        docker.probe["tools"]["httpx"]["status"] = "ok"
        self.assertEqual(self.collect(diagnostic=True, trusted=False)["status"], "setup_incomplete")

    def test_missing_images_stopped_services_and_stale_health_are_distinct(self):
        docker = self.fixture()
        docker.missing_image = "web"
        self.assertEqual(self.collect()["status"], "failed")
        docker.missing_image = None
        docker.containers[0]["State"]["Status"] = "exited"
        self.assertEqual(self.collect()["status"], "failed")
        docker.containers[0]["State"]["Status"] = "running"
        docker.containers[0]["State"]["Health"]["Log"][0]["End"] = "2000-01-01T00:00:00Z"
        report = self.collect(diagnostic=True)
        self.assertEqual(report["status"], "unknown")
        self.assertFalse(report["healthy"])

    def test_one_off_jobs_do_not_replace_or_confuse_core_services(self):
        docker = self.fixture()
        oneoff = deepcopy(docker.containers[0])
        oneoff["Id"] = "f" * 64
        oneoff["Config"]["Labels"]["com.docker.compose.oneoff"] = "True"
        oneoff["State"]["Status"] = "exited"
        docker.containers.append(oneoff)
        self.assertTrue(self.collect(diagnostic=True)["ready"])
        docker.containers.pop(0)
        self.assertEqual(self.collect(diagnostic=True)["status"], "failed")

    def test_image_mismatch_is_not_used_for_account_execution(self):
        docker = self.fixture()
        docker.containers[0]["Image"] = "sha256:" + "f" * 64
        self.assertEqual(self.collect()["status"], "failed")
        self.assertFalse(any("exec" in args for args, _ in docker.calls))

    def test_unsafe_normal_runner_config_prevents_probe(self):
        docker = self.fixture()
        original = deepcopy(docker.model["services"]["runner"])
        for field, value in (("privileged", True), ("pid", "host"), ("cap_add", ["SYS_ADMIN"]),
                             ("network_mode", "host"), ("entrypoint", ["sh"]), ("user", "root")):
            with self.subTest(field=field):
                docker.calls.clear()
                docker.model["services"]["runner"] = {**original, field: value}
                report = self.collect(diagnostic=True)
                self.assertEqual(report["status"], "failed")
                self.assertFalse(any("run" in args for args, _ in docker.calls))
        docker.model["services"]["runner"] = deepcopy(original)
        docker.model["services"]["runner"]["volumes"].append({"type": "bind", "source": "/var/run/docker.sock", "target": "/socket"})
        self.assertEqual(self.collect(diagnostic=True)["status"], "failed")

    def test_conflicting_environment_and_altered_selection_fail_before_docker(self):
        self.fixture()
        with patch.dict(os.environ, {"COMPOSE_PROJECT_NAME": "other"}, clear=True), patch.object(health.subprocess, "run") as run:
            report = health.collect(self.root)
        self.assertEqual(report["status"], "failed")
        run.assert_not_called()
        path = self.root / ".active-images.json"
        record = json.loads(path.read_text())
        record["services"]["runner"]["image"] = "mutable:tag"
        path.write_text(json.dumps(record))
        with patch.object(health.subprocess, "run") as run:
            report = health.collect(self.root)
        self.assertEqual(report["status"], "failed")
        run.assert_not_called()

    def test_manifest_failure_prevents_readiness_and_version_success(self):
        self.fixture("mapless")
        (self.root / "versions.json").write_text("{invalid}")
        report = self.collect(diagnostic=True)
        self.assertEqual(report["status"], "failed")
        version = self.collect(versions_only=True)
        self.assertIn("Source manifest: FAIL", health.render_versions(version))
        with patch.object(health, "collect", return_value=version), redirect_stdout(io.StringIO()):
            self.assertEqual(health.main(self.root, "version"), 1)

    def test_probe_is_bounded_uses_frozen_image_and_never_exposes_keys(self):
        docker = self.fixture()
        report = self.collect(diagnostic=True)
        args, options = next((args, options) for args, options in docker.calls if "run" in args)
        for flag in ("--read-only", "--cap-drop", "--security-opt", "--pids-limit", "--memory", "--cpus", "--rm", "-I"):
            self.assertIn(flag, args)
        self.assertIn(docker.images["runner"], args)
        self.assertIn("type=volume,source=test-project_runner-state,target=/home/runner/.vardrmap,readonly,volume-nocopy", args)
        self.assertNotIn(SECRET, repr(args))
        self.assertNotIn("VARDRMAP_API_KEY", options["env"])
        self.assertNotIn("VARDRMAP_API_KEY", args)
        self.assertEqual(json.loads(options["input"]), {"key": SECRET,
                         "ca_sha256": hashlib.sha256(b"synthetic-public-ca").hexdigest()})
        self.assertNotIn(SECRET, json.dumps(report))
        docker.run_error = True
        report = self.collect(diagnostic=True)
        self.assertEqual(report["status"], "unknown")
        self.assertNotIn(SECRET, json.dumps(report))
        self.assertTrue(any("rm" in args for args, _ in docker.calls))

    def test_host_key_is_loaded_after_verification_and_is_sent_only_through_stdin(self):
        docker = self.fixture()
        stored = "vmap_" + "host_store_credential" * 3
        def key(observer):
            self.assertEqual(observer.ca, b"synthetic-public-ca")
            self.assertTrue(any("network" in args and "inspect" in args for args, _ in docker.calls))
            return stored
        self.connection_module.key_for_observer.side_effect = key
        report = self.collect(diagnostic=True)
        args, options = next((args, options) for args, options in docker.calls if "run" in args)
        self.assertEqual(json.loads(options["input"])["key"], stored)
        self.assertNotIn(stored, repr(args) + repr(options["env"]) + json.dumps(report))
        self.assertTrue(report["ready"])

    def test_saved_connection_failure_never_falls_back_to_environment_or_legacy_state(self):
        docker = self.fixture()
        for status in ("needs_setup", "fail", "unknown"):
            with self.subTest(status=status):
                docker.calls.clear()
                self.connection_module.key_for_observer.side_effect = self.connection_module.ConnectionError(status)
                report = self.collect(diagnostic=True)
                check = next(c for c in report["checks"] if c["name"] == "Runner connection")
                self.assertEqual(check["status"], status)
                self.assertFalse(report["ready"])
                args, options = next((args, options) for args, options in docker.calls if "run" in args)
                self.assertEqual(args[args.index("--network") + 1], "none")
                self.assertEqual(args[-2], "mapless")
                self.assertIsNone(options["input"])
                self.assertNotIn("VARDRMAP_API_KEY", options["env"])
                self.assertNotIn(SECRET, json.dumps(report))
                self.assertTrue(any(c["name"] == "tool httpx" and c["status"] == "ok" for c in report["checks"]))

    def test_unverified_network_and_mapless_never_load_host_credentials(self):
        docker = self.fixture()
        docker.model["networks"]["runner"]["name"] = "unverified"
        self.collect(diagnostic=True)
        self.connection_module.key_for_observer.assert_not_called()
        with tempfile.TemporaryDirectory() as directory:
            self.root = Path(directory)
            self.fixture("mapless")
            self.collect(diagnostic=True)
        self.connection_module.key_for_observer.assert_not_called()

    def test_invalid_environment_key_reports_failure_without_network_or_secret_output(self):
        docker = self.fixture()
        docker.model["services"]["runner"]["environment"]["VARDRMAP_API_KEY"] = "invalid-" + SECRET
        report = self.collect(diagnostic=True)
        connection = next(c for c in report["checks"] if c["name"] == "Runner connection")
        self.assertEqual(connection["status"], "fail")
        args, options = next((args, options) for args, options in docker.calls if "run" in args)
        self.assertEqual(args[args.index("--network") + 1], "none")
        self.assertIsNone(options["input"])
        self.assertNotIn(SECRET, repr(args) + repr(options["env"]) + json.dumps(report))

    def test_absent_retained_state_is_not_attested_from_image_directory(self):
        docker = self.fixture()
        docker.volume_present = False
        report = self.collect(diagnostic=True)
        self.assertFalse(report["ready"])
        state = next(c for c in report["checks"] if c["name"] == "state directory")
        self.assertEqual(state["status"], "needs_setup")
        self.assertIn("docs/installation.md, Bootstrap and diagnostics", state["remediation"])
        self.assertIn("/docs/installation.md#bootstrap-and-diagnostics", state["remediation"])
        self.assertEqual(health.render_doctor(report).count("#bootstrap-and-diagnostics"), 1)
        self.assertTrue(all(c["status"] == "not_applicable" for c in report["checks"] if c["name"] in ("state journal", "state workspace")))
        args, _ = next((args, opts) for args, opts in docker.calls if "run" in args)
        self.assertFalse(any("type=volume" in value for value in args))

    def test_malformed_stale_or_incomplete_probe_never_reports_ready(self):
        docker = self.fixture("mapless")
        original = deepcopy(docker.probe)
        for mutation in ({"schema_version": True}, {"observed_at": "2000-01-01T00:00:00Z"}, {"tools": {}}, {"connection": {"status": SECRET}}):
            with self.subTest(mutation=mutation):
                docker.probe = {**original, **mutation}
                report = self.collect(diagnostic=True)
                self.assertFalse(report["ready"])
                self.assertNotIn(SECRET, json.dumps(report))

    def test_new_account_reports_setup_without_initializing_it(self):
        docker = self.fixture()
        docker.account = "f"
        report = self.collect(diagnostic=True)
        self.assertEqual(report["status"], "setup_incomplete")
        query = next(args[-1] for args, _ in docker.calls if "exec" in args)
        self.assertIn("BEGIN READ ONLY", query)
        self.assertNotIn("INSERT", query)

    def test_changed_selection_during_observation_is_unknown(self):
        docker = self.fixture("mapless")
        original = docker.__call__
        def change(args, **kwargs):
            result = original(args, **kwargs)
            if "run" in args:
                path = self.root / ".active-images.mapless.json"
                path.write_text(path.read_text() + "\n")
            return result
        with patch.object(DockerFixture, "__call__", side_effect=change):
            report = self.collect(diagnostic=True)
        self.assertEqual(report["status"], "unknown")

    def test_doctor_summary_and_json_use_same_observation_and_exit_code(self):
        from contextlib import redirect_stdout
        from io import StringIO

        self.fixture()
        report = self.collect(diagnostic=True)
        with patch.object(health, "collect", return_value=report) as collect:
            summary, raw = StringIO(), StringIO()
            with redirect_stdout(summary):
                summary_exit = health.main(self.root, "doctor")
            with redirect_stdout(raw):
                json_exit = health.main(self.root, "doctor", json_output=True)

        self.assertEqual(summary_exit, json_exit)
        self.assertEqual(json.loads(raw.getvalue()), report)
        self.assertEqual(collect.call_count, 2)
        self.assertTrue(all(call.kwargs["diagnostic"] for call in collect.call_args_list))
        self.assertIn("VardrSec Doctor", summary.getvalue())
        self.assertNotIn("schema_version", summary.getvalue())
        self.assertNotIn("\033", summary.getvalue())


    def test_cli_json_default_exit_codes_and_no_lifecycle_lock(self):
        for action, flags in (("doctor", []), ("status", ["--json"]), ("version", ["--json"])):
            with self.subTest(action=action), patch.object(sys, "argv", ["vardrsec.py", action, *flags]), patch.object(vardrsec, "ROOT", self.root), patch("distribution_health.main", return_value=3) as report, patch("updater.operation_guard") as guard:
                with self.assertRaises(SystemExit) as exit:
                    vardrsec.main()
                self.assertEqual(exit.exception.code, 3)
                report.assert_called_once()
                guard.assert_not_called()
        with patch.object(sys, "argv", ["vardrsec.py", "status", "--username", "unrelated"]), patch("distribution_health.main") as report:
            with self.assertRaises(SystemExit):
                vardrsec.main()
            report.assert_not_called()


class ReadinessContractTests(unittest.TestCase):
    def test_public_readiness_requires_fresh_consistent_schema(self):
        now = datetime.now(timezone.utc)
        value = {"schema_version": 1, "component": "vardrmap-api", "checked_at": now.isoformat(),
                 "status": "ready", "checks": {"database": "ok", "migrations": "current"}}
        self.assertEqual(health.readiness_response(200, value, now=now)[0], "ok")
        self.assertTrue(health.fresh(now.strftime("%Y-%m-%dT%H:%M:%S.") + "123456789Z", now=now))
        for override in ({"schema_version": True}, {"checked_at": (now - timedelta(minutes=5)).isoformat()},
                         {"checked_at": (now + timedelta(minutes=5)).isoformat()}, {"checked_at": "unknown"},
                         {"status": "not_ready"}, {"checks": {"database": "unavailable", "migrations": "current"}}):
            self.assertEqual(health.readiness_response(200, {**value, **override}, now=now)[0], "unknown")
        self.assertEqual(health.readiness_response(302, value, now=now)[0], "unknown")
        unready = {**value, "status": "not_ready", "checks": {"database": "unavailable", "migrations": "not_checked"}}
        self.assertEqual(health.readiness_response(503, unready, now=now)[0], "fail")
        self.assertEqual(health.readiness_response(200, unready, now=now)[0], "unknown")


if __name__ == "__main__":
    unittest.main()
