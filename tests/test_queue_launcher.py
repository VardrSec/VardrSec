import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vardrsec
import gate_acceptance


class NoContactAcceptanceTests(unittest.TestCase):
    def test_unexpected_pending_job_stops_before_launch(self):
        request = Mock(return_value={"jobs": [{"id": "unexpected"}]})
        with patch.object(gate_acceptance.subprocess, "run") as launch:
            for expected in (None, "blocked"):
                with self.subTest(expected=expected), self.assertRaisesRegex(AssertionError, "pending jobs"):
                    gate_acceptance.no_contact_queue(request, {}, blocked_job=expected)
            launch.assert_not_called()

    def test_no_contact_cases_use_installed_launcher_with_all_target_addresses_denied(self):
        for expected in (None, "blocked"):
            jobs = [] if expected is None else [{"id": expected}]
            request = Mock(return_value={"jobs": jobs})
            with self.subTest(expected=expected), patch.object(gate_acceptance.subprocess, "run") as launch:
                gate_acceptance.no_contact_queue(request, {"VARDRRUNNER_ALLOW_PRIVATE_TARGETS": "1"},
                                                blocked_job=expected)
                request.assert_called_once_with("/jobs/pending")
                args, = launch.call_args.args
                self.assertEqual(args[:3], [sys.executable, str(gate_acceptance.ROOT / "vardrsec.py"), "runner"])
                flags, command = vardrsec.runner_invocation(args[3:])
                self.assertEqual(command, ["jobs", "run"] + (["--yes"] if expected else []))
                expected_flags = ["-e", "VARDRRUNNER_ALLOW_PRIVATE_TARGETS"]
                if expected is not None:
                    expected_flags.extend(("-e", "FIXTURE_OWNER_TOKEN", "-e", "FIXTURE_PEER_TOKEN",
                                           "-e", "FIXTURE_READER_TOKEN"))
                self.assertEqual(flags, expected_flags)
                env = launch.call_args.kwargs["env"]
                self.assertEqual(env["COMPOSE_PROJECT_NAME"], gate_acceptance.PROJECT)
                self.assertEqual(env["VARDRRUNNER_PROTECTED_NETWORKS"], "0.0.0.0/0,::/0")
                self.assertEqual(env["VARDRRUNNER_ALLOW_PRIVATE_TARGETS"], "0")


class QueueLauncherTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.model = {
            "name": "synthetic",
            "networks": {key: {"name": "synthetic_" + key} for key in ("application", "database", "runner")},
            "volumes": {"runner-state": {"name": "synthetic_runner-state"}},
            "services": {"runner": {"image": "test:installed", "environment": {
                "VARDRMAP_URL": "https://map.invalid/backend", "VARDRMAP_API_KEY": "test-key",
                "REQUESTS_CA_BUNDLE": "/trust/root.crt", "UNRELATED": "unneeded",
            }}},
        }
        self.command = ["jobs", "run", "--help"]

    def test_public_queue_path_uses_fixed_image_entrypoint_and_post_drop_environment(self):
        image = "sha256:" + "a" * 64

        def run(*args, **options):
            if args[1:3] == ("image", "inspect"):
                return subprocess.CompletedProcess(args, 0, image)
            spec = json.loads(Path(args[args.index("-f") + 1]).read_text())
            runner = spec["services"]["runner"]
            self.assertEqual(runner["image"], image)
            self.assertEqual(runner["entrypoint"], [
                "/usr/local/bin/python", "-I", "-B", "-m", "vardrrunner.egress_bootstrap"])
            self.assertEqual(runner["cap_drop"], ["ALL"])
            self.assertEqual(set(runner["cap_add"]), {"NET_ADMIN", "SETUID", "SETGID", "SETPCAP"})
            self.assertEqual(runner["security_opt"], ["no-new-privileges:true"])
            self.assertEqual(runner["working_dir"], "/")
            self.assertEqual(spec["volumes"], {"runner-state": {"name": "synthetic_runner-state"}})
            self.assertEqual(list(args[-4:]), ["runner", *self.command])
            self.assertNotIn("-e", args)
            self.assertNotIn("UNRELATED", runner["environment"])
            self.assertNotIn("test-key", json.dumps(spec))
            self.assertNotIn("test-token", json.dumps(spec))
            self.assertEqual({v["target"] for v in runner["volumes"]}, {"/home/runner/.vardrmap", "/trust"})
            self.assertEqual(json.loads(options["env"]["VARDR_QUEUE_INPUT_JSON"]), {
                "USER_TOKEN": "test-token", "VARDRRUNNER_ALLOW_PRIVATE_TARGETS": "1"})
            self.assertIn("VARDR_QUEUE_INPUT_JSON", runner["environment"])
            self.assertNotIn("COMPOSE_PROFILES", options["env"])
            self.assertEqual(options["env"]["COMPOSE_REMOVE_ORPHANS"], "0")
            self.assertEqual(options["env"]["COMPOSE_IGNORE_ORPHANS"], "1")
            self.assertEqual(Path(args[args.index("--env-file") + 1]).read_bytes(), b"")
            self.assertEqual(options["env"]["VARDRRUNNER_INFRA_NETWORKS"], "192.0.2.1/32")
            self.assertEqual(options["env"]["VARDRRUNNER_PROTECTED_NETWORKS"], "198.51.100.0/24")
            return subprocess.CompletedProcess(args, 0)

        with (patch.object(vardrsec, "ROOT", self.root),
              patch.object(vardrsec, "_queue_docker", return_value=("docker",)),
              patch.object(vardrsec, "_queue_infrastructure", return_value="192.0.2.1/32"),
              patch.object(vardrsec, "compose", return_value=subprocess.CompletedProcess([], 0, json.dumps(self.model))),
              patch.object(vardrsec, "run", side_effect=run) as invoked,
              patch.dict(os.environ, {"USER_TOKEN": "test-token", "VARDRRUNNER_ALLOW_PRIVATE_TARGETS": "1",
                                      "VARDRRUNNER_PROTECTED_NETWORKS": "198.51.100.0/24",
                                      "COMPOSE_PROFILES": "*", "COMPOSE_REMOVE_ORPHANS": "1"})):
            vardrsec.invoke_runner(argparse.Namespace(
                runner_args=["--", "--env", "USER_TOKEN", "--env=VARDRRUNNER_ALLOW_PRIVATE_TARGETS", "--", *self.command]))
            self.assertEqual(invoked.call_count, 2)

    def test_refuses_sensitive_environment_and_other_commands_before_docker(self):
        with patch.object(vardrsec, "ROOT", self.root), patch.object(vardrsec, "_queue_docker") as docker:
            for name in ("LD_PRELOAD", "PYTHONPATH", "VARDRRUNNER_INFRA_NETWORKS", "HOME", "VARDRMAP_URL"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    vardrsec.guarded_queue_run(self.root, [], [], self.command, [name])
            with self.assertRaises(ValueError):
                vardrsec.guarded_queue_run(self.root, [], [], ["doctor"], [])
            docker.assert_not_called()

    def test_grant_is_a_bounded_read_only_copy(self):
        original = self.root / "input.json"
        staged = self.root / "staged.json"
        original.write_bytes(b'{"job_id":"fixture","destinations":[]}')
        vardrsec.stage_network_grant(original, staged)
        self.assertEqual(staged.read_bytes(), original.read_bytes())
        self.assertFalse(staged.stat().st_mode & 0o222)
        original.write_bytes(b" " * 65537)
        with self.assertRaisesRegex(ValueError, "64 KiB"):
            vardrsec.stage_network_grant(original, self.root / "too-large.json")
        with self.assertRaisesRegex(ValueError, "regular file"):
            vardrsec.stage_network_grant(self.root, self.root / "directory.json")

    def test_guard_preflight_failure_creates_no_export_volume(self):
        args = argparse.Namespace(runner_args=self.command, output_directory=self.root / "export")
        with (patch.object(vardrsec, "ROOT", self.root),
              patch.object(vardrsec, "_queue_docker", side_effect=ValueError("remote daemon")),
              patch.object(vardrsec, "run") as docker,
              self.assertRaisesRegex(ValueError, "remote daemon")):
            vardrsec.invoke_runner(args)
        docker.assert_not_called()
        self.assertFalse(args.output_directory.exists())

    def test_requires_complete_project_bridges_and_protects_other_gateways(self):
        ids = "\n".join(letter * 64 for letter in "abcd")
        networks = [
            ("synthetic_database", "synthetic", "192.0.2.0/27", "192.0.2.1"),
            ("synthetic_application", "synthetic", "192.0.2.32/27", "192.0.2.33"),
            ("synthetic_runner", "synthetic", "192.0.2.64/27", "192.0.2.65"),
            ("unrelated", "-", "198.51.100.0/24", "198.51.100.1"),
        ]
        for missing in (False, True):
            rows = "\n".join(f"{name} {project} " + json.dumps([{"Subnet": subnet, "Gateway": gateway}])
                             for name, project, subnet, gateway in networks if not missing or name != "synthetic_runner")
            with (self.subTest(missing=missing), patch.object(vardrsec, "_host_addresses", return_value={"203.0.113.9/32"}),
                  patch.object(vardrsec, "run", side_effect=[
                      subprocess.CompletedProcess([], 0, ids), subprocess.CompletedProcess([], 0, rows)])):
                if missing:
                    with self.assertRaises(ValueError):
                        vardrsec._queue_infrastructure(("docker",), self.model)
                else:
                    result = vardrsec._queue_infrastructure(("docker",), self.model).split(",")
                    self.assertIn("203.0.113.9/32", result)
                    self.assertIn("192.0.2.32/27", result)
                    self.assertIn("198.51.100.1/32", result)
                    self.assertNotIn("198.51.100.0/24", result)
