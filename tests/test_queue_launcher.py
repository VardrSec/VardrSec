import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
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

    def test_fixture_bridge_has_only_the_isolated_project_labels(self):
        network = gate_acceptance.PROJECT + "-gate-synthetic"
        identifier = "a" * 64
        with patch.object(gate_acceptance, "docker", side_effect=[
            subprocess.CompletedProcess([], 1, ""),
            subprocess.CompletedProcess([], 0, identifier + "\n"),
        ]) as docker:
            self.assertEqual(gate_acceptance.create_fixture_network(network), identifier)
        self.assertEqual(docker.call_args_list[0].args[:3], ("network", "inspect", network))
        self.assertEqual(docker.call_args_list[1].args, (
            "network", "create", "--driver", "bridge", "--internal",
            "--label", f"com.vardrsec.target-project={gate_acceptance.PROJECT}",
            "--label", "com.vardrsec.target-network=isolated", network,
        ))

    def test_target_addresses_require_one_exact_fixture_attachment(self):
        name, identifier = "fixture-synthetic", "a" * 64
        attachment = {"NetworkID": identifier, "IPAddress": "172.30.99.7",
                      "GlobalIPv6Address": "fd00:99::7"}
        for networks, accepted in (
            ({name: attachment}, True),
            ({name: {**attachment, "NetworkID": "b" * 64}}, False),
            ({name: attachment, "extra": attachment}, False),
            ({name: {**attachment, "IPAddress": "", "GlobalIPv6Address": ""}}, False),
        ):
            with self.subTest(networks=networks), patch.object(
                gate_acceptance, "docker", return_value=subprocess.CompletedProcess(
                    [], 0, json.dumps(networks)
                )
            ):
                if accepted:
                    self.assertEqual(gate_acceptance.fixture_addresses(name, identifier),
                                     ["172.30.99.7", "fd00:99::7"])
                else:
                    with self.assertRaises(AssertionError):
                        gate_acceptance.fixture_addresses(name, identifier)

    def test_contact_case_uses_one_job_exact_ip_and_port_grant(self):
        job, network = "job-synthetic", "fixture-synthetic"
        addresses = ["172.30.99.7", "fd00:99::7"]
        request = Mock(return_value={"jobs": [{"id": job}]})

        def launched(args, **options):
            self.assertEqual(args[:3], [sys.executable, str(gate_acceptance.ROOT / "vardrsec.py"), "runner"])
            self.assertEqual(args[3:5], ["--target-network", network])
            self.assertEqual(args[5], "--network-grant")
            grant = json.loads(Path(args[6]).read_text(encoding="utf-8"))
            self.assertEqual(grant, {"job_id": job, "destinations": [
                {"address": address, "protocol": "tcp", "port": 8080} for address in addresses
            ]})
            self.assertEqual(args[-4:], ["--", "jobs", "run", "--yes"])
            self.assertEqual(options["env"]["VARDRRUNNER_PROTECTED_NETWORKS"], "0.0.0.0/0,::/0")
            self.assertEqual(options["env"]["VARDRRUNNER_ALLOW_PRIVATE_TARGETS"], "1")
            return subprocess.CompletedProcess(args, 0, "")

        with patch.object(gate_acceptance.subprocess, "run", side_effect=launched) as launch:
            gate_acceptance.fixture_contact_queue(request, {}, job, network, addresses)
        request.assert_called_once_with("/jobs/pending")
        launch.assert_called_once()

    def test_contact_case_refuses_another_pending_job_before_launch(self):
        request = Mock(return_value={"jobs": [{"id": "other"}]})
        with patch.object(gate_acceptance.subprocess, "run") as launch:
            with self.assertRaisesRegex(AssertionError, "pending jobs"):
                gate_acceptance.fixture_contact_queue(request, {}, "expected", "fixture", ["172.30.99.7"])
            launch.assert_not_called()


class QueueLauncherTests(unittest.TestCase):
    def test_optional_evidence_only_reaches_original_interactive_grant(self):
        import runner_connection

        proof = {"job_id": "evidence-fixture"}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            grant = root / "grant.json"
            grant.write_text("{}")

            def route(_private, _retention, mounts, command, _environment, **_options):
                evidence = [mount for mount in mounts if mount.endswith(":/run/vardr-evidence/ordinary.json:ro")]
                grant_mount = [mount for mount in mounts if mount.endswith(":/run/vardr-egress/grant.json:ro")]
                if command == ["jobs", "run"]:
                    self.assertEqual(len(evidence), 1)
                    self.assertEqual(json.loads(Path(evidence[0].rsplit(":", 2)[0]).read_text()), proof)
                else:
                    self.assertEqual(evidence, [])
                self.assertEqual(len(grant_mount), 1)
                return subprocess.CompletedProcess([], 0)

            with (patch.object(vardrsec, "ROOT", root), patch.object(vardrsec, "read_mode", return_value="full"),
                  patch.object(vardrsec, "guarded_queue_run", side_effect=route) as guarded,
                  patch.object(runner_connection, "ordinary_queue_evidence", return_value=proof) as optional):
                for options in ([], ["--yes"], ["-y"], ["--controlled"], ["--help"]):
                    vardrsec.invoke_runner(argparse.Namespace(runner_args=["jobs", "run", *options],
                                                            network_grant=grant))
                optional.assert_called_once()
                self.assertEqual(guarded.call_count, 5)
                (root / ".runner-connection.json").touch()
                with patch.object(runner_connection, "for_runner",
                                  side_effect=runner_connection.ConnectionError("contact-only")):
                    with self.assertRaisesRegex(runner_connection.ConnectionError, "contact-only"):
                        vardrsec.invoke_runner(argparse.Namespace(runner_args=["jobs", "run"], network_grant=grant))
                optional.assert_called_once()
                self.assertEqual(guarded.call_count, 5)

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

    def test_protected_connection_uses_handoff_without_bypassing_queue_network_bootstrap(self):
        import connection_transport

        image = "sha256:" + "a" * 64
        backend = "https://vardrsec.localhost:8443/backend"
        key = "vmap_" + "protected_queue_credential" * 2
        ca = b"synthetic-public-ca"
        ca_sha256 = hashlib.sha256(ca).hexdigest()
        name = "vardrsec-invocation-" + "b" * 32
        self.model["services"]["runner"]["environment"].update(VARDRMAP_URL=backend, VARDRMAP_API_KEY="")
        observer = SimpleNamespace(root=self.root, mode="full", project="synthetic", ca=ca, port=8443,
                                   images={"runner": image}, model=self.model)
        result = subprocess.CompletedProcess([], 0)

        def handed_off(command, **options):
            spec = json.loads(Path(command[command.index("-f") + 1]).read_text())
            runner = spec["services"]["runner"]
            self.assertEqual(options["backend"], backend)
            self.assertEqual(options["image"], image)
            self.assertEqual(options["user"], "0:0")
            self.assertEqual((options["key"], options["ca_sha256"]), (key, ca_sha256))
            self.assertEqual(options["name"], name)
            self.assertEqual(options["docker"], ("docker",))
            self.assertEqual(options["cwd"], self.root)
            self.assertEqual(runner["entrypoint"], ["/usr/local/bin/python", "-I", "-B", "-c",
                                                   connection_transport.QUEUE_SOURCE])
            self.assertEqual(runner["labels"], {connection_transport.LABEL: name})
            self.assertEqual(runner["user"], "0:0")
            self.assertEqual(runner["cap_drop"], ["ALL"])
            self.assertEqual(set(runner["cap_add"]), {"NET_ADMIN", "SETUID", "SETGID", "SETPCAP"})
            self.assertEqual(runner["security_opt"], ["no-new-privileges:true"])
            self.assertEqual(runner["networks"], ["runner"])
            self.assertEqual(spec["networks"], {"runner": {"external": True, "name": "synthetic_runner"}})
            self.assertNotIn("VARDRMAP_API_KEY", runner["environment"])
            self.assertNotIn("VARDRMAP_API_KEY", options["env"])
            self.assertEqual(options["env"]["VARDRMAP_URL"], backend)
            self.assertEqual(options["env"]["REQUESTS_CA_BUNDLE"], "/trust/root.crt")
            self.assertEqual(options["env"]["VARDRRUNNER_INFRA_NETWORKS"], "192.0.2.1/32")
            self.assertEqual(json.loads(options["env"]["VARDR_QUEUE_INPUT_JSON"]), {"USER_TOKEN": "job-token"})
            self.assertEqual(command[-4:], ["runner", *self.command])
            self.assertNotIn(key, repr(command) + json.dumps(spec) + repr(options["env"]))
            self.assertEqual(Path(command[command.index("--env-file") + 1]).read_bytes(), b"")
            return result

        with (patch.object(vardrsec, "ROOT", self.root),
              patch.object(vardrsec, "_queue_docker", return_value=("docker",)),
              patch.object(vardrsec, "_queue_infrastructure", return_value="192.0.2.1/32"),
              patch.object(vardrsec, "compose", return_value=subprocess.CompletedProcess([], 0, json.dumps(self.model))),
              patch.object(vardrsec, "run", return_value=subprocess.CompletedProcess([], 0, image)) as inspected,
              patch.object(connection_transport, "run", side_effect=handed_off) as transport,
              patch.dict(os.environ, {"VARDRMAP_API_KEY": "discarded-ambient-key", "USER_TOKEN": "job-token"}, clear=True)):
            observed = vardrsec.guarded_queue_run(self.root, ["--rm", "--name", name], [], self.command,
                                                ["USER_TOKEN"], connection=(observer, key, ca_sha256))
        self.assertIs(observed, result)
        inspected.assert_called_once()
        transport.assert_called_once()

    def test_target_bridge_requires_isolation_and_no_core_overlap(self):
        name, network_id = "synthetic_gate_fixture", "a" * 64
        base = {
            "Name": name, "Id": network_id, "Driver": "bridge", "Scope": "local", "Internal": True,
            "Labels": {"com.vardrsec.target-project": "synthetic",
                       "com.vardrsec.target-network": "isolated"},
            "IPAM": {"Driver": "default", "Config": [{"Subnet": "10.240.0.0/24"}]},
            "Containers": {"b" * 64: {}},
        }
        core = "\n".join(json.dumps([{"Subnet": subnet}]) for subnet in (
            "192.0.2.0/27", "192.0.2.32/27", "192.0.2.64/27"))

        def inspected(details, container_project="disposable"):
            def run(*args, **_options):
                if args[1:3] == ("network", "inspect"):
                    return subprocess.CompletedProcess(args, 0, json.dumps(details) if args[3] == name else core)
                if args[1:3] == ("container", "inspect"):
                    return subprocess.CompletedProcess(args, 0,
                                                       json.dumps({"com.docker.compose.project": container_project}))
                raise AssertionError("Unexpected Docker command")
            return run

        with patch.object(vardrsec, "run", side_effect=inspected(base)):
            self.assertEqual(vardrsec._queue_target_network(("docker",), self.model, name),
                             (network_id, {"10.240.0.0/24"}))
        for change, project in (
            ({"Internal": False}, "disposable"),
            ({"Labels": {}}, "disposable"),
            ({"IPAM": {"Driver": "default", "Config": [{"Subnet": "192.0.2.0/27"}]}}, "disposable"),
            ({}, "synthetic"),
        ):
            with self.subTest(change=change, project=project), patch.object(
                vardrsec, "run", side_effect=inspected({**base, **change}, project)
            ):
                with self.assertRaises(ValueError):
                    vardrsec._queue_target_network(("docker",), self.model, name)
        with patch.object(vardrsec, "run") as docker, self.assertRaises(ValueError):
            vardrsec._queue_target_network(("docker",), self.model, "synthetic_runner")
        docker.assert_not_called()

    def test_granted_target_bridge_is_attached_and_subnet_is_protected(self):
        image, target_id = "sha256:" + "a" * 64, "b" * 64

        def run(*args, **options):
            if args[1:3] == ("image", "inspect"):
                return subprocess.CompletedProcess(args, 0, image)
            spec = json.loads(Path(args[args.index("-f") + 1]).read_text())
            self.assertEqual(spec["services"]["runner"]["networks"], ["runner", "target"])
            self.assertEqual(spec["networks"]["target"], {"external": True, "name": target_id})
            self.assertEqual(spec["networks"]["runner"],
                             {"external": True, "name": "synthetic_runner"})
            self.assertEqual(set(options["env"]["VARDRRUNNER_PROTECTED_NETWORKS"].split(",")),
                             {"198.51.100.0/24", "10.240.0.0/24"})
            self.assertEqual(options["env"]["VARDRRUNNER_INFRA_NETWORKS"], "192.0.2.1/32")
            return subprocess.CompletedProcess(args, 0)

        with (patch.object(vardrsec, "ROOT", self.root),
              patch.object(vardrsec, "_queue_docker", return_value=("docker",)),
              patch.object(vardrsec, "_queue_infrastructure", return_value="192.0.2.1/32"),
              patch.object(vardrsec, "_queue_target_network", return_value=(target_id, {"10.240.0.0/24"})) as target,
              patch.object(vardrsec, "compose", return_value=subprocess.CompletedProcess([], 0, json.dumps(self.model))),
              patch.object(vardrsec, "run", side_effect=run) as launched,
              patch.dict(os.environ, {"VARDRRUNNER_PROTECTED_NETWORKS": "198.51.100.0/24"})):
            vardrsec.guarded_queue_run(self.root, [], [], self.command, [],
                                       target_network="synthetic_gate_fixture", has_grant=True)
            target.assert_called_once_with(("docker",), self.model, "synthetic_gate_fixture")
            self.assertEqual(launched.call_count, 2)

    def test_target_network_without_grant_or_valid_bridge_stops_before_container_start(self):
        with (patch.object(vardrsec, "ROOT", self.root),
              patch.object(vardrsec, "_queue_docker") as docker,
              self.assertRaisesRegex(ValueError, "requires an exact job network grant")):
            vardrsec.guarded_queue_run(self.root, [], [], self.command, [],
                                       target_network="synthetic_gate_fixture")
        docker.assert_not_called()

        image = "sha256:" + "a" * 64
        with (patch.object(vardrsec, "ROOT", self.root),
              patch.object(vardrsec, "_queue_docker", return_value=("docker",)),
              patch.object(vardrsec, "_queue_infrastructure", return_value="192.0.2.1/32"),
              patch.object(vardrsec, "_queue_target_network", side_effect=ValueError("invalid bridge")),
              patch.object(vardrsec, "compose", return_value=subprocess.CompletedProcess([], 0, json.dumps(self.model))),
              patch.object(vardrsec, "run", return_value=subprocess.CompletedProcess([], 0, image)) as launched,
              self.assertRaisesRegex(ValueError, "invalid bridge")):
            vardrsec.guarded_queue_run(self.root, [], [], self.command, [],
                                       target_network="synthetic_gate_fixture", has_grant=True)
        self.assertEqual(launched.call_count, 1)
        self.assertEqual(launched.call_args.args[1:3], ("image", "inspect"))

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
