"""Full-update containment, including an opt-in Linux Docker network check."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import database_roles
import recovery
import updater


class RehearsalTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.destination = root / "rehearsal"
        self.project = "vardrsec-restore-test-" + uuid.uuid4().hex[:12]
        backup = root / "backup"
        backup.mkdir()
        for name in ("compose.yaml", "Caddyfile"):
            shutil.copyfile(Path(updater.__file__).with_name(name), backup / name)
        self.live = {k: f"production-fixture-{k}" for k in (
            "VARDRMAP_API_KEY", "AUTH_SECRET", "BACKEND_JWT_SECRET", "POSTGRES_PASSWORD", "POSTGRES_APP_PASSWORD"
        )}
        (backup / ".env").write_text("".join(f"{k}={v}\n" for k, v in self.live.items()))
        (backup / "database.dump").touch()
        baseline = {s: "sha256:" + "a" * 64 for s in recovery.SERVICES}
        metadata = {
            "schema_version": 5, "images": baseline, "database": "test",
            "files": {path.name: recovery.digest(path) for path in backup.iterdir()},
        }
        (backup / "snapshot.json").write_text(json.dumps(metadata), encoding="utf-8")
        with ExitStack() as stack:
            for function, value in {
                "validate": metadata, "snapshot_files": (".env", "Caddyfile", "compose.yaml"),
                "load_images": None, "command": subprocess.CompletedProcess([], 0, stdout=""),
                "compose": None, "database_fingerprint": "test",
            }.items():
                stack.enter_context(patch.object(recovery, function, return_value=value))
            volume_stream = stack.enter_context(patch.object(recovery, "volume_stream"))
            stack.enter_context(patch.object(database_roles, "restore_role"))
            recovery.restore(root, backup, self.destination, self.project, rehearsal_port="8443")
            volume_stream.assert_not_called()
        candidate = {s: "sha256:" + "b" * 64 for s in recovery.SERVICES}
        updater.set_images(self.destination, candidate, rehearsal=True)

    def resolved_model(self):
        with patch.dict(os.environ, self.live):
            result = updater.private_proxy(
                self.destination, "-p", self.project, "--profile", "tools", "config",
                "--format", "json", capture_output=True, text=True,
            )
        return json.loads(result.stdout)

    @unittest.skipUnless(shutil.which("docker"), "requires Docker Compose")
    def test_candidate_model_uses_only_rehearsal_secrets_and_isolated_bridges(self):
        model = self.resolved_model()
        env = (self.destination / ".env").read_text()
        for secret in self.live.values():
            self.assertNotIn(secret, env)
            self.assertNotIn(secret, json.dumps(model))
        services = model["services"]
        self.assertFalse(services["runner"]["environment"]["VARDRMAP_API_KEY"])
        self.assertIn(database_roles.read_password(self.destination), services["api"]["environment"]["DATABASE_URL"])
        self.assertEqual(services["api"]["environment"]["BACKEND_JWT_SECRET"],
                         services["web"]["environment"]["BACKEND_JWT_SECRET"])
        self.assertFalse(services["proxy"].get("ports"))
        self.assertEqual(set(model["networks"]), {"database", "application", "runner"})
        for network in model["networks"].values():
            self.assertTrue(network["internal"])
            for family in ("ipv4", "ipv6"):
                self.assertEqual(network["driver_opts"][f"com.docker.network.bridge.gateway_mode_{family}"], "isolated")

    @unittest.skipUnless(shutil.which("docker"), "requires Docker Compose")
    def test_refuses_drift_before_candidate_startup(self):
        model = self.resolved_model()
        with patch.object(updater, "private_proxy") as compose, patch.object(recovery, "command") as docker:
            for drift in ("service attachment", "network options", "existing bridge"):
                with self.subTest(drift=drift):
                    changed = json.loads(json.dumps(model))
                    if drift == "service attachment":
                        changed["services"]["api"]["networks"]["outside"] = {}
                    elif drift == "network options":
                        changed["networks"]["application"]["internal"] = False
                    else:
                        docker.return_value.stdout = json.dumps([{
                            "Name": net["name"], "Driver": "bridge", "Internal": name != "runner",
                            "Labels": {"com.docker.compose.project": self.project}, "Options": net["driver_opts"],
                        } for name, net in changed["networks"].items()])
                    compose.return_value.stdout = json.dumps(changed)
                    with self.assertRaises(ValueError):
                        updater.verify_private(self.destination, self.project, rehearsal=True)
                    self.assertEqual(compose.call_count, 1)
                    self.assertIn("config", compose.call_args.args)
                    compose.reset_mock()

    @unittest.skipUnless(os.environ.get("VARDRSEC_TEST_REHEARSAL_IMAGE"), "set a local image containing Python")
    def test_containers_can_reach_internal_peers_but_not_an_external_listener(self):
        model = self.resolved_model()
        networks = {
            name: {"internal": settings["internal"], "driver_opts": settings["driver_opts"]}
            for name, settings in model["networks"].items()
        }
        networks["outside"] = {}
        subnets = []
        for settings in networks.values():
            subnet = recovery.available_subnet(reserved=subnets)
            settings["ipam"] = {"config": [{"subnet": str(subnet)}]}
            subnets.append(str(subnet))
        peers = {name: list(settings["networks"]) for name, settings in model["services"].items()}
        peers["outside"] = ["outside"]
        image = os.environ["VARDRSEC_TEST_REHEARSAL_IMAGE"]
        services = {name: {
            "image": image, "networks": attached, "entrypoint": ["python", "-m", "http.server", "8080"],
            "healthcheck": {"test": ["CMD", "python", "-c", "import socket; socket.create_connection(('localhost',8080),2)"],
                            "interval": "1s", "timeout": "3s", "retries": 20},
        } for name, attached in peers.items()}
        fixture = self.destination / "network-test.json"
        fixture.write_text(json.dumps({"services": services, "networks": networks}))
        args = ("docker", "compose", "-p", self.project, "-f", str(fixture))
        self.addCleanup(recovery.command, *args, "down", "--volumes", "--timeout", "1", capture_output=True)
        recovery.command(*args, "up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "60",
                         capture_output=True)
        updater.check_rehearsal_networks(self.destination, self.project)
        outside_id = recovery.command(*args, "ps", "-q", "outside", capture_output=True, text=True).stdout.strip()
        outside = next(iter(recovery.inspect(outside_id)["NetworkSettings"]["Networks"].values()))["IPAddress"]
        # The listener accepts on its non-loopback address. Each candidate can
        # connect to its intended peer, but cannot connect to this same listener.
        check = "import socket,sys; socket.create_connection((sys.argv[1],8080),2).close()"
        recovery.command(*args, "exec", "-T", "outside", "python", "-c", check, outside)
        for service, peer in (("api", "db"), ("web", "api"), ("proxy", "web"), ("runner", "proxy")):
            with self.subTest(service=service):
                recovery.command(*args, "exec", "-T", service, "python", "-c", check, peer)
                refused = recovery.command(*args, "exec", "-T", service, "python", "-c", check, outside,
                                            check=False, capture_output=True, text=True)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("Network is unreachable", refused.stderr)
