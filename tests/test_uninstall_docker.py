"""Destructive uninstall paths run only against this in-memory Docker inventory."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import uninstall_docker as uninstall


class Engine:
    def __init__(self, root):
        self.daemon = "engine-1"
        self.project = "demo"
        self.tag = "local-" + "7" * 32
        self.cid, self.nid, self.iid = "a" * 64, "b" * 64, "sha256:" + "c" * 64
        self.images = {"vardrrunner:" + self.tag: self.iid}
        self.image_labels = {uninstall.PROJECT: "demo", "com.docker.compose.service": "runner"}
        self.containers = {self.cid: [
            {uninstall.PROJECT: "demo", "com.docker.compose.service": "proxy",
             "com.docker.compose.oneoff": "False", "com.docker.compose.project.working_dir": str(root)},
            [{"Type": "volume", "Name": "demo_proxy-data", "Destination": "/data"}],
        ]}
        self.volumes = {"demo_proxy-data": [
            {uninstall.PROJECT: "demo", "com.docker.compose.volume": "proxy-data"}, "local", {}, "date",
        ]}
        self.networks = {"demo_runner": [
            {uninstall.PROJECT: "demo", "com.docker.compose.network": "runner"}, self.nid,
        ]}
        self.users = {}
        self.mutations = []
        self.fail = None

    def run(self, root, kind, op, *args):
        if kind == "info":
            return self.daemon
        if op == "inspect":
            table = {"volume": self.volumes, "network": self.networks, "container": self.containers}
            if kind == "image":
                if args[1] != "[{{json .Id}}]":
                    assert '(index .Config "Labels")' in args[1]
                return json.dumps([self.images[args[-1]], self.image_labels])
            if kind == "container":
                return json.dumps(self.containers[args[-1]] + ["/demo-proxy-1"])
            if kind == "volume" and args[1] == "[{{json .CreatedAt}}]":
                return json.dumps([self.volumes[args[-1]][-1]])
            return json.dumps(table[kind][args[-1]])
        if op == "ls":
            if kind == "image":
                return self.images.get(args[-1], "")
            criterion = args[args.index("--filter") + 1]
            compose = f"label={uninstall.PROJECT}=demo"
            authority = f"label={uninstall.AUTHORITY}-project=demo"
            if kind == "container":
                values = self.containers if criterion == compose else self.users.get(criterion, [])
            elif kind == "volume":
                values = [key for key, (labels, *_) in self.volumes.items()
                          if (criterion == compose and uninstall.PROJECT in labels)
                          or (criterion == authority and uninstall.AUTHORITY + "-project" in labels)]
            else:
                assert kind == "network" and criterion == compose
                values = self.networks
            return "\n".join(values)
        assert op == "rm"
        if kind == self.fail:
            raise ValueError("simulated failure")
        self.mutations.append((kind, args))
        if kind == "container":
            for cid in args[2:]:
                del self.containers[cid]
        elif kind == "network":
            self.networks = {name: row for name, row in self.networks.items() if row[1] != args[-1]}
        elif kind == "volume":
            del self.volumes[args[-1]]
        else:
            del self.images[args[-1]]


class UninstallDockerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.engine = Engine(self.root)
        (self.root / ".env").write_text("VARDRSEC_IMAGE_TAG=" + self.engine.tag + "\n", encoding="utf-8")

    def plan(self):
        return uninstall.plan(self.root, "demo", run=self.engine.run)

    def remove(self, expected):
        return uninstall.remove(self.root, "demo", expected=expected, run=self.engine.run)

    def test_preview_and_remove_exact_resources_and_worker_authorities(self):
        self.engine.volumes["user-selected-key-volume"] = [
            {uninstall.AUTHORITY: "contract", uninstall.AUTHORITY + "-project": "demo",
             uninstall.AUTHORITY + "-owner": "operator"}, "local", {}, "date",
        ]
        self.engine.volumes["external-key"] = [{}, "local", {}, "date"]
        preview = self.plan()
        self.assertEqual((preview.proxy_id, preview.proxy_volume), (self.engine.cid, "demo_proxy-data"))
        self.assertEqual(preview.container_names, ("demo-proxy-1",))
        self.assertEqual(preview.images, ("vardrrunner:" + self.engine.tag,))
        self.assertFalse(self.engine.mutations)
        self.remove(preview)
        self.assertEqual(list(self.engine.volumes), ["external-key"])
        self.assertFalse(self.engine.images or self.engine.containers or self.engine.networks)
        self.assertIn(("image", ("--no-prune", preview.images[0])), self.engine.mutations)
        self.assertEqual(self.engine.mutations[-1], ("volume", ("demo_proxy-data",)))
        self.remove(self.plan())

    def test_project_collision_and_shared_volume_or_network_refuse_before_removal(self):
        label = "com.docker.compose.project.working_dir"
        self.engine.containers[self.engine.cid][0][label] = str(self.root.parent)
        with self.assertRaisesRegex(ValueError, "checkout"):
            self.plan()
        self.engine.containers[self.engine.cid][0][label] = str(self.root)
        for key in ("volume=demo_proxy-data", "network=demo_runner"):
            with self.subTest(key=key):
                self.engine.users = {key: ["outside-container"]}
                with self.assertRaisesRegex(ValueError, "outside container"):
                    self.plan()
        self.assertFalse(self.engine.mutations)

    def test_shared_image_and_restored_build_alias_survive(self):
        self.engine.users["ancestor=" + self.engine.iid] = ["d" * 64]
        preview = self.plan()
        self.assertEqual(preview.images, ())
        self.assertEqual(preview.shared_images, tuple(self.engine.images))
        self.remove(preview)
        self.engine.users.clear()
        (self.root / "restore-receipt.json").write_text("{}", encoding="utf-8")
        self.assertEqual(self.plan().images, ())
        (self.root / "restore-receipt.json").unlink()
        with (self.root / ".env").open("a", encoding="utf-8") as env:
            env.write("COMPOSE_PROJECT_NAME=source-project\nCOMPOSE_PROJECT_NAME=demo\n")
        self.assertEqual(self.plan().images, ())

    def test_prebuilt_frozen_db_alias_is_removed_without_pruning_other_tags(self):
        alias = "vardrsec-db:" + self.engine.tag
        self.engine.images = {alias: self.engine.iid}
        self.engine.image_labels = None  # Docker omits Labels on some imported images.
        with self.assertRaisesRegex(ValueError, "matches this installation"):
            self.plan()
        (self.root / ".active-images.json").write_text(json.dumps({
            "services": {"db": {"image": self.engine.iid}},
        }), encoding="utf-8")
        preview = self.plan()
        self.assertEqual(preview.images, (alias,))
        self.remove(preview)
        self.assertIn(("image", ("--no-prune", alias)), self.engine.mutations)

    def test_changed_daemon_and_recreated_volume_require_new_preview(self):
        preview = self.plan()
        self.engine.daemon = "engine-2"
        with self.assertRaisesRegex(ValueError, "changed"):
            self.remove(preview)
        self.engine.daemon = "engine-1"
        self.engine.volumes["demo_proxy-data"][-1] = "different creation time"
        with self.assertRaisesRegex(ValueError, "changed"):
            self.remove(preview)
        self.assertFalse(self.engine.mutations)

    def test_interrupted_removal_can_be_replanned_after_containers_are_gone(self):
        self.engine.fail = "volume"
        with self.assertRaisesRegex(ValueError, "simulated failure"):
            self.remove(self.plan())
        preview = self.plan()
        self.assertIsNone(preview.proxy_id)
        self.assertEqual(preview.proxy_volume, "demo_proxy-data")
        self.assertTrue((self.root / uninstall.RETRY).exists())
        self.engine.fail = None
        uninstall.remove(self.root, "demo", expected=preview, verified_orphan_ca=True, run=self.engine.run)
        self.assertFalse(self.plan().volumes)
        self.assertTrue((self.root / uninstall.RETRY).exists())

    def test_local_command_rejects_remote_engine_and_pins_resolved_socket(self):
        with patch.object(os, "environ", {"DOCKER_HOST": "ssh://other"}), patch.object(uninstall, "_docker") as run:
            with self.assertRaisesRegex(ValueError, "local Docker engine"):
                uninstall.local_command(self.root)
            run.assert_not_called()
        with patch.object(os, "environ", {"DOCKER_CONTEXT": "desktop"}), \
             patch.object(uninstall, "_docker", side_effect=["npipe:////./pipe/example", "linux"]) as run:
            command = uninstall.local_command(self.root)
            self.assertEqual(command, ("docker", "--host", "npipe:////./pipe/example"))
            run.assert_called_with(self.root, "info", "--format", "{{.OSType}}", command=command)

    def test_unbound_orphans_require_live_ca_match_even_with_a_retry_receipt(self):
        self.engine.containers.clear()
        preview = self.plan()
        with self.assertRaisesRegex(ValueError, "No container binds"):
            self.remove(preview)
        self.assertFalse(self.engine.mutations)
        self.assertFalse((self.root / uninstall.RETRY).exists())
        uninstall.authorize(self.root, "demo", preview, verified_orphan_ca=True, run=self.engine.run)
        with self.assertRaisesRegex(ValueError, "No container binds"):
            self.remove(preview)
        self.engine.volumes["demo_proxy-data"][-1] = "replacement"
        with self.assertRaisesRegex(ValueError, "differ from the recorded"):
            uninstall.remove(self.root, "demo", expected=self.plan(), verified_orphan_ca=True, run=self.engine.run)
        self.assertFalse(self.engine.mutations)

    def test_valid_worker_and_worker_readiness_are_scoped_to_the_project(self):
        worker = "d" * 64
        self.engine.containers[worker] = [{
            uninstall.PROJECT: "demo", "com.docker.compose.project.working_dir": str(self.root),
            "com.docker.compose.service": "managed-worker", "io.vardrsec.managed-worker": "1",
        }, []]
        self.engine.volumes["demo_worker-ready-1"] = [{
            uninstall.PROJECT: "demo", "com.docker.compose.volume": "worker-ready",
            "io.vardrsec.managed-worker-ready": "1",
        }, "local", {}, "date"]
        preview = self.plan()
        self.assertIn(worker, preview.containers)
        self.assertIn("demo_worker-ready-1", preview.volumes)
        del self.engine.containers[worker][0]["io.vardrsec.managed-worker"]
        with self.assertRaisesRegex(ValueError, "Unexpected managed-worker"):
            self.plan()

    def test_mapless_alias_is_project_specific(self):
        (self.root / ".installation-mode.json").write_text(
            '{"schema_version": 1, "mode": "mapless"}', encoding="utf-8")
        self.engine.images = {"vardrrunner:demo-mapless-development": self.engine.iid,
                              "vardrrunner:other-mapless-development": self.engine.iid}
        preview = self.plan()
        self.assertEqual(preview.images, ("vardrrunner:demo-mapless-development",))
        self.remove(preview)
        self.assertEqual(tuple(self.engine.images), ("vardrrunner:other-mapless-development",))


if __name__ == "__main__":
    unittest.main()
