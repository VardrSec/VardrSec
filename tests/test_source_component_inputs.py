import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts.ci import component_inputs as inputs


class ComponentInputsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for key, value in {"GIT_CONFIG_GLOBAL": str(self.root / "gitconfig"),
                           "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "file"}.items():
            previous = os.environ.get(key)
            if previous is None:
                self.addCleanup(os.environ.pop, key)
            else:
                self.addCleanup(os.environ.__setitem__, key, previous)
            os.environ[key] = value
        self.source = self.root / "sources"
        self.packs = self.root / "packs"
        self.restored = self.root / "restored"
        self.source.mkdir()
        self.manifest = self.root / "versions.json"
        self.pins = {}
        self.parents = {}
        for name, repo_name in inputs.REPOSITORIES.items():
            repo = self.source / (name + ".git")
            subprocess.run(["git", "init", "--quiet", str(repo)], check=True)
            inputs.git(repo, "config", "user.name", "Fixture")
            inputs.git(repo, "config", "user.email", "fixture@example.invalid")
            for content in ("old " + name, "pinned " + name):
                (repo / "file").write_text(content, encoding="utf-8")
                inputs.git(repo, "add", "file")
                inputs.git(repo, "commit", "--quiet", "-m", "fixture")
            pin = inputs.git(repo, "rev-parse", "HEAD").strip().decode()
            self.pins[name] = {"repository": "VardrSec/" + repo_name, "commit": pin}
            self.parents[name] = inputs.git(repo, "rev-parse", "HEAD^").strip().decode()
        self.manifest.write_text(json.dumps({"components": self.pins}), encoding="utf-8")
        inputs.transfer("pack", self.manifest, self.source, self.packs)

    def test_exact_pins_can_be_fetched_without_history_or_credentials(self):
        inputs.transfer("restore", self.manifest, self.packs, self.restored)
        for name, pin in self.pins.items():
            local = self.root / ("clone-" + name)
            subprocess.run(["git", "init", "--quiet", str(local)], check=True)
            inputs.git(local, "fetch", "--quiet", "--depth=1",
                       "https://github.com/" + pin["repository"] + ".git", pin["commit"])
            self.assertEqual(inputs.git(local, "show", "FETCH_HEAD:file").decode(), "pinned " + name)
            probe = subprocess.run(["git", "-C", str(self.restored / (name + ".git")),
                                    "cat-file", "-e", self.parents[name]], capture_output=True)
            self.assertNotEqual(probe.returncode, 0)

    def test_rejects_pack_from_another_component(self):
        (self.packs / "map.pack").write_bytes((self.packs / "runner.pack").read_bytes())
        with self.assertRaises(subprocess.CalledProcessError):
            inputs.transfer("restore", self.manifest, self.packs, self.restored)
        self.assertFalse((self.root / "gitconfig").exists())

    def test_rejects_unrelated_object_even_when_expected_pin_is_present(self):
        repo = self.source / "map.git"
        objects = inputs.pinned_objects(repo, self.pins["map"]["commit"])
        objects.add(self.parents["map"].encode())
        with (self.packs / "map.pack").open("wb") as output:
            inputs.git(repo, "pack-objects", "--stdout", input=b"\n".join(objects) + b"\n", stdout=output)
        with self.assertRaisesRegex(ValueError, "Unexpected objects"):
            inputs.transfer("restore", self.manifest, self.packs, self.restored)
        self.assertFalse((self.root / "gitconfig").exists())
