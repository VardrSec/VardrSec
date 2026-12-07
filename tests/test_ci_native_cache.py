import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from scripts.ci import native_cache


class NativeCacheTests(unittest.TestCase):
    def test_native_inputs_follow_recipes_and_fall_back_for_an_unreviewed_dockerfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.check_output(["git", "-C", tmp, *args]).decode().strip()
            git("init", "-q")
            def commit(path, value):
                file = root / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(value)
                git("add", ".")
                git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "input")
                return native_cache.native_inputs(root, git("rev-parse", "HEAD"))
            commit("frontend/Dockerfile", "FROM scratch")
            with patch.object(native_cache, "REVIEWED_DOCKERFILE", git("rev-parse", "HEAD:frontend/Dockerfile")):
                recipe = commit("frontend/openssl/qualified-packages.sha256", "A")
                self.assertEqual(recipe, commit("frontend/app/page.tsx", "UI"))
                self.assertNotEqual(recipe, commit("frontend/openssl/qualified-packages.sha256", "B"))
                before = commit("frontend/util-linux/fix.patch", "A")
                self.assertNotEqual(before, commit("frontend/util-linux/fix.patch", "B"))
                changed = commit("frontend/Dockerfile", "FROM scratch\nCOPY app /app")
                self.assertNotEqual(recipe, changed)
                self.assertNotEqual(changed, commit("frontend/app/page.tsx", "new input"))

    def test_key_rotates_with_native_inputs_secret_and_runner(self):
        env = {"GITHUB_REPOSITORY": "VardrSec/VardrSec", "RUNNER_ARCH": "X64",
               "ImageOS": "ubuntu24", "RUNNER_TEMP": ".", "PASSPHRASE": "fixture"}
        with patch.object(os, "environ", env), patch.object(native_cache, "native_inputs", return_value=b"A") as inputs:
            key = native_cache.cache_key()
            self.assertEqual(key, native_cache.cache_key())
            inputs.return_value = b"B"
            self.assertNotEqual(key, native_cache.cache_key())
            inputs.return_value = b"A"
            for field in ("PASSPHRASE", "ImageOS", "RUNNER_ARCH"):
                with self.subTest(field=field), patch.dict(env, {field: "different"}):
                    self.assertNotEqual(key, native_cache.cache_key())

    def test_only_the_expected_oci_store_is_extracted(self):
        self.check_oci_store("full-native-v1-" + "a" * 64)
        self.check_oci_store("mapless-build-cache")

    def check_oci_store(self, key):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "native.tar"
            for bad_entry in (None, "../wrong", key + "/../escape", key + "/extra", "other/index.json",
                              key + "/blobs/sha256/" + "b" * 64):
                with self.subTest(bad_entry=bad_entry), tarfile.open(archive, "w") as out:
                    for name in ("index.json", "oci-layout", "blobs/sha256/" + "c" * 64):
                        entry = tarfile.TarInfo(key + "/" + name)
                        entry.size = 2
                        out.addfile(entry, io.BytesIO(b"{}"))
                    if bad_entry:
                        entry = tarfile.TarInfo(bad_entry)
                        if "/blobs/" in bad_entry:
                            entry.type = tarfile.SYMTYPE
                            entry.linkname = "outside"
                        out.addfile(entry)
                with tempfile.TemporaryDirectory(dir=root) as destination:
                    if bad_entry:
                        with self.assertRaises(ValueError):
                            native_cache.unpack(archive, destination, key)
                    else:
                        native_cache.unpack(archive, destination, key)
                        self.assertEqual((Path(destination) / key / "index.json").read_bytes(), b"{}")
                        blob = Path(destination) / key / "blobs" / "sha256" / ("c" * 64)
                        self.assertEqual(blob.read_bytes(), b"{}")
                        with self.assertRaises(FileExistsError):
                            native_cache.unpack(archive, destination, key)
