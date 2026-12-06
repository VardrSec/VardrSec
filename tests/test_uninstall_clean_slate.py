import contextlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import call, patch

import uninstall


class CleanSlateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.root = self.home / "checkout"
        self.root.mkdir()
        self.profile = self.home / ".vardrmap"
        self.profile.mkdir()
        (self.profile / "config.json").write_text("{}")
        self.git("init", "-qb", "main")
        (self.root / "README.md").write_text("Clone contents")
        self.git("add", "README.md")
        self.git("commit", "-qm", "initial snapshot")
        self.git("remote", "add", "origin", "https://github.com/VardrSec/VardrSec.git")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.receipt = self.root / ".last-update.json"
        self.receipt.write_text("{}")

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=Fixture",
                        "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgSign=false",
                        *args], check=True, capture_output=True)

    def invoke(self, args=(), replies=()):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch.object(Path, "home", return_value=self.home), \
             patch("builtins.input", side_effect=replies) as prompts, \
             patch("uninstall_files.inspect_pipx_packages",
                   return_value=(("vardrrunner", "mcp"), ("vardrgate",))), \
             patch("uninstall_files.inspect_pipx_launchers", return_value=()), \
             patch("uninstall_files.inspect_windows_gate", return_value=()), \
             patch("uninstall_files.remove_pipx_package") as remove:
            uninstall.main(self.root, list(args))
        return prompts, remove, output.getvalue()

    def test_preview_and_decline_preserve_packages_profile_and_checkout(self):
        for args, replies in ((["--include-native", "--dry-run"], []), (["--include-native"], ["n"])):
            with self.subTest(args=args):
                prompts, remove, output = self.invoke(args, replies)
                self.assertEqual(prompts.call_count, len(replies))
                remove.assert_not_called()
                self.assertTrue(self.profile.is_dir())
                self.assertTrue(self.receipt.is_file())
                self.assertIn("vardrrunner, mcp", output)
                self.assertIn("pipx vardrgate", output)
                self.assertIn("Remove the Git checkout", output)

    def test_yes_removes_both_packages_profile_and_clean_checkout(self):
        prompts, remove, output = self.invoke(["--include-native", "-y"])
        prompts.assert_not_called()
        self.assertEqual(remove.call_args_list, [call(("vardrrunner", "mcp")), call(("vardrgate",))])
        self.assertFalse(self.profile.exists())
        self.assertFalse(self.root.exists())
        self.assertIn("VardrSec uninstalled.", output)

    def test_default_uninstall_preserves_native_profile_and_clean_sibling(self):
        runner = self.home / "VardrRunner"
        self.git("clone", "--quiet", "--no-hardlinks", str(self.root), str(runner))
        subprocess.run(["git", "-C", str(runner), "remote", "set-url", "origin",
                        "https://github.com/VardrSec/VardrRunner.git"], check=True)
        _, remove, output = self.invoke(["-y"])
        remove.assert_not_called()
        self.assertTrue(self.profile.is_dir())
        self.assertTrue((runner / ".git").is_dir())
        self.assertFalse(self.root.exists())
        self.assertIn("Native tools and shared Runner profile kept", output)
        self.assertIn("Sibling component checkouts kept", output)

    def test_legacy_runner_opt_in_does_not_remove_gate_or_profile(self):
        _, remove, _ = self.invoke(["--include-pipx-runner", "-y"])
        remove.assert_called_once_with(("vardrrunner", "mcp"))
        self.assertTrue(self.profile.is_dir())
        self.assertFalse(self.root.exists())

    def test_dirty_checkout_keeps_user_documents(self):
        notes = self.root / "notes.md"
        notes.write_text("My notes")
        _, _, output = self.invoke(["-y"])
        self.assertTrue(notes.exists())
        self.assertFalse(self.receipt.exists())
        self.assertIn("Git checkout kept", output)

    def test_unpublished_commit_keeps_checkout(self):
        self.git("commit", "--allow-empty", "-qm", "local work")
        _, _, output = self.invoke(["-y"])
        self.assertTrue((self.root / ".git").exists())
        self.assertIn("Git checkout kept", output)

    def test_removes_verified_component_clone_but_keeps_local_work(self):
        runner = self.home / "VardrRunner"
        gate = self.home / "VardrGate"
        for path in (runner, gate):
            self.git("clone", "--quiet", "--no-hardlinks", str(self.root), str(path))
            subprocess.run(["git", "-C", str(path), "remote", "set-url", "origin",
                            "https://github.com/VardrSec/" + path.name + ".git"], check=True)
        notes = gate / "notes.md"
        notes.write_text("local work")
        _, remove, output = self.invoke(["--include-component-checkouts", "-y"])
        remove.assert_not_called()
        self.assertTrue(self.profile.exists())
        self.assertFalse(runner.exists())
        self.assertTrue(notes.is_file())
        self.assertIn("Remove verified clean component checkouts", output)
        self.assertIn("Component checkouts kept", output)

    def test_running_inside_clean_checkout_stops_before_removal(self):
        with patch.object(Path, "cwd", return_value=self.root):
            with self.assertRaisesRegex(ValueError, "outside this checkout"):
                self.invoke(["-y"])
        self.assertTrue(self.profile.is_dir())
        self.assertTrue(self.receipt.is_file())

    def test_component_cleanup_keeps_local_files_history_and_submodules(self):
        for name in ("VardrRunner", "VardrGate", "VardrMap"):
            path = self.home / name
            self.git("clone", "--quiet", "--no-hardlinks", str(self.root), str(path))
            self.git("-C", str(path), "remote", "set-url", "origin", f"https://github.com/VardrSec/{name}.git")
        lock = self.home / "VardrRunner" / ".update-lock"
        lock.write_text("independent component state")
        gate = self.home / "VardrGate"
        self.git("-C", str(gate), "commit", "--allow-empty", "-qm", "unpublished work")
        self.git("-C", str(gate), "reset", "--hard", "origin/main")
        component = self.home / "VardrMap"
        self.git("-C", str(component), "update-index", "--add", "--cacheinfo",
                 "160000,1111111111111111111111111111111111111111,nested")
        self.git("-C", str(component), "commit", "-qm", "add submodule")
        self.git("-C", str(component), "update-ref", "refs/remotes/origin/main", "HEAD")

        self.invoke(["--include-component-checkouts", "-y"])

        self.assertEqual(lock.read_text(), "independent component state")
        self.assertTrue((gate / ".git" / "logs" / "HEAD").is_file())
        self.assertTrue((component / ".git").is_dir())


class StandaloneGateTests(unittest.TestCase):
    def test_removes_recognized_gate_and_release_document_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "Programs" / "VardrGate"
            directory.mkdir(parents=True)
            binary = directory / "vardrgate.exe"
            binary.write_bytes(b"fixture")
            license_file = directory / "LICENSE"
            license_file.write_bytes(b"original license")
            readme = directory / "README.md"
            readme.write_bytes(b"user notes")
            digest = uninstall.uninstall_files._sha256(license_file)
            metadata = subprocess.CompletedProcess([], 0, b"Go build information\n"
                                                   b"path\tgithub.com/VardrSec/vardrgate/cmd/vardrgate\n")
            with patch.object(os, "environ", {**os.environ, "LOCALAPPDATA": temporary}), \
                 patch.dict("uninstall_files.GATE_RELEASE_DOCS", {"LICENSE": digest}), \
                 patch("uninstall_files.shutil.which", return_value="go.exe"), \
                 patch("uninstall_files.subprocess.run", return_value=metadata) as go:
                plan = uninstall.uninstall_files.inspect_windows_gate()
                self.assertEqual([path for path, _ in plan], [binary, license_file])
                uninstall.uninstall_files.remove_windows_gate(plan)
            self.assertEqual(go.call_args.args[0], ["go.exe", "version", "-m", str(binary)])
            self.assertFalse(binary.exists() or license_file.exists())
            self.assertTrue(readme.exists())
