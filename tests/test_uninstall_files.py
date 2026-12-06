import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

import uninstall_files as uninstall


class FileRemovalTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()

    def write(self, name, value="sample"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        return path

    def cache(self):
        path = self.root / ".sources" / "runner"
        path.mkdir(parents=True)

        def git(*args):
            return subprocess.run(["git", "-c", "user.name=Fixture", "-c",
                                   "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                                   "-c", "core.hooksPath=unused-fixture-hooks", *args], cwd=path,
                                  capture_output=True, check=True, text=True).stdout.strip()

        git("init", "-b", "fixture")
        self.write(".sources/runner/source.txt")
        git("add", "source.txt")
        git("commit", "-m", "Synthetic fixture")
        git("checkout", "--detach")
        git("branch", "-D", "fixture")
        self.write("versions.json", json.dumps({"components": {"runner": {"commit": git("rev-parse", "HEAD")}}}))
        return path, git

    def test_cleans_only_installation_files_and_pinned_cache(self):
        path, _ = self.cache()
        self.write(".env", "POSTGRES_PASSWORD=X\nBACKEND_JWT_SECRET=X\nAUTH_SECRET=X\n")
        self.write(".active-images.json")
        self.write("trust/root.crt")
        self.write(".installation-mode.json")
        self.write("restore-receipt.json")
        self.write(".managed-worker.json", json.dumps({"preparation": str(self.root.parent / "preparation.json")}))
        preserved = ["trust/mine.crt", "backups/mine", "artifacts/output", ".env.example", "README.md", ".update-lock"]
        for name in preserved:
            self.write(name)
        plan = uninstall.inspect_files(self.root)
        self.assertTrue(any("preparation.json" in note for note in plan.retained))
        self.assertEqual(plan.caches, (".sources/runner",))
        self.assertIn(".env", plan.files)
        self.assertEqual(plan.files[-1], ".env")
        uninstall.remove_files(self.root, plan)
        self.assertFalse(path.parent.exists())
        self.assertTrue(all(not (self.root / name).exists() for name in plan.files))
        self.assertTrue(all((self.root / name).is_file() for name in preserved))
        second = uninstall.inspect_files(self.root)
        self.assertFalse(second.files or second.caches)
        uninstall.remove_files(self.root, second)

    def test_respects_user_sources_and_rechecks_changes_before_removing(self):
        path, git = self.cache()
        clean = uninstall.inspect_files(self.root)
        self.write(".sources/runner/notes")
        with self.assertRaisesRegex(ValueError, "changed"):
            uninstall.remove_files(self.root, clean)
        self.assertEqual(uninstall.inspect_files(self.root).caches, ())
        (path / "notes").unlink()
        git("branch", "keep-commit")
        plan = uninstall.inspect_files(self.root)
        self.assertEqual(plan.caches, ())
        self.assertTrue(any("runner" in note for note in plan.retained))

    def test_old_pin_is_removed_only_with_its_installation_fetch_record(self):
        path, git = self.cache()
        head = git("rev-parse", "HEAD")
        self.write("versions.json", json.dumps({"components": {"runner": {"commit": "f" * 40}}}))
        self.assertFalse(uninstall.inspect_files(self.root).caches)
        for repo, expected in (("Personal/Runner", ()), ("VardrSec/VardrRunner", (".sources/runner",))):
            (path / ".git" / "FETCH_HEAD").write_text(
                f"{head}\t\t'{head}' of https://github.com/{repo}\n", encoding="ascii")
            self.assertEqual(uninstall.inspect_files(self.root).caches, expected)

    def test_bytecode_created_during_uninstall_is_removed(self):
        self.write("uninstall.py")
        plan = uninstall.inspect_files(self.root)
        bytecode = self.write("__pycache__/uninstall.cpython-312.pyc")
        uninstall.remove_files(self.root, plan)
        self.assertFalse(bytecode.parent.exists())

    def test_foreign_env_and_data_are_preserved(self):
        foreign = self.write(".env", "MY_PROJECT_KEY=X\n")
        self.write(".sources/runner/user-notes")
        self.write("trust/personal.crt")
        plan = uninstall.inspect_files(self.root)
        self.assertFalse(plan.files or plan.caches)
        uninstall.remove_files(self.root, plan)
        self.assertTrue(foreign.exists())
        self.assertTrue((self.root / "trust/personal.crt").exists())
        self.assertTrue((self.root / ".sources/runner/user-notes").exists())

    def test_linked_directories_are_never_traversed(self):
        target = self.write("outside/root.crt")
        link = self.root / "trust"
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(target.parent), str(link))
        else:
            link.symlink_to(target.parent, target_is_directory=True)
        plan = uninstall.inspect_files(self.root)
        self.assertFalse(plan.files)
        uninstall.remove_files(self.root, plan)
        self.assertTrue(target.is_file())
        self.assertTrue(os.path.lexists(link))


class PipxRemovalTests(unittest.TestCase):
    @patch("uninstall_files.shutil.which", return_value="pipx")
    @patch("uninstall_files.subprocess.run")
    def test_inventory_includes_suffixed_gate_and_map(self, run, which):
        run.return_value.stdout = json.dumps({"venvs": {
            "vardrgate-old": {"metadata": {"main_package": {"package": "vardrgate", "suffix": "-old"}}},
            "vardrmap": {"metadata": {"main_package": {"package": "vardrmap"}}},
            "unrelated": {"metadata": {"main_package": {"package": "unrelated"}}},
        }})
        self.assertEqual(uninstall.inspect_pipx_packages(), (("vardrgate-old",), ("vardrmap",)))

    def test_orphan_requires_pipx_path_matching_entrypoint_and_missing_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            venvs = root / "venvs"
            environment = venvs / "vardrrunner"
            path = root / "vardrrunner.exe"
            interpreter = environment / "Scripts" / "python.exe"
            path.write_bytes(b'MZ-fixture#!"' + os.fsencode(interpreter) + b'"\n')
            with zipfile.ZipFile(path, "a") as launcher:
                launcher.writestr("__main__.py", "from vardrrunner.cli import app\n")
            digest = uninstall._orphaned_launcher(path, venvs)
            self.assertTrue(digest)
            self.assertIsNone(uninstall._orphaned_launcher(path, root / "outside"))
            environment.mkdir(parents=True)
            self.assertIsNone(uninstall._orphaned_launcher(path, venvs))
            environment.rmdir()
            with patch("uninstall_files.inspect_pipx_launchers", return_value=((path, digest),)):
                uninstall.remove_pipx_launchers(((path, digest),))
            self.assertFalse(path.exists())

    def test_post_uninstall_launcher_cleanup_stays_with_selected_packages(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            previewed = root / "vardrmap.exe"
            selected = root / "vardrrunner.exe"
            unrelated = root / "vardrgate.exe"
            for path in (previewed, selected, unrelated):
                path.write_bytes(path.name.encode("ascii"))
            candidates = tuple((path, uninstall._sha256(path))
                               for path in (previewed, selected, unrelated))
            with patch("uninstall_files.inspect_pipx_launchers", return_value=candidates):
                uninstall.remove_pipx_launchers((candidates[0],), package_names=("vardrrunner",))
            self.assertFalse(previewed.exists())
            self.assertFalse(selected.exists())
            self.assertTrue(unrelated.is_file())

    @patch("uninstall_files.shutil.which", return_value="pipx")
    @patch("uninstall_files.subprocess.run")
    def test_removes_only_dedicated_runner_package(self, run, which):
        others = {"vardrrunner-tools": {}}
        present = dict(others, vardrrunner={"metadata": {"main_package": {"package": "vardrrunner"},
                                                         "injected_packages": {"mcp": {}}}})
        run.side_effect = [Mock(stdout=json.dumps({"venvs": present})), Mock(),
                           Mock(stdout=json.dumps({"venvs": others}))]
        uninstall.remove_pipx_package(("vardrrunner", "mcp"))
        self.assertEqual([call.args[0] for call in run.call_args_list],
                         [["pipx", "list", "--json"], ["pipx", "uninstall", "vardrrunner"],
                          ["pipx", "list", "--json"]])

    @patch("uninstall_files.shutil.which", return_value="pipx")
    @patch("uninstall_files.subprocess.run")
    def test_absent_unrelated_and_injected_packages(self, run, which):
        run.return_value.stdout = '{"venvs":{}}'
        uninstall.remove_pipx_package(("vardrrunner",))
        self.assertEqual(run.call_count, 1)
        for package, injected in [("other", {}), ("vardrrunner", {"other": {}})]:
            with self.subTest(package=package, injected=injected):
                run.reset_mock()
                run.return_value.stdout = json.dumps({"venvs": {"vardrrunner": {"metadata":
                    {"main_package": {"package": package}, "injected_packages": injected}}}})
                with self.assertRaisesRegex(ValueError, "dedicated|changed"):
                    uninstall.remove_pipx_package(("vardrrunner",))
                self.assertEqual(run.call_count, 1)
