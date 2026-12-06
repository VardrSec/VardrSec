"""Exercise real Linux launcher files and shell argument forwarding in a disposable home."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import linux_command

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform == "linux", "requires Linux shell and filesystem semantics")
class LinuxCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.home = self.root / "home with spaces"
        self.home.mkdir(mode=0o700)
        self.bin = self.home / ".local/bin"
        self.primary = self.bin / "vardrsec"
        self.runner = self.bin / "vardrrunner"
        self.installation = self.checkout("first user's checkout")
        self.other = self.checkout("second checkout")
        self.env = {**os.environ, "HOME": str(self.home), "PATH": os.pathsep.join(
            (str(self.bin), str(Path(sys.executable).parent), "/usr/bin", "/bin")),
            "VARDR_TEST_INSTALL_EXIT": "0"}
        environment = patch.dict(os.environ, self.env, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

    def checkout(self, name):
        path = self.root / name
        path.mkdir()
        (path / "vardrsec.py").write_text(
            "from pathlib import Path\nimport json, os, sys\n"
            "if sys.argv[1:2] == ['install']:\n"
            "    Path(__file__).with_suffix('.log').write_text(json.dumps(sys.argv[1:]))\n"
            "    sys.exit(int(os.environ['VARDR_TEST_INSTALL_EXIT']))\n"
            "print(json.dumps([str(Path(__file__).parent), *sys.argv[1:]]))\n"
            "sys.exit(7 if 'fail' in sys.argv[1:] else 0)\n")
        for name in ("install.sh", "linux_command.py"):
            shutil.copy2(ROOT / name, path / name)
        return path

    def invoke(self, *argv, code=0):
        result = subprocess.run(argv, cwd=self.root, env=os.environ.copy(), capture_output=True,
                                text=True, timeout=15)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return result

    def test_real_commands_preserve_arguments_and_exit_status(self):
        linux_command.register(self.installation)
        self.assertEqual(linux_command.inspect(self.installation), (self.primary, self.runner))
        values = ["jobs", "run", "--option", "a b", "", 'c" d', "a&b", "a'b", "trailing\\", "$(false)"]
        for command, prefix in (("vardrsec", []), ("vardrrunner", ["--runner-cli"])):
            for args in ([], ["--help"], values, ["fail"]):
                with self.subTest(command=command, args=args):
                    result = self.invoke(command, *args, code=7 if args == ["fail"] else 0)
                    self.assertEqual(json.loads(result.stdout), [str(self.installation), *prefix, *args])

    def test_repeated_registration_and_explicit_switch(self):
        linux_command.register(self.installation)
        original = self.primary.read_bytes()
        linux_command.register(self.installation)
        self.assertEqual(self.primary.read_bytes(), original)
        with self.assertRaisesRegex(ValueError, "belong to"):
            linux_command.register(self.other)
        self.assertEqual(self.primary.read_bytes(), original)
        linux_command.register(self.other, switch_installation=True)
        self.assertEqual(linux_command.inspect(self.installation), ())
        linux_command.remove(self.installation, ())
        for command in ("vardrsec", "vardrrunner"):
            self.assertEqual(json.loads(self.invoke(command, "--help").stdout)[0], str(self.other))
        linux_command.remove(self.other, linux_command.inspect(self.other))
        self.assertFalse(os.path.lexists(self.primary))
        self.assertFalse(os.path.lexists(self.runner))
        self.assertTrue(self.bin.is_dir())

    def test_inspection_never_creates_directories(self):
        self.assertEqual(linux_command.inspect(self.installation), ())
        self.assertFalse(self.bin.exists())

    def test_foreign_commands_are_not_overwritten_or_removed(self):
        self.bin.mkdir(parents=True)
        for path in (self.primary, self.runner):
            with self.subTest(path=path):
                path.write_text("independent command\n")
                with self.assertRaisesRegex(ValueError, "independent command"):
                    linux_command.register(self.installation, switch_installation=True)
                linux_command.remove(self.installation, linux_command.inspect(self.installation))
                self.assertEqual(path.read_text(), "independent command\n")
                path.unlink()
        self.assertFalse(os.path.lexists(self.primary))
        self.assertFalse(os.path.lexists(self.runner))

    def test_existing_native_command_elsewhere_on_path_refuses_registration(self):
        native = self.root / "native"
        native.mkdir()
        executable = native / "vardrrunner"
        executable.write_text("#!/bin/sh\nexit 0\n")
        executable.chmod(0o700)
        with patch.dict(os.environ, {"PATH": os.environ["PATH"] + os.pathsep + str(native)}):
            with self.assertRaisesRegex(ValueError, "independent command"):
                linux_command.register(self.installation)
        self.assertFalse(os.path.lexists(self.primary))
        self.assertEqual(executable.read_text(), "#!/bin/sh\nexit 0\n")

    def test_foreign_runner_replacement_survives_removal(self):
        linux_command.register(self.installation)
        self.runner.unlink()
        self.runner.write_text("foreign")
        linux_command.remove(self.installation, linux_command.inspect(self.installation))
        self.assertFalse(self.primary.exists())
        self.assertEqual(self.runner.read_text(), "foreign")

    def test_changed_registration_is_refused_after_preview(self):
        linux_command.register(self.installation)
        expected = linux_command.inspect(self.installation)
        linux_command.register(self.other, switch_installation=True)
        with self.assertRaisesRegex(ValueError, "changed since"):
            linux_command.remove(self.installation, expected)
        self.assertEqual(linux_command.inspect(self.other), expected)

    def test_symlink_directory_and_modified_binding_are_not_trusted(self):
        outside = self.root / "outside"
        outside.mkdir()
        (self.home / ".local").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "user-owned"):
            linux_command.register(self.installation)
        self.assertEqual(list(outside.iterdir()), [])
        (self.home / ".local").unlink()
        linux_command.register(self.installation)
        self.primary.write_bytes(self.primary.read_bytes() + b"# modified\n")
        self.assertEqual(linux_command.inspect(self.installation), ())
        with self.assertRaisesRegex(ValueError, "independent command"):
            linux_command.register(self.installation, switch_installation=True)

    def test_missing_runner_link_is_repaired(self):
        linux_command.register(self.installation)
        self.runner.unlink()
        linux_command.register(self.installation)
        self.assertEqual(os.readlink(self.runner), "vardrsec")

    def test_install_registers_only_after_success_and_register_only_does_not_install(self):
        script = str(self.installation / "install.sh")
        with patch.dict(os.environ, {"VARDR_TEST_INSTALL_EXIT": "23"}):
            self.invoke("bash", script, "--mapless", code=23)
        self.assertFalse(self.bin.exists())
        self.invoke("bash", script, "--full")
        self.assertEqual(json.loads((self.installation / "vardrsec.log").read_text()), ["install", "--full"])
        self.assertEqual(linux_command.inspect(self.installation), (self.primary, self.runner))
        self.invoke("bash", str(self.other / "install.sh"), "--register-command")
        self.assertFalse((self.other / "vardrsec.log").exists())
        self.assertEqual(linux_command.inspect(self.other), (self.primary, self.runner))
        self.invoke("bash", script, "--register-command", "--mapless", code=2)

    def test_registration_failure_does_not_report_install_failure(self):
        self.bin.mkdir(parents=True)
        self.runner.write_text("independent")
        result = self.invoke("bash", str(self.installation / "install.sh"), "--full", code=1)
        self.assertIn("Installation succeeded", result.stderr)
        self.assertEqual(self.runner.read_text(), "independent")
        self.assertFalse(self.primary.exists())

    def test_missing_path_is_reported_without_modifying_shell_profiles(self):
        with patch.dict(os.environ, {"PATH": os.pathsep.join((str(Path(sys.executable).parent), "/usr/bin", "/bin"))}):
            result = self.invoke("bash", str(self.installation / "install.sh"), "--register-command")
        self.assertIn('export PATH="$HOME/.local/bin:$PATH"', result.stdout)
        self.assertEqual(list(self.home.iterdir()), [self.home / ".local"])


if __name__ == "__main__":
    unittest.main()
