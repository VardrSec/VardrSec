"""Exercise the installer entry point with a harmless install and an isolated module directory."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "nt", "requires Windows PowerShell")
class PowerShellInstallerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "installer with spaces"
        self.root.mkdir()
        self.modules = self.root.parent / "modules"
        self.modules.mkdir()
        self.env = {**os.environ, "VARDR_TEST_MODULE_ROOT": str(self.modules), "VARDR_TEST_INSTALL_EXIT": "0"}
        self.shell = str(Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe")
        shutil.copyfile(ROOT / "install.ps1", self.root / "install.ps1")
        shutil.copyfile(ROOT / "powershell_command.ps1", self.root / "module-helper.ps1")
        # Point only the registration destination at this test's user module directory.
        (self.root / "powershell_command.ps1").write_text(
            "param($Action, $Installation, $Python, [switch]$SwitchInstallation)\n"
            "& (Join-Path $PSScriptRoot 'module-helper.ps1') @PSBoundParameters -ModuleRoot $env:VARDR_TEST_MODULE_ROOT\n")
        (self.root / "vardrsec.py").write_text(
            "from pathlib import Path\nimport json, os, sys\n"
            "if sys.argv[1:2] == ['install']:\n"
            "    Path(__file__).with_suffix('.log').write_text(json.dumps(sys.argv[1:]))\n"
            "    sys.exit(int(os.environ['VARDR_TEST_INSTALL_EXIT']))\n"
            "print('forwarded ' + repr(sys.argv[1:]))\n")

    def ps(self, *args):
        # Keep the user's installed vardrsec command out of this disposable checkout.
        setup = "$env:PSModulePath = $env:VARDR_TEST_MODULE_ROOT + ';' + (Join-Path $PSHOME 'Modules'); "
        if args[0] == "-File":
            command = "& " + " ".join("'" + v.replace("'", "''") + "'" for v in args[1:]) + "; exit $LASTEXITCODE"
        else:
            command = args[1]
        return subprocess.run([self.shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", setup + command],
                              cwd=self.root.parent, env=self.env, capture_output=True, text=True, timeout=30)

    def test_install_then_use_the_command_in_a_new_shell_from_another_directory(self):
        result = self.ps("-File", str(self.root / "install.ps1"), "--full")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--full", (self.root / "vardrsec.log").read_text())
        for invocation, expected in (("vardrsec --help", "--help"), ("vardrsec uninstall --dry-run", "--dry-run"),
                                     ("vardrsec export-ca", "export-ca"),
                                     ("vardrrunner --help", "--runner-cli")):
            with self.subTest(invocation=invocation):
                result = self.ps("-Command", invocation)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"'{expected}'", result.stdout)

    def test_failed_install_does_not_register_and_registration_only_never_reinstalls(self):
        installer = str(self.root / "install.ps1")
        self.env["VARDR_TEST_INSTALL_EXIT"] = "23"
        self.assertEqual(self.ps("-File", installer, "--mapless").returncode, 23)
        self.assertFalse(any(self.modules.iterdir()))
        (self.root / "vardrsec.log").unlink()
        result = self.ps("-File", installer, "--register-command")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "vardrsec.log").exists())
        self.assertIn("--help", self.ps("-Command", "vardrsec --help").stdout)

    def test_real_cli_help_and_uninstall_in_an_empty_checkout(self):
        for source in ROOT.glob("*.py"):
            shutil.copyfile(source, self.root / source.name)
        with (self.root / "uninstall_files.py").open("a") as fixture:
            fixture.write("\ndef inspect_pipx_packages(): return ()\ndef runner_profile(): return None\n"
                          "def inspect_pipx_launchers(): return ()\n"
                          "def inspect_windows_gate(): return ()\n")
        installer = self.ps("-File", str(self.root / "install.ps1"), "--register-command")
        self.assertEqual(installer.returncode, 0, installer.stderr)
        for invocation in ("vardrsec --help", "vardrsec install --help", "vardrsec doctor --help",
                           "vardrsec runner --help", "vardrsec uninstall --help"):
            with self.subTest(invocation=invocation):
                result = self.ps("-Command", invocation + "; exit $LASTEXITCODE")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("usage: vardrsec", result.stdout)
                self.assertNotIn("vardrsec.py", result.stdout)
        preview = self.ps("-Command", "vardrsec uninstall --dry-run; exit $LASTEXITCODE")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertIn("PowerShell command for this checkout", preview.stdout)
        removed = self.ps("-Command", "vardrsec uninstall --yes; exit $LASTEXITCODE")
        self.assertEqual(removed.returncode, 0, removed.stderr)
        self.assertIn("VardrSec uninstalled", removed.stdout)
        self.assertFalse(any(self.modules.iterdir()))
