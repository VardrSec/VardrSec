"""Exercise discovery and cleanup in disposable PowerShell module roots."""
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


HELPER = Path(__file__).resolve().parents[1] / "powershell_command.ps1"


@unittest.skipUnless(os.name == "nt", "uses Windows PowerShell module discovery")
class PowerShellCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.installation = root / "user's installation"
        self.installation.mkdir()
        (self.installation / "vardrsec.py").write_text(
            "import json, sys\nprint(json.dumps(sys.argv[1:]))\nsys.exit(7 if 'fail' in sys.argv else 0)\n"
        )
        self.modules = root / "user modules"
        self.module_file = self.modules / "VardrSec" / "VardrSec.psm1"
        self.shells = [shell for shell in ("powershell.exe", "pwsh.exe") if shutil.which(shell)]
        self.assertIn("powershell.exe", self.shells)

    def run_ps(self, shell, body, *, succeeds=True):
        script = """
$ErrorActionPreference = 'Stop'
$env:PSModulePath = $env:TEST_MODULES + ';' + (Join-Path $PSHOME 'Modules')
$binding = @{Installation=$env:TEST_INSTALL; ModuleRoot=$env:TEST_MODULES}
""" + body
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        result = subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-OutputFormat", "Text",
             "-EncodedCommand", encoded], text=True, capture_output=True, timeout=30,
            env={**os.environ, "TEST_MODULES": str(self.modules), "TEST_INSTALL": str(self.installation),
                 "TEST_PYTHON": sys.executable, "TEST_HELPER": str(HELPER)},
        )
        self.assertEqual(result.returncode == 0, succeeds, result.stdout + result.stderr)
        return result.stdout.strip().splitlines()

    def test_bare_command_in_existing_and_new_sessions(self):
        for shell in self.shells:
            with self.subTest(shell=shell):
                output = self.run_ps(shell, """
if (Get-Command vardrsec -ErrorAction SilentlyContinue) { throw 'Unexpected preexisting command.' }
& $env:TEST_HELPER -Action Register -Python $env:TEST_PYTHON @binding
& $env:TEST_HELPER -Action Register -Python $env:TEST_PYTHON @binding
vardrsec --help
& $env:TEST_HELPER -Action Inspect @binding
""")
                self.assertEqual(output, ['["--help"]', "registered"])
                output = self.run_ps(shell, r"""
vardrsec -help
vardrsec -h
$values = @('runner', '--', 'a b', '', 'c" d', 'C:\path with space\', 'a&b', '--flag')
vardrsec @values
vardrsec --installation 'C:\example folder\'
vardrsec --installation 'C:\user''s folder\'
vardrsec fail
$global:LASTEXITCODE
""")
                self.assertEqual([json.loads(item) for item in output[:-1]], [
                    ["--help"], ["-h"], ["runner", "--", "a b", "", 'c" d', "C:\\path with space\\",
                                         "a&b", "--flag"], ["--installation", "C:\\example folder\\"],
                    ["--installation", "C:\\user's folder\\"], ["fail"],
                ])
                self.assertEqual(output[-1], "7")
                other = self.installation.parent / "other"
                other.mkdir(exist_ok=True)
                (other / "vardrsec.py").touch()
                self.run_ps(shell, """
$binding.Installation = Join-Path (Split-Path $env:TEST_INSTALL) 'other'
& $env:TEST_HELPER -Action Register -Python $env:TEST_PYTHON @binding
""", succeeds=False)
                output = self.run_ps(shell, """
$binding.Installation = Join-Path (Split-Path $env:TEST_INSTALL) 'other'
& $env:TEST_HELPER -Action Remove @binding
& $env:TEST_HELPER -Action Inspect @binding
$binding.Installation = $env:TEST_INSTALL
& $env:TEST_HELPER -Action Inspect @binding
& $env:TEST_HELPER -Action Remove @binding
& $env:TEST_HELPER -Action Inspect @binding
""")
                self.assertEqual(output, ["absent", "registered", "absent"])
                self.assertFalse(self.module_file.exists())

    def test_explicit_owner_switch_refreshes_loaded_command_and_protects_other_checkout(self):
        shell = self.shells[0]
        other = self.installation.parent / "other"
        other.mkdir()
        (other / "vardrsec.py").write_text("print('second checkout')\n")
        self.run_ps(shell, "& $env:TEST_HELPER -Action Register -Python $env:TEST_PYTHON @binding")
        output = self.run_ps(shell, """
vardrsec --help
$binding.Installation = Join-Path (Split-Path $env:TEST_INSTALL) 'other'
& $env:TEST_HELPER -Action Register -SwitchInstallation -Python $env:TEST_PYTHON @binding
vardrsec --help
$binding.Installation = $env:TEST_INSTALL
& $env:TEST_HELPER -Action Remove @binding
vardrsec --help
$binding.Installation = Join-Path (Split-Path $env:TEST_INSTALL) 'other'
& $env:TEST_HELPER -Action Remove @binding
try { vardrsec --help; throw 'Command unexpectedly ran.' } catch {
    if ($_.Exception.Message -notmatch 'unregistered') { throw }
}
exit 0
""")
        self.assertEqual(output, ['["--help"]', "second checkout", "second checkout"])
        self.assertFalse(self.module_file.exists())

    def test_preserves_foreign_modules_and_commands(self):
        shell = self.shells[0]
        self.run_ps(shell, """
function global:vardrsec { 'other tool' }
& $env:TEST_HELPER -Action Register -Python $env:TEST_PYTHON @binding
""", succeeds=False)
        self.assertFalse(self.module_file.exists())
        self.module_file.parent.mkdir(parents=True)
        original = "function vardrsec { 'foreign module' }"
        self.module_file.write_text(original)
        self.run_ps(shell, "& $env:TEST_HELPER -Action Register -Python $env:TEST_PYTHON @binding", succeeds=False)
        self.run_ps(shell, "& $env:TEST_HELPER -Action Remove @binding")
        self.assertEqual(self.module_file.read_text(), original)
