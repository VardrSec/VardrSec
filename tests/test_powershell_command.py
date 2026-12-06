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

    def test_runner_command_forwards_arguments_and_exit_code(self):
        for shell in self.shells:
            with self.subTest(shell=shell):
                self.run_ps(shell, "& $env:TEST_HELPER -Action Register -Python $env:TEST_PYTHON @binding")
                output = self.run_ps(shell, r"""
vardrrunner
vardrrunner --help
vardrrunner -help
$values = @('jobs', 'run', '--flag', 'a b', '', 'c" d', 'C:\path with space\', 'a&b')
vardrrunner @values
vardrrunner fail
$global:LASTEXITCODE
""")
                self.assertEqual([json.loads(item) for item in output[:-1]], [
                    ["--runner-cli"], ["--runner-cli", "--help"], ["--runner-cli", "--help"],
                    ["--runner-cli", "jobs", "run", "--flag", "a b", "", 'c" d',
                     "C:\\path with space\\", "a&b"],
                    ["--runner-cli", "fail"],
                ])
                self.assertEqual(output[-1], "7")
                self.run_ps(shell, "& $env:TEST_HELPER -Action Remove @binding")
                self.assertFalse(self.module_file.exists())

    def test_legacy_owned_module_upgrades_and_foreign_runner_is_preserved(self):
        # Reconstruct the exact recognized v1 template; migration must not
        # overwrite a foreign module or depend on uninstalling the platform.
        source = HELPER.read_text(encoding="utf-8")
        legacy = source.split("$legacyTemplate = @'\n", 1)[1].split("\n'@", 1)[0]
        self.module_file.parent.mkdir(parents=True, exist_ok=True)
        prefix = "# VardrSec distribution command v1 "
        original = (prefix + json.dumps({"installation": str(self.installation),
                                        "python": sys.executable}) + "\n" + legacy).encode("utf-8-sig")
        self.module_file.write_bytes(original)
        shell = self.shells[0]
        self.run_ps(shell, """
function global:vardrrunner { 'independent runner' }
& $env:TEST_HELPER -Action Register -Python $env:TEST_PYTHON @binding
""", succeeds=False)
        self.assertEqual(self.module_file.read_bytes(), original)
        output = self.run_ps(shell, """
& $env:TEST_HELPER -Action Inspect @binding
& $env:TEST_HELPER -Action Register -Python $env:TEST_PYTHON @binding
vardrrunner --help
& $env:TEST_HELPER -Action Remove @binding
""")
        self.assertEqual(output, ["registered", '["--runner-cli", "--help"]'])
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
vardrrunner --help
$binding.Installation = $env:TEST_INSTALL
& $env:TEST_HELPER -Action Remove @binding
vardrsec --help
vardrrunner --help
$binding.Installation = Join-Path (Split-Path $env:TEST_INSTALL) 'other'
& $env:TEST_HELPER -Action Remove @binding
try { vardrrunner --help; throw 'Runner command unexpectedly ran.' } catch {
    if ($_.Exception.Message -notmatch 'unregistered') { throw }
}
try { vardrsec --help; throw 'Command unexpectedly ran.' } catch {
    if ($_.Exception.Message -notmatch 'unregistered') { throw }
}
exit 0
""")
        self.assertEqual(output, ['["--help"]', "second checkout", "second checkout",
                                  "second checkout", "second checkout"])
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

    def missing_documents_helper(self, configured, profile=None):
        # Simulate the known-folder API results without modifying the registry
        # or the real user's Documents folder.
        helper = self.installation.parent / "missing-documents.ps1"
        source = HELPER.read_text(encoding="utf-8")
        for expression, value in (
            ("[Environment]::GetFolderPath('MyDocuments')", ""),
            ("[Environment]::GetFolderPath('MyDocuments', 'DoNotVerify')", configured),
            ("[Environment]::GetFolderPath('UserProfile', 'DoNotVerify')", str(profile or self.installation.parent)),
        ):
            self.assertIn(expression, source)
            source = source.replace(expression, "'" + value.replace("'", "''") + "'")
        helper.write_text(source, encoding="utf-8")
        return "'" + str(helper).replace("'", "''") + "'"

    def test_missing_documents_does_not_block_inspect_or_remove(self):
        configured = self.installation.parent / "missing documents"
        for location in ("", str(configured)):
            script = self.missing_documents_helper(location)
            for shell in self.shells:
                with self.subTest(shell=shell, location=location):
                    output = self.run_ps(shell, f"""
& {script} -Action Inspect -Installation $env:TEST_INSTALL
& {script} -Action Remove -Installation $env:TEST_INSTALL
& {script} -Action Inspect -Installation $env:TEST_INSTALL
""")
                    self.assertEqual(output, ["absent", "absent"])
                    self.assertFalse(configured.exists())
                    self.run_ps(shell, f"""
& {script} -Action Register -Installation $env:TEST_INSTALL -Python $env:TEST_PYTHON
""", succeeds=False)

    def test_missing_documents_recovers_owned_modules_only(self):
        profile = self.installation.parent
        documents = profile / "redirected documents"
        configured = documents / "WindowsPowerShell" / "Modules"
        fallback = profile / "old documents" / "PowerShell" / "Modules"
        unrelated = profile / "unrelated modules"
        other = profile / "other checkout"
        other.mkdir()
        script = self.missing_documents_helper(str(documents))
        for shell in self.shells:
            with self.subTest(shell=shell):
                self.run_ps(shell, "& $env:TEST_HELPER -Action Register -Python $env:TEST_PYTHON @binding")
                for root in (configured, fallback, unrelated):
                    destination = root / "VardrSec" / "VardrSec.psm1"
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(self.module_file, destination)
                foreign = documents / "PowerShell" / "Modules" / "VardrSec" / "VardrSec.psm1"
                foreign.parent.mkdir(parents=True, exist_ok=True)
                header, template = self.module_file.read_bytes().split(b"\n", 1)
                prefix = "# VardrSec distribution command v2 "
                metadata = json.loads(header.decode("utf-8-sig")[len(prefix):])
                metadata["installation"] = str(other)
                original = (prefix + json.dumps(metadata) + "\n").encode("utf-8") + template
                foreign.write_bytes(original)
                quoted = "'" + str(fallback).replace("'", "''") + "'"
                ignored = "'" + str(unrelated).replace("'", "''") + "'"
                output = self.run_ps(shell, f"""
$env:PSModulePath += ';' + {quoted} + ';' + {ignored}
& {script} -Action Inspect -Installation $env:TEST_INSTALL
& {script} -Action Remove -Installation $env:TEST_INSTALL
& {script} -Action Inspect -Installation $env:TEST_INSTALL
""")
                self.assertEqual(output, ["registered", "absent"])
                for root in (configured, fallback):
                    self.assertFalse((root / "VardrSec" / "VardrSec.psm1").exists())
                self.assertEqual(foreign.read_bytes(), original)
                self.assertEqual((unrelated / "VardrSec" / "VardrSec.psm1").read_bytes(),
                                 self.module_file.read_bytes())

    def test_missing_documents_keeps_modules_reached_through_profile_junction(self):
        shell = self.shells[0]
        self.run_ps(shell, "& $env:TEST_HELPER -Action Register -Python $env:TEST_PYTHON @binding")
        profile = self.installation.parent / "profile"
        profile.mkdir()
        script = self.missing_documents_helper("", profile=profile)
        quoted = "'" + str(profile).replace("'", "''") + "'"
        outside = self.installation.parent / "shared documents"
        module = outside / "PowerShell" / "Modules" / "VardrSec" / "VardrSec.psm1"
        module.parent.mkdir(parents=True)
        shutil.copyfile(self.module_file, module)
        output = self.run_ps(shell, f"""
$profile = {quoted}
$shared = Join-Path (Split-Path $profile) 'shared documents'
$junction = Join-Path $profile 'old documents'
New-Item -ItemType Junction -Path $junction -Target $shared | Out-Null
$env:PSModulePath += ';' + (Join-Path $junction 'PowerShell/Modules')
& {script} -Action Inspect -Installation $env:TEST_INSTALL
& {script} -Action Remove -Installation $env:TEST_INSTALL
""")
        self.assertEqual(output, ["absent"])
        self.assertEqual(module.read_bytes(), self.module_file.read_bytes())
