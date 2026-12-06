"""Uninstall identifies the installation's native trust by its exact public bytes."""

import base64
import hashlib
import os
from pathlib import Path
import plistlib
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import ubuntu_trust
import uninstall_trust as trust


class UninstallTrustTests(unittest.TestCase):
    der = b"public distribution certificate"

    def test_legacy_snapshot_only_needs_ubuntu_helper_during_linux_removal(self):
        with patch.dict(sys.modules, {"ubuntu_trust": None}), \
                patch.object(sys, "platform", "win32"), patch.object(trust, "_remove_windows") as remove:
            trust.remove_trust(self.der)
            remove.assert_called_once_with(self.der)
            with self.assertRaisesRegex(ValueError, "Restore the helper"):
                trust._remove_ubuntu(self.der)

    def test_windows_allows_consent_from_a_terminal_and_sends_der_on_stdin(self):
        for interactive in (True, False):
            with self.subTest(interactive=interactive), patch.dict(os.environ, SystemRoot="C:/Windows"), \
                    patch.object(sys.stdin, "isatty", return_value=interactive), \
                    patch.object(trust.subprocess, "run", return_value=Mock(returncode=0)) as run:
                trust._remove_windows(self.der)
                self.assertEqual("-NonInteractive" in run.call_args.args[0], not interactive)
                self.assertEqual(run.call_args.kwargs["input"], base64.b64encode(self.der) + b"\n")

    def test_windows_reports_the_store_that_needs_attention(self):
        for code, message in ((3, "interactive PowerShell"), (4, "elevated terminal"), (1, "verify removal")):
            with self.subTest(code=code), patch.dict(os.environ, SystemRoot="C:/Windows"), \
                    patch.object(trust.subprocess, "run", return_value=Mock(returncode=code)), \
                    self.assertRaisesRegex(ValueError, message):
                trust._remove_windows(self.der)

    def test_windows_read_only_probe_distinguishes_missing_trusted_and_error(self):
        for code, absent in ((0, True), (5, False), (1, None)):
            with self.subTest(code=code), patch.object(sys, "platform", "win32"), \
                    patch.object(trust, "_windows_store", return_value=Mock(returncode=code)) as store:
                if absent is None:
                    with self.assertRaisesRegex(ValueError, "check both"):
                        trust.windows_root_absent(self.der)
                else:
                    self.assertEqual(trust.windows_root_absent(self.der), absent)
                store.assert_called_once_with(self.der, inspect=True)

    @unittest.skipUnless(os.name == "nt", "uses the native PowerShell runtime")
    def test_windows_removes_only_matching_entries_using_in_memory_stores(self):
        # Override every provider command with an in-memory store. This test must
        # never access the real certificate store, even if a production path changes.
        harness = r"""
$ErrorActionPreference = 'Stop'
$rsa = [Security.Cryptography.RSA]::Create(2048)
$req = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=test', $rsa, 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)
$sample = $req.CreateSelfSigned([DateTimeOffset]::Now, [DateTimeOffset]::Now.AddDays(1))
$entries = @{}
$machine = "Cert:\LocalMachine\Root\$($sample.Thumbprint)"
$user = "Cert:\CurrentUser\Root\$($sample.Thumbprint)"
$entries[$machine] = $sample
$entries[$user] = $sample
$entries['unrelated'] = $sample
function Test-Path($LiteralPath) { $entries.ContainsKey($LiteralPath) }
function Get-Item($LiteralPath) { $entries[$LiteralPath] }
function Remove-Item($LiteralPath) {
    if ($LiteralPath -eq $user -and [Environment]::GetCommandLineArgs() -contains '-NonInteractive') {
        throw 'The operation is on user root store and UI is not allowed.'
    }
    $entries.Remove($LiteralPath)
}
function Supply-Der { [Console]::SetIn([IO.StringReader]::new([Convert]::ToBase64String($sample.RawData))) }
"""
        check = r"""
Supply-Der
Remove-TestRoots
Supply-Der
Remove-TestRoots
if ($entries.Count -ne 1 -or !$entries.ContainsKey('unrelated')) { throw 'wrong roots removed' }
$entries[$user] = [pscustomobject]@{RawData=[byte[]](1,2,3)}
Supply-Der
try { Remove-TestRoots; throw 'collision was accepted' }
catch { if ($_.Exception.Message -notlike '*different certificate*') { throw } }
if (!$entries.ContainsKey($user)) { throw 'unrelated certificate removed' }
exit 0
"""
        script = harness + "\nfunction Remove-TestRoots {\n" + trust._WINDOWS_REMOVE + "\n}\n" + check
        with patch.object(trust, "_WINDOWS_REMOVE", script), patch.object(sys.stdin, "isatty", return_value=True):
            trust._remove_windows(self.der)

    def test_ubuntu_unlinks_only_matching_sources_and_refreshes_bundle(self):
        for legacy_der in (self.der, b"another installation"):
            with self.subTest(legacy_der=legacy_der), tempfile.TemporaryDirectory() as temp:
                directory = Path(temp)
                named = directory / f"vardrsec-{hashlib.sha256(self.der).hexdigest()}.crt"
                legacy = directory / "vardrsec-local.crt"
                legacy.write_text(ssl.DER_cert_to_PEM_cert(legacy_der), encoding="ascii")
                with patch.object(ubuntu_trust, "CA_DIRECTORY", directory), \
                        patch.object(ubuntu_trust, "_check_directory"), \
                        patch.object(ubuntu_trust, "_has_source", return_value=True), \
                        patch.object(ubuntu_trust, "_system_trusts", return_value=False), \
                        patch.object(ubuntu_trust, "_sudo") as sudo:
                    trust._remove_ubuntu(self.der)
                expected = [call("/usr/bin/unlink", "--", str(named))]
                if legacy_der == self.der:
                    expected.append(call("/usr/bin/unlink", "--", str(legacy)))
                self.assertEqual(sudo.call_args_list,
                                 expected + [call("/usr/sbin/update-ca-certificates", "--fresh")])

    def test_ubuntu_retry_refreshes_stale_bundle_and_reports_persisting_manual_trust(self):
        with tempfile.TemporaryDirectory() as temp, \
                patch.object(ubuntu_trust, "CA_DIRECTORY", Path(temp)), \
                patch.object(ubuntu_trust, "_check_directory"), \
                patch.object(ubuntu_trust, "_system_trusts", return_value=True), \
                patch.object(ubuntu_trust, "_sudo") as sudo, \
                self.assertRaisesRegex(ValueError, "another source"):
            trust._remove_ubuntu(self.der)
        sudo.assert_called_once_with("/usr/sbin/update-ca-certificates", "--fresh")

    def test_macos_removes_admin_trust_and_system_anchor_then_verifies(self):
        digest = hashlib.sha256(self.der).hexdigest().upper()
        with patch.object(trust, "_mac_has_settings", side_effect=[True, False]), \
                patch.object(trust, "_mac_has_anchor", side_effect=[True, False]), \
                patch.object(trust.subprocess, "run") as run:
            trust._remove_macos(self.der)
        first, second = run.call_args_list
        self.assertEqual(first.args[0][:-1], ["/usr/bin/sudo", "--", trust._SECURITY, "remove-trusted-cert", "-d"])
        self.assertEqual(second.args[0], ["/usr/bin/sudo", "--", trust._SECURITY, "delete-certificate",
                                          "-Z", digest, trust._KEYCHAIN])

    def test_macos_matches_native_admin_trust_id_and_exact_keychain_sha256(self):
        thumbprint = hashlib.sha1(self.der, usedforsecurity=False).hexdigest()
        digest = hashlib.sha256(self.der).hexdigest().upper()
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / "trust.plist").write_bytes(plistlib.dumps({"trustList": {thumbprint: {}}}))
            with patch.object(trust.subprocess, "run",
                              return_value=subprocess.CompletedProcess([], 0, f"SHA-256 hash: {digest}\n", "")):
                self.assertTrue(trust._mac_has_anchor(digest))
                self.assertFalse(trust._mac_has_anchor(digest[:-1]))
                self.assertTrue(trust._mac_has_settings(self.der, directory))
                self.assertFalse(trust._mac_has_settings(b"unrelated", directory))

    def test_macos_reports_incomplete_removal(self):
        with patch.object(trust, "_mac_has_settings", side_effect=[False, True]), \
                patch.object(trust, "_mac_has_anchor", return_value=False), \
                self.assertRaisesRegex(ValueError, "remain in macOS"):
            trust._remove_macos(self.der)
