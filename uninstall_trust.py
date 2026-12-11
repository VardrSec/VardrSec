"""Remove the host trust established for a verified distribution public CA."""

import base64
import hashlib
import os
from pathlib import Path
import plistlib
import ssl
import stat
import subprocess
import sys
import tempfile

_WINDOWS_REMOVE = r"""
$ErrorActionPreference = 'Stop'
$public = [Console]::ReadLine()
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($public))
try {
    # CurrentUser can inherit a LocalMachine certificate. Check the machine store first.
    foreach ($location in 'LocalMachine', 'CurrentUser') {
        $path = "Cert:\$location\Root\$($cert.Thumbprint)"
        if (!(Test-Path -LiteralPath $path)) { continue }
        $entry = Get-Item -LiteralPath $path
        if ([Convert]::ToBase64String($entry.RawData) -cne $public) {
            throw "A different certificate has the same thumbprint in $location."
        }
        try {
            Remove-Item -LiteralPath $path -ErrorAction Stop
            if (Test-Path -LiteralPath $path) { throw "The certificate is still in $location." }
        } catch {
            [Console]::Error.WriteLine($_.Exception.Message)
            if ($location -eq 'CurrentUser') { exit 3 }
            exit 4
        }
    }
} finally { $cert.Dispose() }
"""

_WINDOWS_INSPECT = r"""
$ErrorActionPreference = 'Stop'
$public = [Console]::ReadLine()
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($public))
try {
    foreach ($location in 'LocalMachine', 'CurrentUser') {
        $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', $location)
        try {
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
            $entries = $store.Certificates.Find('FindByThumbprint', $cert.Thumbprint, $false)
            foreach ($entry in $entries) {
                if ([Convert]::ToBase64String($entry.RawData) -cne $public) {
                    throw "A different certificate has the same thumbprint in $location."
                }
                exit 5
            }
        } finally { $store.Close() }
    }
} finally { $cert.Dispose() }
"""


def _windows_store(der, *, inspect=False):
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    # EncodedCommand preserves embedded PowerShell quotes on the Win32 command line.
    command = _WINDOWS_INSPECT if inspect else _WINDOWS_REMOVE
    script = base64.b64encode(command.encode("utf-16le")).decode("ascii")
    # The Cert: provider refuses CurrentUser Root removal if its host forbids UI.
    flags = [] if not inspect and sys.stdin.isatty() else ["-NonInteractive"]
    return subprocess.run(
        [str(powershell), "-NoLogo", "-NoProfile", *flags, "-EncodedCommand", script],
        input=base64.b64encode(der) + b"\n",
        timeout=15 if inspect else None,
    )


def windows_root_absent(der):
    """Allow local export cleanup only after a successful read of both Windows stores."""
    if sys.platform != "win32":
        return False
    result = _windows_store(der, inspect=True)
    if result.returncode == 5:
        return False
    if result.returncode:
        raise ValueError("Could not check both Windows Root certificate stores.")
    return True


def _remove_windows(der):
    result = _windows_store(der)
    if result.returncode == 3:
        raise ValueError("Could not confirm removal of the current-user root certificate. "
                         "Retry vardrsec uninstall --remove-ca-trust in a local interactive PowerShell window "
                         "and approve the Windows certificate prompt.")
    if result.returncode == 4:
        raise ValueError("Could not remove the machine-wide root certificate. "
                         "Retry from an elevated terminal under the same account.")
    if result.returncode:
        raise ValueError("Could not verify removal of the exact Windows root certificate.")


def _remove_ubuntu(der):
    # Older restored snapshots may omit the optional host enrollment modules.
    try:
        import ubuntu_trust
    except ModuleNotFoundError as error:
        if error.name != "ubuntu_trust":
            raise
        raise ValueError("This restored installation lacks ubuntu_trust.py. Restore the helper "
                         "from the matching distribution version and retry certificate removal.") from None
    ubuntu_trust._check_directory()
    fingerprint = hashlib.sha256(der).hexdigest()
    named = ubuntu_trust.CA_DIRECTORY / f"vardrsec-{fingerprint}.crt"
    legacy = ubuntu_trust.CA_DIRECTORY / "vardrsec-local.crt"
    sources = [named]
    # The documented manual filename may belong to another installation.
    try:
        info = legacy.lstat()
        if stat.S_ISREG(info.st_mode) and info.st_size <= 65536:
            if ssl.PEM_cert_to_DER_cert(legacy.read_text(encoding="ascii")) == der:
                sources.append(legacy)
    except FileNotFoundError:
        pass
    sources = [path for path in sources if ubuntu_trust._has_source(path, der)]
    for path in sources:
        ubuntu_trust._sudo("/usr/bin/unlink", "--", str(path))
    # Also recover from an interrupted update after the source was unlinked.
    if sources or ubuntu_trust._system_trusts(der):
        ubuntu_trust._sudo("/usr/sbin/update-ca-certificates", "--fresh")
        if ubuntu_trust._system_trusts(der):
            raise ValueError("The CA still has another source in the Ubuntu system trust store.")


_SECURITY = "/usr/bin/security"
_KEYCHAIN = "/Library/Keychains/System.keychain"


def _mac_has_anchor(digest):
    result = subprocess.run([_SECURITY, "find-certificate", "-a", "-Z", _KEYCHAIN],
                            capture_output=True, text=True)
    if result.returncode == 44:  # errSecItemNotFound, empty keychain
        return False
    result.check_returncode()
    return f"SHA-256 hash: {digest}" in result.stdout.splitlines()


def _mac_has_settings(der, directory):
    # macOS keys the admin trust settings plist by the native SHA-1 identifier.
    thumbprint = hashlib.sha1(der, usedforsecurity=False).hexdigest().upper()
    output = directory / "trust.plist"
    result = subprocess.run([_SECURITY, "trust-settings-export", "-d", str(output)],
                            capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"})
    if result.returncode and "No Trust Settings were found" in result.stderr:
        return False
    result.check_returncode()
    records = plistlib.loads(output.read_bytes())["trustList"]
    return any(key.upper() == thumbprint for key in records)


def _remove_macos(der):
    digest = hashlib.sha256(der).hexdigest().upper()
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        if _mac_has_settings(der, directory):
            public = directory / "root.crt"
            public.write_text(ssl.DER_cert_to_PEM_cert(der), encoding="ascii")
            subprocess.run(["/usr/bin/sudo", "--", _SECURITY, "remove-trusted-cert", "-d",
                            str(public)], check=True, timeout=120)
        if _mac_has_anchor(digest):
            subprocess.run(["/usr/bin/sudo", "--", _SECURITY, "delete-certificate", "-Z",
                            digest, _KEYCHAIN], check=True, timeout=120)
        if _mac_has_anchor(digest) or _mac_has_settings(der, directory):
            raise ValueError("The certificate or its administrator trust settings remain in macOS.")


def remove_trust(der: bytes) -> None:
    """Remove only this CA. Caller verifies DER against the installation before teardown."""
    if sys.platform == "win32":
        _remove_windows(der)
    elif sys.platform == "darwin":
        _remove_macos(der)
    elif sys.platform.startswith("linux"):
        _remove_ubuntu(der)
    else:
        raise ValueError("Certificate removal is unavailable on this platform.")
