"""Offer explicit per-user trust for the verified public root of a Windows installation."""

import base64
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import subprocess


# Send the action and public DER through stdin. The PowerShell command is fixed.
_STORE = r"""
$ErrorActionPreference = 'Stop'
$enroll = [Console]::ReadLine() -ceq 'enroll'
$public = [Console]::ReadLine()
$der = [Convert]::FromBase64String($public)
if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($der) -ne 'Cert') {
    throw 'Expected a single public certificate.'
}
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
$store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'CurrentUser')
try {
    if ([Convert]::ToBase64String($cert.RawData) -cne $public) {
        throw 'Certificate encoding differs from the verified public certificate.'
    }
    $constraints = $cert.Extensions['2.5.29.19']
    if (!$constraints -or !([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new(
            $constraints, $constraints.Critical)).CertificateAuthority) {
        throw 'Expected a certificate authority.'
    }
    $flags = [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
    if ($enroll) { $flags = $flags -bor [Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite }
    $store.Open($flags)
    $found = $store.Certificates.Find('FindByThumbprint', $cert.Thumbprint, $false)
    foreach ($existing in $found) {
        if ([Convert]::ToBase64String($existing.RawData) -ceq $public) { exit 0 }
    }
    if ($found.Count) { throw 'A different certificate has the same store thumbprint.' }
    if (!$enroll) { exit 3 }
    try {
        $store.Add($cert)
    } catch {
        # ERROR_CANCELLED from the Windows root-store consent prompt.
        if ($_.Exception.GetBaseException().HResult -eq -2147023673) { exit 3 }
        throw
    }
} finally {
    $store.Close()
    $cert.Dispose()
}
"""


def _current_user_root(der, *, enroll):
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    action = b"enroll" if enroll else b"lookup"
    result = subprocess.run(
        [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _STORE],
        input=action + b"\n" + base64.b64encode(der) + b"\n",
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    if result.returncode == 3:
        return False
    if result.returncode:
        raise OSError("Windows could not verify or enroll the certificate in the current user's Root store.")
    return True


def _confirm(fingerprint, thumbprint):
    box = ctypes.WinDLL("user32", use_last_error=True).MessageBoxW
    box.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
    box.restype = ctypes.c_int
    message = (
        "VardrSec uses HTTPS to protect your local browser connection. Setup verified "
        "this installation's unique certificate authority against its running proxy. "
        "The private key stays in the local proxy.\n\n"
        "Windows will display a root certificate security warning. New installations "
        "use VardrSec Local Root CA; existing installations may retain the Caddy Local "
        "Authority name. Compare the Windows thumbprint below before approving.\n\n"
        "Applications using your Windows account's trust store will trust certificates "
        "issued by this authority, including for other sites. You can decline and "
        "configure trust later. Uninstall can remove the verified installation CA.\n\n"
        f"SHA-256 fingerprint:\n{fingerprint}\n\n"
        f"Windows SHA-1 thumbprint (identifier only):\n{thumbprint}\n\n"
        "Trust this local certificate authority and continue setup?"
    )
    # MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND
    answer = box(None, message, "VardrSec - Secure local access", 0x4 | 0x30 | 0x100 | 0x10000)
    if answer == 0:
        raise ctypes.WinError(ctypes.get_last_error())
    return answer == 6  # IDYES


def offer_trust(der: bytes) -> bool:
    """Return whether the verified root is trusted after an interactive offer."""
    thumbprint = hashlib.sha1(der, usedforsecurity=False).hexdigest().upper()
    if not _current_user_root(der, enroll=False):
        fingerprint = hashlib.sha256(der).digest().hex(":").upper()
        if not _confirm(fingerprint, thumbprint) or not _current_user_root(der, enroll=True):
            return False
    print(f"Current-user Root certificate thumbprint for removal: {thumbprint}")
    return True
