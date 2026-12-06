"""Use the current host user's native secret store for Runner connection records.

This module never writes a credential to a checkout, environment variable or
command argument. The connection layer owns installation binding and publishes
a fresh record reference only after validation and readback. Providers deliberately
refuse an existing reference so a failed rotation cannot replace the active key.
Native Windows and desktop Secret Service acceptance is separate from unit tests.
"""

import ctypes
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


MAX_SECRET_BYTES = 2560  # Windows CRED_MAX_CREDENTIAL_BLOB_SIZE.
PREFIX = "VardrSec/runner/"


class StoreError(ValueError):
    """A safe, public error which never contains provider output or a secret."""


class StoreUnavailable(StoreError):
    """The native store cannot currently provide the requested credential."""


def _reference(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{32}", value) is None:
        raise StoreError("Invalid Runner credential reference.")
    return PREFIX + value


def _payload(value):
    if not isinstance(value, str) or not value or any(c in value for c in "\0\r\n"):
        raise StoreError("Invalid Runner credential record.")
    try:
        encoded = value.encode("utf-8")
    except UnicodeError:
        raise StoreError("Invalid Runner credential record.") from None
    if len(encoded) > MAX_SECRET_BYTES:
        raise StoreError("Runner credential record exceeds the native store limit.")
    return encoded


class _FileTime(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]


class _Credential(ctypes.Structure):
    _fields_ = [
        ("Flags", ctypes.c_uint32), ("Type", ctypes.c_uint32),
        ("TargetName", ctypes.c_wchar_p), ("Comment", ctypes.c_wchar_p),
        ("LastWritten", _FileTime), ("CredentialBlobSize", ctypes.c_uint32),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", ctypes.c_uint32), ("AttributeCount", ctypes.c_uint32),
        ("Attributes", ctypes.c_void_p), ("TargetAlias", ctypes.c_wchar_p),
        ("UserName", ctypes.c_wchar_p),
    ]


class WindowsCredentialStore:
    """Generic credentials, persistent only for this user on this computer."""

    name = "windows-credential-manager"

    def __init__(self):
        try:
            # Load the system DLL, never a DLL next to the checkout or on PATH.
            self.api = ctypes.WinDLL("Advapi32.dll", use_last_error=True, winmode=0x800)
            self.api.CredReadW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32,
                                          ctypes.c_uint32, ctypes.POINTER(ctypes.POINTER(_Credential))]
            self.api.CredReadW.restype = ctypes.c_int
            self.api.CredWriteW.argtypes = [ctypes.POINTER(_Credential), ctypes.c_uint32]
            self.api.CredWriteW.restype = ctypes.c_int
            self.api.CredDeleteW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
            self.api.CredDeleteW.restype = ctypes.c_int
            self.api.CredFree.argtypes = [ctypes.c_void_p]
            self.api.CredFree.restype = None
        except (AttributeError, OSError):
            raise StoreUnavailable("Windows Credential Manager is unavailable for this sign-in session.") from None

    def read(self, reference):
        target = _reference(reference)
        pointer = ctypes.POINTER(_Credential)()
        if not self.api.CredReadW(target, 1, 0, ctypes.byref(pointer)):
            if ctypes.get_last_error() == 1168:  # ERROR_NOT_FOUND
                return None
            raise StoreUnavailable("Windows Credential Manager could not read the Runner connection. Sign in as its owning user.")
        try:
            item = pointer.contents
            if (item.Type != 1 or item.TargetName != target or item.Persist != 2
                    or not item.CredentialBlob or not 0 < item.CredentialBlobSize <= MAX_SECRET_BYTES):
                raise StoreError("Stored Runner credential has an unsupported native record.")
            try:
                value = ctypes.string_at(item.CredentialBlob, item.CredentialBlobSize).decode("utf-8")
            except UnicodeError:
                raise StoreError("Stored Runner credential is unreadable.") from None
            _payload(value)
            return value
        finally:
            self.api.CredFree(pointer)

    def write(self, reference, value):
        target, encoded = _reference(reference), _payload(value)
        if self.read(reference) is not None:
            raise StoreError("Runner credential reference already exists; use a fresh connection reference.")
        buffer = ctypes.create_string_buffer(encoded)
        item = _Credential()
        item.Type, item.TargetName, item.Comment = 1, target, "VardrSec Runner connection"
        item.CredentialBlobSize = len(encoded)
        item.CredentialBlob = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
        # CRED_PERSIST_LOCAL_MACHINE is current-user, same-computer persistence.
        # It is not the unrelated DPAPI CRYPTPROTECT_LOCAL_MACHINE flag.
        item.Persist = 2
        try:
            if not self.api.CredWriteW(ctypes.byref(item), 0):
                raise StoreUnavailable("Windows Credential Manager could not save the Runner connection.")
        finally:
            ctypes.memset(buffer, 0, len(buffer))

    def delete(self, reference):
        target = _reference(reference)
        if not self.api.CredDeleteW(target, 1, 0) and ctypes.get_last_error() != 1168:
            raise StoreUnavailable("Windows Credential Manager could not remove the Runner connection.")


class SecretServiceStore:
    """Use an existing desktop Secret Service; read never requests an unlock."""

    name = "linux-secret-service"
    executable = Path("/usr/bin/secret-tool")

    def __init__(self):
        try:
            info = self.executable.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022 or not os.access(self.executable, os.X_OK)):
                raise OSError
        except OSError:
            raise StoreUnavailable("Linux secure storage requires the system libsecret-tools package and an unlocked desktop keyring.") from None
        if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
            raise StoreUnavailable("No desktop Secret Service session is available. Sign in to a desktop with an unlocked keyring; headless storage has no plaintext fallback.")

    def _call(self, operation, reference, *, value=None):
        _reference(reference)
        args = [str(self.executable), *operation, "application", "vardrsec",
                "purpose", "runner-connection", "reference", reference]
        # Only desktop/session discovery reaches this helper. In particular, do
        # not inherit API keys or dynamic-loader / Python plugin overrides.
        environment = {name: os.environ[name] for name in (
            "HOME", "USER", "LOGNAME", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR",
            "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY",
        ) if name in os.environ}
        environment.update({"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        try:
            result = subprocess.run(args, input=value, capture_output=True, text=True,
                                    encoding="utf-8", errors="strict", check=False,
                                    timeout=30 if operation[0] == "store" else 10,
                                    env=environment, cwd="/")
        except (OSError, subprocess.TimeoutExpired, UnicodeError):
            # A timeout can include provider stdout/stderr in its exception.
            raise StoreUnavailable("The Linux secret store did not respond. Unlock the desktop keyring and retry.") from None
        if result.returncode != 0:
            raise StoreUnavailable("The Linux secret store could not complete the request. Unlock the desktop keyring and retry.")
        if len(result.stdout.encode("utf-8")) > 16384:
            raise StoreError("The Linux secret store returned an unsupported record.")
        return result.stdout

    def check_default_collection(self):
        # Ubuntu's systemd client reads the standard Secret Service alias
        # without creating a collection or prompting to unlock it.
        try:
            result = subprocess.run([
                "/usr/bin/busctl", "--user", "--allow-interactive-authorization=no", "get-property",
                "org.freedesktop.secrets", "/org/freedesktop/secrets/aliases/default",
                "org.freedesktop.Secret.Collection", "Locked",
            ], capture_output=True, timeout=10, cwd="/", check=False,
                env={name: os.environ[name] for name in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "HOME")
                     if name in os.environ})
        except (OSError, subprocess.TimeoutExpired):
            raise StoreUnavailable("Could not check the desktop keyring. Sign in and unlock the default collection.") from None
        if result.returncode or result.stdout.strip() != b"b false":
            raise StoreUnavailable("The default desktop keyring is locked or missing. Unlock it before enrollment.")

    def read(self, reference):
        # The lookup subcommand can unlock items. Search explicitly omits
        # SECRET_SEARCH_UNLOCK and loads only currently unlocked secrets.
        output = self._call(["search", "--all"], reference)
        if not output.strip():
            return None
        lines = output.splitlines()
        sections = [line for line in lines if line.startswith("[") and line.endswith("]")]
        secrets = [line[len("secret = "):] for line in lines if line.startswith("secret = ")]
        if len(sections) != 1 or len(secrets) > 1:
            raise StoreError("The Linux secret store has ambiguous Runner connection records.")
        if not secrets:
            raise StoreUnavailable("The Runner credential is locked or unavailable. Unlock the desktop keyring and retry.")
        _payload(secrets[0])
        return secrets[0]

    def write(self, reference, value):
        _payload(value)
        if self.read(reference) is not None:
            raise StoreError("Runner credential reference already exists; use a fresh connection reference.")
        self._call(["store", "--label=VardrSec Runner connection"], reference, value=value)

    def delete(self, reference):
        # clear removes only unlocked matches. Never claim a locked credential
        # was deleted, and never clear broad application-level attributes.
        if self.read(reference) is None:
            return
        self._call(["clear"], reference)
        if self.read(reference) is not None:
            raise StoreError("The Linux secret store retained the Runner credential; disconnect is incomplete.")


def get_store(provider=None, *, for_enrollment=False):
    """Select only the native provider for this host; never fall back to files."""
    name = ("windows-credential-manager" if sys.platform == "win32"
            else "linux-secret-service" if sys.platform == "linux" else None)
    if name is None or provider not in (None, name):
        raise StoreUnavailable("This host cannot open the connection's native secret store. Connect again on a supported Windows or Linux host.")
    if name == "windows-credential-manager":
        return WindowsCredentialStore()
    store = SecretServiceStore()
    if for_enrollment:
        store.check_default_collection()
    return store
