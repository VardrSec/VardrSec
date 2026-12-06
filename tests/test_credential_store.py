"""Check secret-provider contracts without requiring a real user's keyring."""

import ctypes
import os
from pathlib import Path
import stat
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import credential_store as stores


REFERENCE = "a" * 32
OTHER_REFERENCE = "b" * 32
PAYLOAD = '{"binding":"verified","api_key":"vmap_' + "x" * 32 + '"}'


def completed(output="", *, code=0, error=""):
    return subprocess.CompletedProcess([], code, stdout=output, stderr=error)


def search_output(value=PAYLOAD):
    return "[/7]\nlabel = VardrSec Runner connection\nsecret = " + value + "\ncreated = 2026-12-06\n"


class SecretServiceTests(unittest.TestCase):
    def setUp(self):
        self.stat = patch.object(Path, "lstat", return_value=SimpleNamespace(
            st_mode=stat.S_IFREG | 0o755, st_uid=0))
        self.access = patch.object(os, "access", return_value=True)
        self.env = patch.dict(os.environ, {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"})
        for item in (self.stat, self.access, self.env):
            item.start()
            self.addCleanup(item.stop)
        self.store = stores.SecretServiceStore()

    def test_noninteractive_read_returns_only_one_secret(self):
        with patch.object(subprocess, "run", return_value=completed(search_output())) as run:
            self.assertEqual(self.store.read(REFERENCE), PAYLOAD)
        args, kwargs = run.call_args
        self.assertEqual(args[0], [str(Path("/usr/bin/secret-tool")), "search", "--all", "application",
                                  "vardrsec", "purpose", "runner-connection", "reference", REFERENCE])
        self.assertNotIn("--unlock", args[0])
        self.assertEqual(kwargs["timeout"], 10)
        self.assertTrue(kwargs["capture_output"])

    def test_missing_locked_and_ambiguous_records_are_distinct(self):
        for output, expected in (("", None), ("[/7]\nlabel = locked\n", stores.StoreUnavailable),
                                 (search_output() + search_output(), stores.StoreError),
                                 ("secret = " + PAYLOAD, stores.StoreError)):
            with self.subTest(output=output[:12]), patch.object(subprocess, "run", return_value=completed(output)):
                if expected is None:
                    self.assertIsNone(self.store.read(REFERENCE))
                else:
                    with self.assertRaises(expected):
                        self.store.read(REFERENCE)

    def test_write_uses_stdin_and_does_not_inherit_secret_environment(self):
        with patch.dict(os.environ, {"VARDRMAP_API_KEY": "legacy-secret", "LD_PRELOAD": "/untrusted.so"}), \
                patch.object(subprocess, "run", side_effect=[completed(), completed()]) as run:
            self.store.write(REFERENCE, PAYLOAD)
        args, kwargs = run.call_args
        self.assertNotIn(PAYLOAD, args[0])
        self.assertEqual(kwargs["input"], PAYLOAD)
        self.assertEqual(kwargs["timeout"], 30)
        self.assertNotIn("VARDRMAP_API_KEY", kwargs["env"])
        self.assertNotIn("LD_PRELOAD", kwargs["env"])
        self.assertEqual(args[0][-6:], ["application", "vardrsec", "purpose", "runner-connection", "reference", REFERENCE])

    def test_existing_record_is_never_replaced(self):
        with patch.object(subprocess, "run", return_value=completed(search_output())) as run:
            with self.assertRaisesRegex(stores.StoreError, "already exists"):
                self.store.write(REFERENCE, PAYLOAD)
            self.assertEqual(run.call_count, 1)

    def test_provider_errors_and_timeouts_never_expose_output(self):
        for outcome in (completed(code=1, error=PAYLOAD),
                        subprocess.TimeoutExpired("secret-tool", 10, output=PAYLOAD, stderr=PAYLOAD),
                        OSError(PAYLOAD), UnicodeError(PAYLOAD)):
            with self.subTest(outcome=type(outcome).__name__), patch.object(subprocess, "run") as run:
                if isinstance(outcome, Exception):
                    run.side_effect = outcome
                else:
                    run.return_value = outcome
                with self.assertRaises(stores.StoreUnavailable) as error:
                    self.store.read(REFERENCE)
                self.assertNotIn(PAYLOAD, str(error.exception))
                self.assertTrue(error.exception.__suppress_context__ or error.exception.__context__ is None)

    def test_delete_targets_exact_record_and_verifies_removal(self):
        with patch.object(subprocess, "run", side_effect=[completed(search_output()), completed(), completed()]) as run:
            self.store.delete(REFERENCE)
        clear = run.call_args_list[1].args[0]
        self.assertEqual(clear[1], "clear")
        self.assertEqual(clear[-2:], ["reference", REFERENCE])
        with patch.object(subprocess, "run", return_value=completed("[/7]\nlabel = locked\n")) as run:
            with self.assertRaises(stores.StoreUnavailable):
                self.store.delete(REFERENCE)
            self.assertEqual(run.call_count, 1)
        with patch.object(subprocess, "run", side_effect=[completed(search_output()), completed(), completed(search_output())]):
            with self.assertRaisesRegex(stores.StoreError, "incomplete"):
                self.store.delete(REFERENCE)

    def test_missing_delete_is_idempotent(self):
        with patch.object(subprocess, "run", return_value=completed()) as run:
            self.store.delete(REFERENCE)
            self.assertEqual(run.call_count, 1)

    def test_owned_system_binary_and_desktop_session_are_required(self):
        for mode, uid in ((stat.S_IFLNK | 0o777, 0), (stat.S_IFREG | 0o777, 0),
                          (stat.S_IFREG | 0o755, 1000)):
            with self.subTest(mode=mode, uid=uid), patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=mode, st_uid=uid)):
                with self.assertRaises(stores.StoreUnavailable):
                    stores.SecretServiceStore()
        with patch.object(Path, "lstat", side_effect=FileNotFoundError):
            with self.assertRaises(stores.StoreUnavailable):
                stores.SecretServiceStore()
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(stores.StoreUnavailable, "no plaintext fallback"):
                stores.SecretServiceStore()

    def test_invalid_reference_payload_and_oversized_output_fail_closed(self):
        with patch.object(subprocess, "run") as run:
            for reference in ("", "../another", "a" * 33, "A" * 32, None):
                with self.subTest(reference=reference), self.assertRaises(stores.StoreError):
                    self.store.read(reference)
            for value in ("", "secret\nvalue", "secret\rvalue", "secret\0value", "x" * 2561, "\ud800"):
                with self.subTest(value=repr(value)[:15]), self.assertRaises(stores.StoreError):
                    self.store.write(REFERENCE, value)
            run.assert_not_called()
        with patch.object(subprocess, "run", return_value=completed("x" * 16385)):
            with self.assertRaises(stores.StoreError):
                self.store.read(REFERENCE)


class WindowsStoreTests(unittest.TestCase):
    def setUp(self):
        self.records = {}
        self.allocations = []
        self.error = 1168
        self.fail_write = False
        self.fail_delete = False
        self.api = SimpleNamespace(CredReadW=Mock(side_effect=self.read_native),
                                   CredWriteW=Mock(side_effect=self.write_native),
                                   CredDeleteW=Mock(side_effect=self.delete_native), CredFree=Mock())
        self.loader = patch.object(ctypes, "WinDLL", create=True, return_value=self.api)
        self.last_error = patch.object(ctypes, "get_last_error", create=True, side_effect=lambda: self.error)
        self.load = self.loader.start()
        self.last_error.start()
        self.addCleanup(self.loader.stop)
        self.addCleanup(self.last_error.stop)
        self.store = stores.WindowsCredentialStore()

    def read_native(self, target, kind, flags, output):
        self.assertEqual((kind, flags), (1, 0))
        if target not in self.records:
            return 0
        payload = self.records[target]
        buffer = ctypes.create_string_buffer(payload)
        item = stores._Credential()
        item.Type, item.TargetName, item.Persist = 1, target, 2
        item.CredentialBlobSize = len(payload)
        item.CredentialBlob = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
        self.allocations.append((buffer, item))
        ctypes.cast(output, ctypes.POINTER(ctypes.POINTER(stores._Credential)))[0] = ctypes.pointer(item)
        return 1

    def write_native(self, pointer, flags):
        self.assertEqual(flags, 0)
        item = ctypes.cast(pointer, ctypes.POINTER(stores._Credential)).contents
        self.assertEqual((item.Type, item.Persist, item.AttributeCount), (1, 2, 0))
        if self.fail_write:
            return 0
        self.records[item.TargetName] = ctypes.string_at(item.CredentialBlob, item.CredentialBlobSize)
        return 1

    def delete_native(self, target, kind, flags):
        self.assertEqual((kind, flags), (1, 0))
        if self.fail_delete:
            return 0
        self.records.pop(target, None)
        return 1

    def test_current_user_local_machine_record_round_trip_and_exact_delete(self):
        self.load.assert_called_once_with("Advapi32.dll", use_last_error=True, winmode=0x800)
        self.assertIsNone(self.store.read(REFERENCE))
        self.store.write(REFERENCE, PAYLOAD)
        self.store.write(OTHER_REFERENCE, "another-owned-record")
        self.assertEqual(self.store.read(REFERENCE), PAYLOAD)
        self.api.CredFree.assert_called()
        self.store.delete(REFERENCE)
        self.assertIsNone(self.store.read(REFERENCE))
        self.assertEqual(self.store.read(OTHER_REFERENCE), "another-owned-record")

    def test_failed_new_write_preserves_previous_record(self):
        self.store.write(REFERENCE, PAYLOAD)
        self.fail_write = True
        with self.assertRaises(stores.StoreUnavailable):
            self.store.write(OTHER_REFERENCE, "new-value")
        self.assertEqual(self.store.read(REFERENCE), PAYLOAD)
        with self.assertRaisesRegex(stores.StoreError, "already exists"):
            self.store.write(REFERENCE, "replacement")
        self.assertEqual(self.store.read(REFERENCE), PAYLOAD)

    def test_unavailable_session_is_not_a_missing_credential(self):
        self.error = 1312
        with self.assertRaises(stores.StoreUnavailable):
            self.store.read(REFERENCE)
        self.fail_delete = True
        with self.assertRaises(stores.StoreUnavailable):
            self.store.delete(REFERENCE)
        self.error = 1168
        self.store.delete(REFERENCE)

    def test_invalid_native_payload_is_rejected_and_freed(self):
        for value in (b"\xff", b"bad\nrecord", b"x" * 2561):
            self.records[stores.PREFIX + REFERENCE] = value
            with self.subTest(size=len(value)), self.assertRaises(stores.StoreError):
                self.store.read(REFERENCE)
        self.assertEqual(self.api.CredFree.call_count, 3)


class ProviderSelectionTests(unittest.TestCase):
    def test_only_native_provider_is_selected_without_fallback(self):
        for platform, name, factory in (("win32", "windows-credential-manager", "WindowsCredentialStore"),
                                        ("linux", "linux-secret-service", "SecretServiceStore")):
            with self.subTest(platform=platform), patch.object(stores.sys, "platform", platform), \
                    patch.object(stores, factory) as selected:
                self.assertIs(stores.get_store(), selected.return_value)
                self.assertIs(stores.get_store(name), selected.return_value)
                with self.assertRaises(stores.StoreUnavailable):
                    stores.get_store("untrusted-provider")
                selected.side_effect = stores.StoreUnavailable("Unavailable")
                with self.assertRaises(stores.StoreUnavailable):
                    stores.get_store()
        with patch.object(stores.sys, "platform", "darwin"):
            with self.assertRaises(stores.StoreUnavailable):
                stores.get_store()


if __name__ == "__main__":
    unittest.main()
