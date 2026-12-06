"""The Windows setup trust choice is explicit and scoped to the verified bytes."""

import base64
import hashlib
import unittest
from unittest.mock import Mock, call, patch

import windows_trust as trust


class WindowsTrustTests(unittest.TestCase):
    der = b"opaque verified public bytes"

    def test_already_trusted_prints_thumbprint_without_prompt_or_write(self):
        with patch.object(trust, "_current_user_root", return_value=True) as store, \
                patch.object(trust, "_confirm") as prompt, patch("builtins.print") as output:
            self.assertTrue(trust.offer_trust(self.der))
        store.assert_called_once_with(self.der, enroll=False)
        prompt.assert_not_called()
        thumbprint = hashlib.sha1(self.der, usedforsecurity=False).hexdigest().upper()
        self.assertIn(thumbprint, output.call_args.args[0])

    def test_decline_skips_enrollment(self):
        with patch.object(trust, "_current_user_root", return_value=False) as store, \
                patch.object(trust, "_confirm", return_value=False) as prompt:
            self.assertFalse(trust.offer_trust(self.der))
        store.assert_called_once_with(self.der, enroll=False)
        prompt.assert_called_once_with(
            hashlib.sha256(self.der).digest().hex(":").upper(),
            hashlib.sha1(self.der, usedforsecurity=False).hexdigest().upper(),
        )

    def test_consent_enrolls_only_verified_bytes_and_respects_native_cancellation(self):
        for accepted in (True, False):
            with self.subTest(accepted=accepted), \
                    patch.object(trust, "_current_user_root", side_effect=[False, accepted]) as store, \
                    patch.object(trust, "_confirm", return_value=True), patch("builtins.print") as output:
                self.assertEqual(trust.offer_trust(self.der), accepted)
                self.assertEqual(store.call_args_list, [
                    call(self.der, enroll=False), call(self.der, enroll=True),
                ])
                self.assertEqual(output.called, accepted)

    def test_native_dialog_defaults_to_no_and_only_accepts_yes(self):
        box = Mock()
        box.side_effect = (7, 2, 6)  # IDNO, IDCANCEL, IDYES
        with patch.object(trust.ctypes, "WinDLL", return_value=Mock(MessageBoxW=box), create=True):
            self.assertFalse(trust._confirm("AA:BB", "112233"))
            self.assertFalse(trust._confirm("AA:BB", "112233"))
            self.assertTrue(trust._confirm("AA:BB", "112233"))
        _, message, title, flags = box.call_args.args
        self.assertIn("VardrSec", title)
        for expected in ("AA:BB", "112233", "SHA-256 fingerprint", "Windows SHA-1 thumbprint",
                         "VardrSec Local Root CA", "Caddy Local Authority", "security warning",
                         "running proxy", "Windows account", "other sites", "decline", "Uninstall"):
            self.assertIn(expected, message)
        self.assertEqual(flags & 0xF, 0x4)    # Yes/No buttons
        self.assertEqual(flags & 0xF00, 0x100)  # default second button (No)

    def test_shell_command_is_fixed_and_only_public_bytes_travel_on_stdin(self):
        with patch.dict(trust.os.environ, {"SystemRoot": "C:/Windows"}), \
                patch.object(trust.subprocess, "run", return_value=Mock(returncode=3)) as run:
            self.assertFalse(trust._current_user_root(self.der, enroll=False))
            self.assertFalse(trust._current_user_root(self.der, enroll=True))
        lookup, enroll = run.call_args_list
        self.assertEqual(lookup.args, enroll.args)
        self.assertEqual(lookup.kwargs["input"], b"lookup\n" + base64.b64encode(self.der) + b"\n")
        self.assertEqual(enroll.kwargs["input"], b"enroll\n" + base64.b64encode(self.der) + b"\n")

    def test_store_error_stops_before_user_is_prompted(self):
        with patch.object(trust, "_current_user_root", side_effect=OSError), \
                patch.object(trust, "_confirm") as prompt, self.assertRaises(OSError):
            trust.offer_trust(self.der)
        prompt.assert_not_called()
