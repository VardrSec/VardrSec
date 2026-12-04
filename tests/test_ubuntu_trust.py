import hashlib
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import ubuntu_trust as trust


class UbuntuTrustTests(unittest.TestCase):
    der = b"test-only certificate bytes"

    def test_default_no_does_not_call_sudo(self):
        with patch.object(trust, "_system_trusts", return_value=False), \
                patch.object(trust, "_check_directory"), patch.object(trust, "_has_source", return_value=False), \
                patch("builtins.input", return_value=""), patch.object(trust, "_sudo") as sudo:
            self.assertFalse(trust.offer_trust(self.der))
            sudo.assert_not_called()

    def test_existing_trust_requires_no_prompt_or_write(self):
        with patch.object(trust, "_system_trusts", return_value=True), \
                patch("builtins.input") as ask, patch.object(trust, "_sudo") as sudo:
            self.assertTrue(trust.offer_trust(self.der))
            ask.assert_not_called()
            sudo.assert_not_called()

    def test_verified_source_can_resume_after_trust_update_failure(self):
        dest = trust.CA_DIRECTORY / f"vardrsec-{hashlib.sha256(self.der).hexdigest()}.crt"
        for present in (False, True):
            with self.subTest(present=present), patch.object(trust, "_system_trusts", side_effect=[False, True]), \
                    patch.object(trust, "_check_directory"), patch.object(trust, "_has_source", return_value=present), \
                    patch("builtins.input", return_value="yes"), patch.object(trust, "_sudo") as sudo, \
                    patch.object(trust, "_publish_source") as publish:
                self.assertTrue(trust.offer_trust(self.der))
                if present:
                    publish.assert_not_called()
                else:
                    publish.assert_called_once_with(dest, self.der)
                sudo.assert_called_once_with("/usr/sbin/update-ca-certificates")

    def test_unsafe_source_or_ancestors_block_privileged_commands(self):
        with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK, st_uid=0)), \
                patch.object(trust, "_sudo") as sudo:
            with self.assertRaises(ValueError):
                trust._check_directory()
            with self.assertRaises(ValueError):
                trust._has_source(Path("unused.crt"), self.der)
            sudo.assert_not_called()

    def test_wrong_existing_certificate_is_preserved(self):
        path = Mock()
        path.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_size=100)
        path.read_text.return_value = trust.ssl.DER_cert_to_PEM_cert(b"different bytes")
        with self.assertRaisesRegex(ValueError, "different certificate"):
            trust._has_source(path, self.der)
