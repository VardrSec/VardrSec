import contextlib
import hashlib
import io
import os
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch

import recovery
import uninstall
import uninstall_docker
import vardrsec


class UninstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = self.root / ".env"
        self.env.write_text("POSTGRES_PASSWORD=a\nBACKEND_JWT_SECRET=b\nAUTH_SECRET=c\n"
                            "COMPOSE_PROJECT_NAME=first\nCOMPOSE_PROJECT_NAME=recorded\n")
        self.trust = self.root / "trust"
        self.trust.mkdir()
        self.der = b"test-only synthetic certificate bytes"
        self.cert = self.trust / "root.crt"
        self.cert.write_text(ssl.DER_cert_to_PEM_cert(self.der))
        self.docker = uninstall_docker.DockerPlan("daemon", (), (), (), (), (), "proxy", None, ())
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.inventory = stack.enter_context(patch("uninstall_docker.plan", return_value=self.docker))
        self.authorize = stack.enter_context(patch("uninstall_docker.authorize"))
        self.remove_docker = stack.enter_context(patch("uninstall_docker.remove"))
        self.read_ca = stack.enter_context(patch("uninstall._docker_ca", return_value=self.der))
        self.untrust = stack.enter_context(patch("uninstall_trust.remove_trust"))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def cli(self, *args):
        with patch.object(vardrsec, "ROOT", self.root), patch.object(sys, "argv", ["vardrsec.py", "uninstall", *args]):
            vardrsec.main()

    def test_preview_and_decline_preserve_runtime_trust_and_configuration(self):
        with patch.object(os, "environ", {**os.environ, "COMPOSE_PROJECT_NAME": "other"}):
            self.cli("--dry-run")
            self.assertFalse((self.root / ".update-lock").exists())
            self.inventory.assert_called_once_with(self.root, "recorded")
            with patch("builtins.input", return_value="n"):
                self.cli()
        self.assertIn("Uninstall cancelled", self.out.getvalue())
        self.read_ca.assert_not_called()
        self.untrust.assert_not_called()
        self.remove_docker.assert_not_called()
        self.authorize.assert_not_called()
        self.assertTrue(self.cert.exists())
        self.assertTrue(self.env.exists())

    def test_mismatched_ca_or_native_store_failure_preserves_proof_before_teardown(self):
        self.read_ca.return_value = b"other"
        with self.assertRaisesRegex(ValueError, "differs"):
            self.cli("--yes")
        self.untrust.assert_not_called()
        self.read_ca.return_value = self.der
        self.untrust.side_effect = ValueError("store refused")
        with self.assertRaisesRegex(ValueError, "store refused"):
            self.cli("--yes")
        self.remove_docker.assert_not_called()
        self.assertTrue(self.env.exists())
        self.assertTrue(self.cert.exists())

    def test_retry_after_docker_failure_then_repeat_is_a_noop(self):
        self.remove_docker.side_effect = [ValueError("engine stopped"), None]
        (self.root / "user-notes.txt").write_text("keep")
        with self.assertRaisesRegex(ValueError, "engine stopped"):
            self.cli("--yes")
        self.untrust.assert_called_once_with(self.der)
        self.assertTrue(self.env.exists())
        self.assertFalse(self.cert.exists())
        self.cli("--yes")
        self.assertFalse(self.env.exists())
        self.assertFalse(self.trust.exists())
        self.cli("--yes")
        self.assertEqual(self.remove_docker.call_count, 2)
        self.assertEqual((self.root / "user-notes.txt").read_text(), "keep")
        self.assertIn("No installed distribution state found", self.out.getvalue())

    def test_export_only_requires_recorded_fingerprint(self):
        self.env.unlink()
        with self.assertRaisesRegex(ValueError, "original install"):
            self.cli("--yes")
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.cli("--yes", "--ca-sha256", "0" * 64)
        self.untrust.assert_not_called()
        self.cli("--yes", "--ca-sha256", hashlib.sha256(self.der).digest().hex(":"))
        self.untrust.assert_called_once_with(self.der)
        self.inventory.assert_not_called()

    def test_mapless_pipx_removal_requires_opt_in(self):
        self.env.unlink()
        self.cert.unlink()
        from installation_mode import write_mode
        write_mode(self.root, "mapless")
        (self.root / ".active-images.mapless.json").write_text(
            '{"name":"ml","services":{"runner":{"image":"sha256:' + "a" * 64 + '"}}}')
        self.inventory.return_value = uninstall_docker.DockerPlan("daemon", (), (), (), (), (), None, None, ())
        with patch("uninstall_files.inspect_pipx_runner", return_value=("vardrrunner", "mcp")) as pipx, \
             patch("uninstall_files.remove_pipx_runner") as remove:
            self.cli("--dry-run")
            pipx.assert_not_called()
            self.cli("--include-pipx-runner", "--yes")
            remove.assert_called_once_with(("vardrrunner", "mcp"))
        self.untrust.assert_not_called()
        self.inventory.assert_called_with(self.root, "ml")

    def test_uninstall_helpers_round_trip_without_changing_old_snapshot_formats(self):
        for version in (5, 6):
            original = recovery.snapshot_files(version)
            names = recovery.UNINSTALL_FILES
            self.assertEqual(recovery.snapshot_files(version, metadata={"files": names}), original + names)
            with self.assertRaisesRegex(ValueError, "complete"):
                recovery.snapshot_files(version, metadata={"files": names[:-1]})
        self.assertEqual(recovery.uninstall_files(self.root), ())
        for name in names:
            (self.root / name).touch()
        self.assertEqual(recovery.uninstall_files(self.root), names)

    def test_targeting_an_older_install_resolves_its_own_project_and_rejects_a_backup(self):
        for name in ("vardrsec.py", "versions.json", "compose.yaml"):
            (self.root / name).touch()
        with tempfile.TemporaryDirectory() as source:
            uninstall.main(Path(source), ["--installation", str(self.root), "--dry-run"])
            self.inventory.assert_called_once_with(self.root.resolve(), "recorded")
            self.inventory.reset_mock()
            (self.root / "snapshot.json").touch()
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                uninstall.main(Path(source), ["--installation", str(self.root), "--yes"])
            self.inventory.assert_not_called()
            self.remove_docker.assert_not_called()
