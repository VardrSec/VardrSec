"""Connection code is portable; host credentials require exact local cleanup."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import backup_crypto
import recovery
import uninstall_files
import test_reporting_recovery as reporting_fixtures
import test_uninstall as uninstall_fixtures


class ConnectionRecoveryTests(unittest.TestCase):
    def bundle(self, root, mode):
        fixture = reporting_fixtures.ReportingRecoveryTests()
        backup = recovery.backup

        def with_local_binding(source, destination):
            (source / uninstall_files.CONNECTION_FILE).write_text('{"fixture": "host-only binding"}')
            return backup(source, destination)

        with patch.object(recovery, "backup", side_effect=with_local_binding):
            source, bundle = fixture._bundle(root, mode,
                included=recovery.REPORTING_FILES + recovery.CONNECTION_FILES)
        return fixture, source, bundle

    def test_full_and_mapless_restore_code_without_copying_local_binding(self):
        for mode in ("full", "mapless"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                fixture, source, bundle = self.bundle(root, mode)
                metadata = recovery.validate(bundle)
                self.assertEqual(metadata["schema_version"], 6 if mode == "mapless" else 5)
                self.assertTrue(set(recovery.CONNECTION_FILES) <= set(metadata["files"]))
                self.assertNotIn(uninstall_files.CONNECTION_FILE, metadata["files"])
                restored = root / "restored"
                fixture._restore(source, bundle, restored)
                self.assertTrue((source / uninstall_files.CONNECTION_FILE).is_file())
                self.assertFalse((bundle / uninstall_files.CONNECTION_FILE).exists())
                self.assertFalse((restored / uninstall_files.CONNECTION_FILE).exists())
                for name in recovery.CONNECTION_FILES:
                    self.assertEqual((source / name).read_bytes(), (restored / name).read_bytes())

    def test_connection_group_is_optional_complete_and_requires_its_reporting_dependencies(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(recovery.connection_files(root), ())
            for version in (5, 6):
                self.assertFalse(set(recovery.CONNECTION_FILES) & set(recovery.snapshot_files(version)))
            (root / recovery.CONNECTION_FILES[0]).write_text("# fixture\n")
            with self.assertRaisesRegex(ValueError, "complete"):
                recovery.connection_files(root)
            for name in recovery.CONNECTION_FILES:
                (root / name).write_text("# fixture\n")
            with self.assertRaisesRegex(ValueError, "require the reporting"):
                recovery.connection_files(root)
            for version in (5, 6):
                with self.assertRaisesRegex(ValueError, "require the reporting"):
                    recovery.snapshot_files(version, metadata={"files": recovery.CONNECTION_FILES})
            for name in recovery.REPORTING_HELPERS:
                (root / name).write_text("# fixture\n")
            self.assertEqual(recovery.connection_files(root), recovery.CONNECTION_FILES)
            recorded = recovery.REPORTING_HELPERS + recovery.CONNECTION_FILES
            for version in (5, 6):
                self.assertTrue(set(recorded) <= set(recovery.snapshot_files(version, metadata={"files": recorded})))
                with self.assertRaisesRegex(ValueError, "complete"):
                    recovery.snapshot_files(version, metadata={"files": recorded[:-1]})
            for version in (1, 2, 3, 4):
                with self.assertRaisesRegex(ValueError, "Full or Mapless"):
                    recovery.snapshot_files(version, metadata={"files": recorded})
            (root / recovery.CONNECTION_FILES[0]).unlink()
            (root / recovery.CONNECTION_FILES[0]).mkdir()
            with self.assertRaisesRegex(ValueError, "bounded regular file"):
                recovery.connection_files(root)

    def test_encrypted_allowlist_round_trip_carries_code_and_rejects_host_binding(self):
        self.assertTrue(set(recovery.CONNECTION_FILES) <= backup_crypto.ALLOWED)
        self.assertNotIn(uninstall_files.CONNECTION_FILE, backup_crypto.ALLOWED)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, _, bundle = self.bundle(root, "mapless")
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as archive:
                for path in bundle.iterdir():
                    archive.add(path, arcname=path.name, recursive=False)
            process = MagicMock()
            process.__enter__.return_value = process
            process.stdout = io.BytesIO(buffer.getvalue())
            process.wait.return_value = 0
            identity = root / "identity.txt"
            identity.write_text("AGE-SECRET-KEY-1" + "A" * 58 + "\n")
            recovered = root / "unsealed"
            with patch.object(backup_crypto, "age", return_value="age"), \
                 patch.object(backup_crypto.subprocess, "Popen", return_value=process), \
                 redirect_stdout(io.StringIO()):
                backup_crypto.unseal(root / "encrypted.age", recovered, identity)
            recovery.validate(recovered)
            for name in recovery.CONNECTION_FILES:
                self.assertEqual((bundle / name).read_bytes(), (recovered / name).read_bytes())
            pointer = recovered / uninstall_files.CONNECTION_FILE
            pointer.write_text('{"fixture": "must not restore"}')
            metadata = json.loads((recovered / "snapshot.json").read_text())
            metadata["files"][pointer.name] = recovery.digest(pointer)
            (recovered / "snapshot.json").write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError, "Unsupported or incomplete"):
                recovery.validate(recovered)


class ConnectionUninstallTests(unittest.TestCase):
    def setUp(self):
        self.installation = uninstall_fixtures.UninstallTests()
        self.installation.setUp()
        self.addCleanup(self.installation.doCleanups)
        self.root = self.installation.root
        self.pointer = self.root / uninstall_files.CONNECTION_FILE
        self.pointer.write_text('{"fixture": "owned binding"}')
        self.record = {"project": "recorded", "installation": str(self.root), "fixture": "owned binding"}
        self.helper = SimpleNamespace(
            CONNECTION_FILE=uninstall_files.CONNECTION_FILE,
            inspect_connection=Mock(return_value=self.record),
            disconnect=Mock(),
        )
        self.modules = patch.dict(sys.modules, {"runner_connection": self.helper})
        self.modules.start()
        self.addCleanup(self.modules.stop)

    def test_preview_and_decline_inspect_metadata_without_opening_or_deleting_credentials(self):
        self.installation.cli("--dry-run")
        self.helper.inspect_connection.assert_called_once_with(self.root)
        self.helper.disconnect.assert_not_called()
        self.assertIn("secure store", self.installation.out.getvalue())
        with patch("builtins.input", return_value="n"):
            self.installation.cli()
        self.helper.disconnect.assert_not_called()
        self.assertTrue(self.pointer.is_file())
        self.assertTrue(self.installation.env.is_file())
        self.installation.remove_docker.assert_not_called()
        self.installation.untrust.assert_not_called()

    def test_unavailable_store_preserves_binding_and_installation_before_destructive_cleanup(self):
        self.helper.disconnect.side_effect = ValueError("secure store unavailable")
        with self.assertRaisesRegex(ValueError, "secure store unavailable"):
            self.installation.cli("--yes", "--remove-ca-trust")
        self.helper.disconnect.assert_called_once_with(self.root, quiet=True)
        self.assertTrue(self.pointer.is_file())
        self.assertTrue(self.installation.env.is_file())
        self.assertTrue(self.installation.cert.is_file())
        self.installation.remove_docker.assert_not_called()
        self.installation.untrust.assert_not_called()

    def test_disconnect_precedes_teardown_and_retry_does_not_delete_credentials_again(self):
        actions = []

        def disconnect(root, *, quiet):
            self.assertEqual(root, self.root)
            self.assertTrue(quiet)
            actions.append("disconnect")
            self.pointer.unlink()

        def remove(*args, **kwargs):
            actions.append("docker")
            if actions.count("docker") == 1:
                raise ValueError("engine interrupted")

        self.helper.disconnect.side_effect = disconnect
        self.installation.untrust.side_effect = lambda certificate: actions.append("trust")
        self.installation.remove_docker.side_effect = remove
        with self.assertRaisesRegex(ValueError, "engine interrupted"):
            self.installation.cli("--yes", "--remove-ca-trust")
        self.assertEqual(actions, ["disconnect", "trust", "docker"])
        self.assertFalse(self.pointer.exists())
        self.assertTrue(self.installation.env.exists())
        self.installation.cli("--yes", "--remove-ca-trust")
        self.installation.cli("--yes", "--remove-ca-trust")
        self.helper.disconnect.assert_called_once_with(self.root, quiet=True)
        self.assertFalse(self.installation.env.exists())
        self.assertIn("No installed distribution state found", self.installation.out.getvalue())

    def test_changed_or_foreign_binding_is_not_deleted(self):
        self.helper.inspect_connection.side_effect = [self.record, {**self.record, "project": "other"}]
        with self.assertRaisesRegex(ValueError, "changed since the preview"):
            self.installation.cli("--yes", "--remove-ca-trust")
        self.helper.disconnect.assert_not_called()
        self.installation.untrust.assert_not_called()
        self.installation.remove_docker.assert_not_called()
        self.assertTrue(self.pointer.is_file())

    def test_generic_file_cleanup_refuses_to_bypass_secure_credential_deletion(self):
        plan = uninstall_files.inspect_files(self.root)
        self.assertIn(uninstall_files.CONNECTION_FILE, plan.files)
        with self.assertRaisesRegex(ValueError, "Disconnect the saved Runner credential"):
            uninstall_files.remove_files(self.root, plan)
        self.assertTrue(self.pointer.is_file())
        self.assertTrue(self.installation.env.is_file())

    def test_missing_helpers_or_incomplete_disconnect_preserve_installation(self):
        with patch.dict(sys.modules, {"runner_connection": None}):
            with self.assertRaisesRegex(ValueError, "helpers are missing"):
                self.installation.cli("--yes")
        with self.assertRaisesRegex(ValueError, "cleanup did not finish"):
            self.installation.cli("--yes")
        self.assertTrue(self.pointer.is_file())
        self.assertTrue(self.installation.env.is_file())
        self.installation.untrust.assert_not_called()
        self.installation.remove_docker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
