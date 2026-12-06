"""Reporting files survive portable recovery without invalidating older bundles."""

from contextlib import ExitStack, redirect_stdout
import io
import ipaddress
import json
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_crypto
import database_roles
import installation_mode
import recovery


class ReportingRecoveryTests(unittest.TestCase):
    def _bundle(self, root, mode, included=recovery.REPORTING_FILES):
        source, bundle = root / "source", root / "bundle"
        source.mkdir()
        base = recovery.MAPLESS_FILES if mode == "mapless" else recovery.FULL_FILES
        for name in base + included:
            (source / name).write_bytes(b"# portable fixture\n")
        if mode == "mapless":
            (source / installation_mode.MARKER).unlink()
            installation_mode.write_mode(source, "mapless")
            configuration = {"name": "synthetic", "services": {"runner": {}}}
        else:
            (source / ".env").write_text("POSTGRES_APP_PASSWORD=" + "a" * 64 + "\n")
            configuration = {"name": "synthetic", "services": {
                service: {"environment": {name: "synthetic" for name in names}}
                for service, names in recovery.PERSISTED_ENV.items()
            }}

        def container(_root, service, _project=None):
            return {"Image": "sha256:" + "a" * 64,
                    "Config": {"Env": [name + "=synthetic" for name in
                                       recovery.PERSISTED_ENV.get(service, ())]}}

        def stream(_volume, action, output):
            if action == "backup":
                with tarfile.open(fileobj=output, mode="w:gz") as archive:
                    item = tarfile.TarInfo("retained-state")
                    item.size = 4
                    archive.addfile(item, io.BytesIO(b"kept"))

        with ExitStack() as stack:
            stack.enter_context(patch.object(recovery, "compose", return_value=
                subprocess.CompletedProcess([], 0, stdout=json.dumps(configuration))))
            stack.enter_context(patch.object(recovery, "command", return_value=
                subprocess.CompletedProcess([], 0, stdout="")))
            stack.enter_context(patch.object(recovery, "container", side_effect=container))
            stack.enter_context(patch.object(recovery, "volume_name", return_value="state"))
            stack.enter_context(patch.object(recovery, "volume_stream", side_effect=stream))
            stack.enter_context(patch.object(recovery, "volume_fingerprint", return_value="state-hash"))
            stack.enter_context(patch.object(recovery, "database_fingerprint", return_value="database-hash"))
            stack.enter_context(patch.object(recovery, "export_images",
                side_effect=lambda images, path: path.write_bytes(b"saved images")))
            stack.enter_context(redirect_stdout(io.StringIO()))
            recovery.backup(source, bundle)
        return source, bundle

    def _restore(self, source, bundle, restored):
        with ExitStack() as stack:
            stack.enter_context(patch.object(recovery, "command", return_value=
                subprocess.CompletedProcess([], 0, stdout="")))
            stack.enter_context(patch.object(recovery, "compose"))
            stack.enter_context(patch.object(recovery, "container"))
            stack.enter_context(patch.object(recovery, "volume_name", return_value="state"))
            stack.enter_context(patch.object(recovery, "volume_stream"))
            stack.enter_context(patch.object(recovery, "volume_fingerprint", return_value="state-hash"))
            stack.enter_context(patch.object(recovery, "database_fingerprint", return_value="database-hash"))
            stack.enter_context(patch.object(recovery, "load_images"))
            stack.enter_context(patch.object(recovery, "available_subnet", side_effect=[
                ipaddress.ip_network(f"172.30.{index}.0/24") for index in (10, 11, 12)
            ]))
            stack.enter_context(patch.object(database_roles, "restore_role"))
            stack.enter_context(redirect_stdout(io.StringIO()))
            recovery.restore(source, bundle, restored, "vardrsec-restore-reporting")

    def test_full_and_mapless_backup_restore_preserve_reporting_files(self):
        for mode in ("full", "mapless"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source, bundle = self._bundle(root, mode)
                metadata = recovery.validate(bundle)
                self.assertEqual(metadata["schema_version"], 6 if mode == "mapless" else 5)
                self.assertTrue(set(recovery.REPORTING_FILES) <= set(metadata["files"]))
                restored = root / "restored"
                self._restore(source, bundle, restored)
                for name in recovery.REPORTING_FILES:
                    self.assertEqual((source / name).read_bytes(), (bundle / name).read_bytes())
                    self.assertEqual((source / name).read_bytes(), (restored / name).read_bytes())

    def test_older_full_and_mapless_bundles_remain_valid_without_reporting_files(self):
        for mode in ("full", "mapless"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source, bundle = self._bundle(root, mode, included=())
                metadata = recovery.validate(bundle)
                self.assertFalse(set(recovery.REPORTING_FILES) & set(metadata["files"]))
                restored = root / "restored"
                self._restore(source, bundle, restored)
                self.assertEqual(recovery.reporting_files(restored), ())

    def test_reporting_helpers_are_an_optional_complete_group_with_independent_version(self):
        for included in ((), ("VERSION",), recovery.REPORTING_HELPERS, recovery.REPORTING_FILES):
            with self.subTest(included=included), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name in included:
                    (root / name).write_text("# retained reporter\n")
                self.assertEqual(recovery.reporting_files(root), included)
                for version, base in ((5, recovery.FULL_FILES), (6, recovery.MAPLESS_FILES)):
                    self.assertEqual(recovery.snapshot_files(version, metadata={"files": included}),
                                     base + included)
                if included:
                    for version in (1, 2, 3, 4):
                        with self.assertRaisesRegex(ValueError, "Full or Mapless"):
                            recovery.snapshot_files(version, metadata={"files": included})

    def test_partial_reporting_helpers_are_refused_for_backup_and_restore(self):
        for missing in recovery.REPORTING_HELPERS:
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                included = tuple(name for name in recovery.REPORTING_FILES if name != missing)
                for name in included:
                    (root / name).write_text("# retained reporter\n")
                with self.assertRaisesRegex(ValueError, "helpers must be complete"):
                    recovery.reporting_files(root)
                for version in (5, 6):
                    with self.assertRaisesRegex(ValueError, "helpers must be complete"):
                        recovery.snapshot_files(version, metadata={"files": included})

    def test_reporting_file_discovery_refuses_links_directories_and_oversized_files(self):
        for kind in ("symlink", "directory", "oversized"):
            for name in recovery.REPORTING_FILES:
                with self.subTest(kind=kind, name=name), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    for helper in recovery.REPORTING_HELPERS:
                        if helper != name:
                            (root / helper).write_text("# retained reporter\n")
                    path = root / name
                    if kind == "directory":
                        path.mkdir()
                    elif kind == "symlink":
                        other = root / "other"
                        other.write_text("# not an installation helper\n")
                        try:
                            path.symlink_to(other)
                        except OSError:
                            self.skipTest("Symbolic links unavailable on this host")
                    else:
                        with path.open("wb") as output:
                            output.truncate(4097 if name == "VERSION" else 1024 * 1024 + 1)
                    with self.assertRaisesRegex(ValueError, "bounded regular file"):
                        recovery.reporting_files(root)

    def test_reporting_file_validation_refuses_windows_reparse_points(self):
        path = Path("distribution_health.py")
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=1,
                               st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        with patch.object(Path, "lstat", return_value=info):
            with self.assertRaisesRegex(ValueError, "bounded regular file"):
                recovery._reporting_file(path)

    def test_snapshot_validation_refuses_oversized_reporter_even_when_rehashed(self):
        with tempfile.TemporaryDirectory() as directory:
            _, bundle = self._bundle(Path(directory), "mapless")
            path = bundle / "distribution_health.py"
            with path.open("wb") as output:
                output.truncate(1024 * 1024 + 1)
            metadata = json.loads((bundle / "snapshot.json").read_text())
            metadata["files"][path.name] = recovery.digest(path)
            (bundle / "snapshot.json").write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError, "bounded regular file"):
                recovery.validate(bundle)

    def test_changed_reporting_code_fails_snapshot_integrity(self):
        with tempfile.TemporaryDirectory() as directory:
            _, bundle = self._bundle(Path(directory), "full")
            (bundle / "distribution_version.py").write_text("# changed after backup\n")
            with self.assertRaisesRegex(ValueError, "integrity check failed: distribution_version.py"):
                recovery.validate(bundle)

    def test_decrypted_bundle_accepts_reporting_files_and_preserves_integrity(self):
        # Exercise the real archive allowlist and bundle validator; age transport
        # itself remains the existing external integration acceptance test.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, bundle = self._bundle(root, "mapless")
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
            for name in recovery.REPORTING_FILES:
                self.assertEqual((bundle / name).read_bytes(), (recovered / name).read_bytes())


if __name__ == "__main__":
    unittest.main()
