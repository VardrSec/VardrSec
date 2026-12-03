"""Opt-in Docker proof for state archive compatibility and inert helper cleanup."""
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import recovery


@unittest.skipUnless(os.environ.get("VARDRSEC_DOCKER_VOLUME_TEST") == "1",
                     "Set VARDRSEC_DOCKER_VOLUME_TEST=1 for disposable Docker volume proof")
class RecoveryVolumeDockerTests(unittest.TestCase):
    def test_legacy_archive_roundtrip_ownership_fingerprint_and_cleanup(self):
        names = [f"vardrsec-inert-test-{uuid.uuid4().hex}" for _ in range(2)]
        created = []
        images = []
        original_command = recovery.command

        def tracked_command(*args, **kwargs):
            self.assertNotIn(args[1], ("run", "start", "exec"))
            result = original_command(*args, **kwargs)
            if args[1] == "import":
                self.assertEqual(args, ("docker", "import", "-"))
                images.append(result.stdout.decode().strip())
            if args[1] == "create":
                created.append(result.stdout.strip())
                info = subprocess.check_output(["docker", "inspect", result.stdout.strip()])
                self.assertFalse(json.loads(info)[0]["State"]["Running"])
            return result

        try:
            for name in names:
                subprocess.run(["docker", "volume", "create", name], check=True, capture_output=True)
            legacy = io.BytesIO()
            token = b"legacy synthetic data"
            with tarfile.open(fileobj=legacy, mode="w:gz") as archive:
                for name, mode, uid, gid in ((".", 0o710, 1234, 5678),
                                             ("./private", 0o750, 2345, 6789)):
                    member = tarfile.TarInfo(name)
                    member.type = tarfile.DIRTYPE
                    member.mode, member.uid, member.gid = mode, uid, gid
                    archive.addfile(member)
                member = tarfile.TarInfo("./private/token")
                member.mode, member.uid, member.gid = 0o640, 3456, 7890
                member.size = len(token)
                archive.addfile(member, io.BytesIO(token))
            expected = hashlib.sha256()
            for row in ([".", 1234, 5678, stat.S_IFDIR | 0o710, ""],
                        ["private", 2345, 6789, stat.S_IFDIR | 0o750, ""],
                        ["private/token", 3456, 7890, stat.S_IFREG | 0o640,
                         hashlib.sha256(token).hexdigest()]):
                expected.update((json.dumps(row, separators=(",", ":")) + "\n").encode())
            with patch.object(recovery, "command", side_effect=tracked_command):
                legacy.seek(0)
                recovery.volume_stream(names[0], "restore", legacy)
                self.assertEqual(recovery.volume_fingerprint(names[0]), expected.hexdigest())
                backup = io.BytesIO()
                recovery.volume_stream(names[0], "backup", backup)
                backup.seek(0)
                recovery._safe_stream(backup)
                recovery.volume_stream(names[1], "restore", backup)
                self.assertEqual(recovery.volume_fingerprint(names[1]), expected.hexdigest())
                with patch.object(recovery, "_docker_copy_from", side_effect=RuntimeError("copy failed")):
                    with self.assertRaisesRegex(RuntimeError, "copy failed"):
                        recovery.volume_stream(names[0], "backup", io.BytesIO())
            for name in created:
                self.assertNotEqual(subprocess.run(["docker", "container", "inspect", name],
                                    capture_output=True).returncode, 0)
            for image in images:
                self.assertNotEqual(subprocess.run(["docker", "image", "inspect", image],
                                    capture_output=True).returncode, 0)
        finally:
            for name in names:
                subprocess.run(["docker", "volume", "rm", name], check=False, capture_output=True)


if __name__ == "__main__":
    unittest.main()
