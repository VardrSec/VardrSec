"""Exercise optional cache publication limits without running Docker builds."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/ci/export_mapless_cache.sh"


@unittest.skipUnless(os.name == "posix", "The Mapless cache exporter runs only on Linux")
class CacheBudgetTests(unittest.TestCase):
    def test_private_cache_round_trip_and_rejected_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / "mapless-build-cache"
            blobs = store / "blobs/sha256"
            blobs.mkdir(parents=True)
            (blobs / ("a" * 64)).write_bytes(b"layer")
            (store / "index.json").write_bytes(b"index")
            (store / "oci-layout").write_bytes(b"layout")
            def transport(mode, password):
                return subprocess.run(["bash", "scripts/ci/database_bundle.sh", mode],
                                      cwd=SCRIPT.parents[2], capture_output=True, text=True,
                                      env={**os.environ, "RUNNER_TEMP": tmp, "PASSPHRASE": password})
            saved = transport("save-mapless", "fixture")
            self.assertEqual(saved.returncode, 0, saved.stderr)
            store.rename(root / "original")
            self.assertNotEqual(transport("load-mapless", "wrong").returncode, 0)
            self.assertFalse(store.exists())
            loaded = transport("load-mapless", "fixture")
            self.assertEqual(loaded.returncode, 0, loaded.stderr)
            self.assertEqual((blobs / ("a" * 64)).read_bytes(), b"layer")

    def run_export(self, scenario):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            commands = root / "bin"
            commands.mkdir()
            stat = commands / "stat"
            stat.write_text("#!/bin/sh\nif [ \"$SCENARIO\" = low-space ]; then echo '1 4096'; else echo '4194304 4096'; fi\n")
            stat.chmod(0o755)
            docker = commands / "docker"
            docker.write_text("""#!/usr/bin/env python3
import os
from pathlib import Path
root = Path(os.environ['RUNNER_TEMP'])
(root / 'docker-invoked').touch()
scenario = os.environ['SCENARIO']
if scenario == 'failed':
    raise SystemExit(1)
target = root / 'mapless-build-cache-new'
target.mkdir()
if scenario != 'incomplete':
    (target / 'index.json').write_text('{}')
with (target / 'blob').open('wb') as stream:
    stream.truncate(4 * 1024**3 + 1 if scenario == 'oversized' else 1024)
""")
            docker.chmod(0o755)
            output = root / "output"
            result = subprocess.run(
                ["bash", str(SCRIPT)], capture_output=True, text=True, timeout=15,
                env={**os.environ, "PATH": str(commands) + os.pathsep + os.environ["PATH"],
                     "RUNNER_TEMP": str(root), "GITHUB_OUTPUT": str(output), "SCENARIO": scenario},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            ready = output.read_text().splitlines()[-1]
            return ready, (root / "mapless-build-cache/index.json").exists(), (root / "docker-invoked").exists()

    def test_small_complete_cache_can_be_published(self):
        self.assertEqual(self.run_export("small"), ("ready=true", True, True))

    def test_oversized_cache_is_never_published(self):
        self.assertEqual(self.run_export("oversized"), ("ready=false", False, True))

    def test_missing_index_is_not_a_valid_cache(self):
        self.assertEqual(self.run_export("incomplete"), ("ready=false", False, True))

    def test_export_failure_does_not_fail_verified_build(self):
        self.assertEqual(self.run_export("failed"), ("ready=false", False, True))

    def test_low_disk_space_skips_export_before_starting_docker(self):
        self.assertEqual(self.run_export("low-space"), ("ready=false", False, False))


if __name__ == "__main__":
    unittest.main()
