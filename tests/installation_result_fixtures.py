"""Exercise the shipped Compose models and installer's image selection without a daemon."""

import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import installation_mode
import recovery
import vardrsec


# Synthetic responses for 'docker image inspect --format {{.Id}}'. Distinct IDs
# make an incorrect service/image mapping observable in the persisted selection.
IMAGES = {
    "vardrmap-api:offline": "sha256:" + "a" * 64,
    "vardrsec-db:offline": "sha256:" + "b" * 64,
    "vardrsec-proxy:offline": "sha256:" + "c" * 64,
    "vardrrunner:offline": "sha256:" + "d" * 64,
    "vardrmap-web:offline": "sha256:" + "e" * 64,
    "vardrrunner:offline-mapless-development": "sha256:" + "f" * 64,
}


class InstallationResults(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(vardrsec, "ROOT", self.root))
        for name in ("compose.yaml", "compose.mapless.json"):
            shutil.copyfile(REPO / name, self.root / name)
        settings = {
            "COMPOSE_PROJECT_NAME": "offline", "VARDRSEC_IMAGE_TAG": "offline",
            "HTTPS_PORT": "9443", "POSTGRES_PASSWORD": "fixture", "POSTGRES_APP_PASSWORD": "fixture",
            "BACKEND_JWT_SECRET": "fixture", "AUTH_SECRET": "fixture",
        }
        inherited = {key: value for key, value in os.environ.items()
                     if key not in settings and key not in {"APPLICATION_SUBNET", "APPLICATION_IP_RANGE", "PROXY_IP"}
                     and not key.startswith("COMPOSE_")}
        self.enterContext(patch.dict(os.environ, inherited, clear=True))
        (self.root / ".env").write_text("".join(f"{k}={v}\n" for k, v in settings.items()), encoding="utf-8")
        self.enterContext(patch.object(vardrsec, "run", self.docker))
        self.enterContext(patch.object(recovery, "command", self.docker))

    def docker(self, *args, **kwargs):
        if args[:2] == ("docker", "compose") and args[-5:] == ("--profile", "tools", "config", "--format", "json"):
            return subprocess.run(args, cwd=self.root, check=True, **kwargs)
        if args[:5] == ("docker", "image", "inspect", "--format", "{{.Id}}") and len(args) == 6:
            return subprocess.CompletedProcess(args, 0, IMAGES[args[5]] + "\n")
        if args[:3] == ("docker", "image", "inspect") and len(args) == 4 and args[3] in IMAGES.values():
            return subprocess.CompletedProcess(args, 0)
        if args == ("docker", "network", "ls", "-q"):
            return subprocess.CompletedProcess(args, 0, "")
        self.fail(f"Unexpected Docker invocation: {args}")

    def test_full(self):
        config = vardrsec.compose("--profile", "tools", "config", "--format", "json", capture_output=True, text=True)
        web_build = json.loads(config.stdout)["services"]["web"]["build"]
        self.assertEqual(web_build["args"]["NEXT_PUBLIC_VARDRSEC_INSTALLATION"], "full")
        selection = self.root / ".active-images.json"
        db_image = IMAGES["vardrsec-db:offline"]
        self.assertEqual(vardrsec.select_full_installation(db_image), "https://localhost:9443")
        saved = selection.read_bytes()
        record = json.loads(saved)
        self.assertEqual(record["services"], {
            service: {"image": IMAGES[image + ":offline"]} for service, image in (
                ("api", "vardrmap-api"), ("db", "vardrsec-db"), ("proxy", "vardrsec-proxy"),
                ("runner", "vardrrunner"), ("web", "vardrmap-web"))
        })
        self.assertEqual(set(record["networks"]), {"database", "runner"})
        application = ipaddress.ip_network("172.30.248.0/24")
        database, runner = (ipaddress.ip_network(record["networks"][name]["ipam"]["config"][0]["subnet"])
                            for name in ("database", "runner"))
        self.assertFalse(database.overlaps(runner) or application.overlaps(runner) or application.overlaps(database))
        self.assertEqual(vardrsec.select_full_installation(db_image), "https://localhost:9443")
        with self.assertRaisesRegex(ValueError, "Frozen database image differs"):
            vardrsec.select_full_installation(IMAGES["vardrmap-web:offline"])
        self.assertEqual(selection.read_bytes(), saved)

    def test_mapless(self):
        installation_mode.write_mode(self.root, "mapless")
        selection = self.root / ".active-images.mapless.json"
        vardrsec.select_mapless_image()
        saved = selection.read_bytes()
        record = json.loads(saved)
        self.assertEqual(record, {
            "name": "offline",
            "services": {"runner": {"image": IMAGES["vardrrunner:offline-mapless-development"]}},
        })
        self.assertEqual(installation_mode.read_project(self.root), "offline")
        self.assertFalse((self.root / ".active-images.json").exists())
        vardrsec.select_mapless_image()
        self.assertEqual(selection.read_bytes(), saved)
        record["services"]["api"] = {"image": IMAGES["vardrmap-api:offline"]}
        selection.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "exactly one immutable Runner image"):
            vardrsec.select_mapless_image()


if __name__ == "__main__":
    unittest.main()
