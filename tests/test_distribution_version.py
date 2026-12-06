from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import distribution_version as versions


class DistributionVersionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / ".git").mkdir()
        self.manifest = {
            "schema_version": 1, "images": {},
            "components": {name: {"repository": repository, "commit": str(index) * 40}
                           for index, (name, repository) in enumerate(versions.REPOSITORIES.items(), 1)},
        }
        self.write("versions.json", self.manifest)
        (self.root / "VERSION").write_text("0.1.0-dev.1\n", encoding="ascii")
        self.selected = {service: "sha256:" + str(index) * 64
                         for index, service in enumerate(sorted(versions.FULL_SERVICES), 1)}
        self.observed = {service: {"Id": identifier} for service, identifier in self.selected.items()}
        self.project = "vardrsec-test"
        self.git = patch.object(versions, "_git", side_effect=[str(self.root), "a" * 40, ""])
        self.git.start()
        self.addCleanup(self.git.stop)

    def write(self, name, value):
        (self.root / name).write_text(json.dumps(value), encoding="utf-8")

    def collect(self, mode="full", **kwargs):
        selected = self.selected if mode == "full" else {"runner": self.selected["runner"]}
        observed = self.observed if mode == "full" else {"runner": self.observed["runner"]}
        return versions.collect_versions(self.root, mode, selected, observed,
                                         project=kwargs.pop("project", self.project), **kwargs)

    def update_record(self, mode="full"):
        now = datetime.now(timezone.utc)
        images = self.selected.copy() if mode == "full" else {"runner": self.selected["runner"]}
        components = {name: "b" * 40 for name in versions.REPOSITORIES if mode == "full" or name != "map"}
        candidate = {"schema_version": 1 if mode == "full" else 2,
                     "images": images, "components": components}
        candidate.update({"public_origin": "https://localhost:8443"} if mode == "full" else {"mode": mode})
        return {"schema_version": 1, "status": "success", "phase": "complete", "mode": mode,
                "project": self.project, "candidate": candidate, "baseline_images": images.copy(),
                "started_at": (now - timedelta(minutes=5)).isoformat(), "finished_at": now.isoformat()}

    def test_required_pins_and_observed_images_do_not_invent_installed_source(self):
        report = self.collect()
        self.assertEqual(report["distribution"]["version"], "0.1.0-dev.1")
        self.assertEqual(report["distribution"]["revision"], "a" * 40)
        self.assertEqual(report["manifest"]["status"], "ok")
        for name, component in report["components"].items():
            self.assertEqual(component["required_commit"], self.manifest["components"][name]["commit"])
            self.assertIsNone(component["installed_commit"])
            self.assertIsNone(component["declared_commit"])
            self.assertEqual(component["status"], "unknown")
            self.assertTrue(all(item["status"] == "ok" for item in component["images"].values()))
        self.assertEqual(report["updates"]["status"], "unknown")

    def test_missing_mode_keeps_requirements_but_does_not_invent_an_installation(self):
        report = versions.collect_versions(self.root, None, self.selected, self.observed, project=self.project)
        self.assertIsNone(report["mode"])
        for name, component in report["components"].items():
            self.assertEqual(component["required_commit"], self.manifest["components"][name]["commit"])
            self.assertEqual(component["status"], "unknown")
            for image in component["images"].values():
                self.assertEqual(image, {"selected": None, "observed": None, "status": "unknown"})

    def test_matching_update_changes_requirements_but_is_still_only_a_declaration(self):
        record = self.update_record()
        self.write(".last-update.json", record)
        report = self.collect()
        self.assertEqual(report["update_record"]["status"], "ok")
        for name, component in report["components"].items():
            self.assertEqual(component["required_commit"], "b" * 40)
            self.assertEqual(component["declared_commit"], "b" * 40)
            self.assertEqual(component["checkout_manifest_commit"], self.manifest["components"][name]["commit"])
            self.assertEqual(component["requirement_source"], "completed_update")
            self.assertIsNone(component["installed_commit"])

    def test_stale_or_wrong_update_evidence_is_not_reused(self):
        mutators = (
            lambda record: record.update(status="failed"),
            lambda record: record.update(phase="applying"),
            lambda record: record.update(project="different-project"),
            lambda record: record.update(mode="mapless"),
            lambda record: record.update(schema_version=True),
            lambda record: record["candidate"]["images"].update(runner="sha256:" + "e" * 64),
            lambda record: record["candidate"]["components"].update(gate="not-a-commit"),
            lambda record: record["candidate"].update(public_origin="https://remote.invalid:8443"),
            lambda record: record["baseline_images"].update(db="sha256:" + "f" * 64),
            lambda record: record.update(finished_at=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat()),
            lambda record: record.update(finished_at="2026-01-01T00:00:00"),
        )
        for mutate in mutators:
            with self.subTest(mutate=mutate):
                record = self.update_record()
                mutate(record)
                self.write(".last-update.json", record)
                report, declaration = versions._update_declaration(self.root, "full", self.project, self.selected)
                self.assertEqual(report["status"], "unknown")
                self.assertIsNone(declaration)

    def test_update_requires_validated_project_and_no_pending_operation(self):
        self.write(".last-update.json", self.update_record())
        report, declaration = versions._update_declaration(self.root, "full", None, self.selected)
        self.assertEqual(report["status"], "unknown")
        self.assertIsNone(declaration)
        (self.root / ".update-state.json").write_text("pending", encoding="ascii")
        report, declaration = versions._update_declaration(self.root, "full", self.project, self.selected)
        self.assertEqual(report["status"], "unknown")
        self.assertIsNone(declaration)

    def test_old_matching_update_is_historical_identity_not_current_update_availability(self):
        record = self.update_record()
        record.update(started_at="2020-01-01T00:00:00+00:00", finished_at="2020-01-01T00:10:00+00:00")
        self.write(".last-update.json", record)
        report = self.collect()
        self.assertEqual(report["update_record"]["status"], "ok")
        self.assertEqual(report["update_record"]["finished_at"], "2020-01-01T00:10:00+00:00")
        self.assertEqual(report["updates"]["status"], "unknown")

    def test_mapless_marks_map_and_infrastructure_not_applicable(self):
        self.write(".last-update.json", self.update_record("mapless"))
        report = self.collect("mapless")
        self.assertEqual(report["update_record"]["status"], "ok")
        self.assertEqual(report["components"]["map"]["status"], "not_applicable")
        self.assertIsNone(report["components"]["map"]["required_commit"])
        self.assertEqual(report["components"]["map"]["images"], {})
        self.assertTrue(all(item["status"] == "not_applicable" for item in report["infrastructure"].values()))
        self.assertEqual(report["components"]["gate"]["declared_commit"], "b" * 40)

    def test_image_drift_is_failure_and_unobserved_image_is_unknown(self):
        self.observed["api"]["Id"] = "sha256:" + "f" * 64
        self.observed.pop("runner")
        report = self.collect()
        self.assertEqual(report["components"]["map"]["status"], "fail")
        self.assertEqual(report["components"]["map"]["images"]["api"]["status"], "fail")
        self.assertEqual(report["components"]["runner"]["images"]["runner"]["status"], "unknown")

    def test_no_raw_docker_or_manifest_secrets_are_reported(self):
        secret = "sensitive-value-must-not-appear"
        self.observed["runner"].update(Config={"Env": ["KEY=" + secret],
                                               "Labels": {"org.opencontainers.image.revision": secret}})
        self.manifest["notes"] = secret
        self.write("versions.json", self.manifest)
        record = self.update_record()
        record.update(backup="/private/" + secret, rehearsal="/private/" + secret)
        self.write(".last-update.json", record)
        self.assertNotIn(secret, json.dumps(self.collect()))

    def test_published_database_config_requirement_is_separate_from_image_index_identity(self):
        self.manifest["images"] = {"db": {
            "reference": "ghcr.io/vardrsec/vardrsec-db@sha256:" + "a" * 64,
            "config_id": "sha256:" + "b" * 64,
            "platform": "linux/amd64", "inputs": {},
        }}
        self.write("versions.json", self.manifest)
        report = self.collect()
        database = report["infrastructure"]["db"]
        self.assertEqual(database["required_config_id"], "sha256:" + "b" * 64)
        self.assertEqual(database["selected"], self.selected["db"])
        self.assertEqual(database["status"], "ok")
        self.assertEqual(database["required_config_status"], "unknown")

    def test_duplicate_invalid_or_linked_manifest_does_not_become_valid(self):
        (self.root / "versions.json").write_text('{"schema_version":1,"schema_version":1}', encoding="ascii")
        self.assertEqual(versions._manifest(self.root)[0]["status"], "fail")
        (self.root / "versions.json").unlink()
        target = self.root / "other.json"
        target.write_text(json.dumps(self.manifest), encoding="utf-8")
        try:
            (self.root / "versions.json").symlink_to(target)
        except OSError:
            self.skipTest("This platform does not allow symlink creation")
        self.assertEqual(versions._manifest(self.root)[0]["status"], "fail")

    def test_bounded_reader_rejects_hardlinks_and_oversize_input(self):
        path = self.root / "metadata"
        path.write_bytes(b"x" * 10)
        with self.assertRaises(ValueError):
            versions._read(path, limit=9)
        link = self.root / "linked"
        os.link(path, link)
        with self.assertRaises(ValueError):
            versions._read(link)

    def test_legacy_restoration_without_version_or_git_reports_unknown(self):
        (self.root / "VERSION").unlink()
        with patch.object(versions, "_git", side_effect=ValueError("private details")):
            report = self.collect()
        self.assertEqual(report["distribution"]["status"], "unknown")
        self.assertIsNone(report["distribution"]["revision"])
        self.assertNotIn("private details", json.dumps(report))

    def test_modified_checkout_is_not_called_clean(self):
        with patch.object(versions, "_git", side_effect=[str(self.root), "a" * 40, "M versions.json"]):
            report = self.collect()
        self.assertEqual(report["distribution"]["status"], "warn")
        self.assertEqual(report["distribution"]["checkout_state"], "modified")

    def test_git_is_local_and_ignores_inherited_routing_without_index_writes(self):
        self.git.stop()
        with (patch.dict(os.environ, {"GIT_DIR": "/other", "GIT_WORK_TREE": "/other", "GIT_CONFIG_PARAMETERS": "secret"}),
              patch.object(versions.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "public", "")) as run):
            self.assertEqual(versions._git(self.root, "rev-parse", "HEAD"), "public")
        args, kwargs = run.call_args
        self.assertIn("--no-optional-locks", args[0])
        self.assertIn("core.fsmonitor=false", args[0])
        self.assertNotIn("GIT_DIR", kwargs["env"])
        self.assertNotIn("GIT_CONFIG_PARAMETERS", kwargs["env"])
        self.assertEqual(kwargs["env"]["GIT_OPTIONAL_LOCKS"], "0")
        self.assertEqual(kwargs["timeout"], 5)
        self.assertFalse(kwargs.get("shell", False))

    def test_reporting_does_not_change_installation_files(self):
        self.write(".last-update.json", self.update_record())
        before = {path.name: (path.read_bytes(), path.stat().st_mtime_ns)
                  for path in self.root.iterdir() if path.is_file()}
        self.collect()
        after = {path.name: (path.read_bytes(), path.stat().st_mtime_ns)
                 for path in self.root.iterdir() if path.is_file()}
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
