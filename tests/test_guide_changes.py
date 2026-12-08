"""Exercise the guide-only classifier with the two-parent checkout Actions provides."""

from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest


CLASSIFIER = Path(__file__).resolve().parents[1] / "scripts/ci/guide_changes.py"


class GuideChangesTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.repo / "install.sh").write_text("base\n")
        self.commit("base")
        self.base = self.git("rev-parse", "HEAD")
        self.git("switch", "-qc", "topic")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def commit(self, message):
        self.git("add", "-A")
        self.git("-c", "commit.gpgSign=false", "commit", "-qm", message)

    def merge(self):
        head = self.git("rev-parse", "HEAD")
        self.git("switch", "-q", "main")
        self.git("-c", "commit.gpgSign=false", "merge", "--no-ff", "--no-edit", "topic")
        return head

    def classify(self, base, head):
        return subprocess.check_output(
            [sys.executable, str(CLASSIFIER), base, head], cwd=self.repo, text=True
        ).strip()

    def test_guide_only(self):
        (self.repo / "README.md").write_text("install guide\n")
        self.commit("guide")
        head = self.merge()
        self.assertEqual(self.classify(self.base, head), "guide_only=true")
        self.assertEqual(self.classify(head, self.base), "guide_only=false")

    def test_installer_rename_followed_by_guide_edit(self):
        self.git("mv", "install.sh", "README.md")
        self.commit("move installer")
        (self.repo / "CHANGELOG.md").write_text("guide update\n")
        self.commit("guide")
        self.assertEqual(self.classify(self.base, self.merge()), "guide_only=false")

    def test_release_inputs_under_docs(self):
        evidence = self.repo / "docs" / "release" / "sources.lock.json"
        evidence.parent.mkdir(parents=True)
        evidence.write_text("{}\n")
        (self.repo / "README.md").write_text("guide\n")
        self.commit("guide and source lock")
        self.assertEqual(self.classify(self.base, self.merge()), "guide_only=false")

    def outputs(self, base, head, event="push"):
        result = subprocess.check_output(
            [sys.executable, str(CLASSIFIER), "--outputs", base, head, event],
            cwd=self.repo, text=True,
        )
        return dict(line.split("=", 1) for line in result.splitlines())

    def write(self, path, text="changed\n"):
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def test_guide_merge_is_skipped_on_main_push(self):
        self.write("CHANGELOG.md")
        self.commit("guide")
        self.merge()
        result = self.outputs(self.base, self.git("rev-parse", "HEAD"))
        self.assertEqual(result["guide_only"], "true")
        self.assertTrue(all(value == "false" for key, value in result.items() if key.startswith("run_")))

    def test_ignore_rules_and_installation_guide_do_not_mask_runtime(self):
        self.write(".gitignore", "*.tmp\n")
        self.commit("ignore")
        def selected():
            flags = self.outputs(self.base, self.git("rev-parse", "HEAD"))
            return {key for key in flags if key.startswith("run_") and flags[key] == "true"}
        self.assertEqual(selected(), set())
        self.write("docs/installation.md")
        self.commit("setup guide")
        self.assertEqual(selected(), {"run_compose", "run_account", "run_native_trust"})
        self.write("connection_runtime.py")
        self.commit("onboarding")
        self.assertEqual(selected(), {"run_python", "run_compose", "run_images", "run_network",
                                      "run_account", "run_native_trust"})

    def test_push_includes_runtime_change_before_last_guide_commit(self):
        self.write("recovery.py")
        self.commit("runtime")
        self.write("README.md")
        self.commit("guide")
        result = self.outputs(self.base, self.git("rev-parse", "HEAD"))
        self.assertEqual(result["guide_only"], "false")
        self.assertEqual(result["run_compose"], "true")

    def test_phase_three_reporting_and_recovery_keep_runtime_coverage(self):
        paths = (
            "distribution_health.py", "distribution_probe.py", "distribution_version.py",
            "recovery.py", "tests/test_distribution_health.py", "tests/test_distribution_probe.py",
            "tests/test_distribution_version.py", "tests/test_reporting_recovery.py",
            "tests/compose_acceptance.py", "tests/recovery_acceptance.py",
        )
        for path in paths:
            with self.subTest(path=path):
                self.git("reset", "--hard", self.base)
                self.write(path)
                self.commit("runtime input")
                result = self.outputs(self.base, self.git("rev-parse", "HEAD"))
                for check in ("python", "compose", "images", "network", "native_trust"):
                    self.assertEqual(result["run_" + check], "true", (path, check))

    def test_reporting_change_is_selected_in_pr_merge_checkout(self):
        self.write("distribution_probe.py")
        self.commit("probe")
        head = self.merge()
        result = self.outputs(self.base, head, "pull_request")
        self.assertEqual(result["run_python"], "true")
        self.assertEqual(result["run_compose"], "true")

    def test_native_fixture_only_does_not_rebuild_containers(self):
        self.write("tests/native_trust/probe.cjs")
        self.commit("browser probe")
        result = self.outputs(self.base, self.git("rev-parse", "HEAD"))
        self.assertEqual(result["run_native_trust"], "true")
        self.assertEqual(result["run_compose"], "false")
        self.assertEqual(result["run_images"], "false")
        self.assertEqual(result["run_network"], "false")

    def test_database_change_preserves_image_and_compose_checks(self):
        self.write("db/Dockerfile")
        self.commit("database")
        result = self.outputs(self.base, self.git("rev-parse", "HEAD"))
        self.assertEqual(result["run_images"], "true")
        self.assertEqual(result["run_compose"], "true")
        self.assertEqual(result["run_native_trust"], "false")
        self.assertEqual(result["run_account"], "false")

    def test_only_changed_map_pin_selects_account_checks(self):
        manifest = {"components": {name: {"commit": "a" * 40} for name in ("map", "runner", "gate")}}
        self.write("versions.json", json.dumps(manifest))
        self.commit("initial pins")
        base = self.git("rev-parse", "HEAD")
        manifest["components"]["runner"]["commit"] = "b" * 40
        self.write("versions.json", json.dumps(manifest))
        self.commit("runner pin")
        self.assertEqual(self.outputs(base, self.git("rev-parse", "HEAD"))["run_account"], "false")
        manifest["components"]["map"]["commit"] = "c" * 40
        self.write("versions.json", json.dumps(manifest))
        self.commit("map pin")
        self.assertEqual(self.outputs(base, self.git("rev-parse", "HEAD"))["run_account"], "true")

    def test_missing_invalid_manual_or_empty_range_runs_every_check(self):
        for base, head, event in (
            ("", self.base, "push"), ("0" * 40, self.base, "push"),
            ("f" * 40, self.base, "push"), (self.base, self.base, "push"),
            (self.base, self.base, "workflow_dispatch"), (self.base, self.base, "pull_request"),
        ):
            with self.subTest(base=base, head=head, event=event):
                result = self.outputs(base, head, event)
                self.assertEqual(result["guide_only"], "false")
                self.assertTrue(all(value == "true" for key, value in result.items() if key.startswith("run_")))

    def test_source_rename_into_guide_retains_runtime_checks(self):
        self.git("mv", "install.sh", "README.md")
        self.commit("rename")
        self.assertEqual(self.outputs(self.base, self.git("rev-parse", "HEAD"))["run_compose"], "true")

    def test_unusual_new_runtime_path_is_not_treated_as_a_guide(self):
        self.write("new\nmodule.py" if os.name == "posix" else "new module.py")
        self.commit("new module")
        self.assertEqual(self.outputs(self.base, self.git("rev-parse", "HEAD"))["run_compose"], "true")
