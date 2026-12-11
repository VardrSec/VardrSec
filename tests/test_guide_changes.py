"""Exercise the guide-only classifier with the two-parent checkout Actions provides."""

from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/ci"))
import guide_changes as selector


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

    def database_manifest(self):
        components = {}
        for name, repo in (("map", "VardrMap"), ("runner", "VardrRunner"), ("gate", "VardrGate")):
            components[name] = {"repository": f"VardrSec/{repo}", "commit": "a" * 40,
                                "review": f"https://github.com/VardrSec/{repo}/pull/1"}
            if name != "gate":
                components[name]["readiness_contract"] = 1
        return {"schema_version": 1, "status": "development", "distribution_release": None,
                "runnable": False, "images": {}, "components": components, "source_installation": True}

    def database_base(self):
        manifest = self.database_manifest()
        self.write("versions.json", json.dumps(manifest))
        self.commit("manifest")
        return manifest, self.git("rev-parse", "HEAD")

    def test_component_pins_preserve_integration_without_independent_database_qualification(self):
        manifest, base = self.database_base()
        for name in ("map", "runner", "gate"):
            with self.subTest(component=name):
                self.git("reset", "--hard", base)
                changed = self.database_manifest()
                changed["components"][name]["commit"] = "b" * 40
                changed["components"][name]["review"] = changed["components"][name]["review"][:-1] + "2"
                self.write("versions.json", json.dumps(changed))
                self.write("runner_connection.py")
                self.write("docs/installation.md")
                self.commit("pin and host lifecycle")
                result = self.outputs(base, self.git("rev-parse", "HEAD"))
                self.assertEqual(result["run_database_qualification"], "false")
                for check in ("python", "compose", "images", "network", "native_trust", "account"):
                    self.assertEqual(result["run_" + check], "true")

    def test_verified_pull_request_merge_skips_only_the_independent_database_qualification(self):
        self.git("switch", "main")
        manifest, base = self.database_base()
        self.git("switch", "topic")
        self.git("reset", "--hard", base)
        manifest["components"]["map"]["commit"] = "b" * 40
        self.write("versions.json", json.dumps(manifest))
        self.commit("map pin")
        head = self.merge()
        result = self.outputs(base, head, "pull_request")
        self.assertEqual(result["run_database_qualification"], "false")
        for check in ("python", "compose", "images", "account"):
            self.assertEqual(result["run_" + check], "true")
        self.assertEqual(self.outputs(head, base, "pull_request")["run_database_qualification"], "true")

    def test_database_inputs_override_component_pin_skip(self):
        _, base = self.database_base()
        paths = ("db/Dockerfile", "qualification/kerberos-image/verify.sh",
                 "qualification/kerberos-vm/test_fixture.py", "qualification/database-libseccomp.sh",
                 "qualification/database-recipient/layer_sources.py", "compose.yaml",
                 "database_image.py", "database_release.py", "image_evidence.py", "source_notices.py",
                 "runtime_notice_evidence.py", "scripts/ci/database_bundle.py", "scripts/ci/database_bundle.sh",
                 ".github/actions/load-database/action.yml", ".github/workflows/database-cache.yml",
                 ".github/workflows/kerberos-image.yml", "scripts/ci/guide_changes.py")
        for path in paths:
            with self.subTest(path=path):
                self.git("reset", "--hard", base)
                changed = self.database_manifest()
                changed["components"]["map"]["commit"] = "b" * 40
                self.write("versions.json", json.dumps(changed))
                self.write(path)
                self.commit("pin and database input")
                self.assertEqual(self.outputs(base, self.git("rev-parse", "HEAD"))["run_database_qualification"], "true")

    def test_database_manifest_changes_and_unrecognized_manifest_run_qualification(self):
        _, base = self.database_base()
        for field, value in (("images", {"db": {"reference": "changed"}}),
                             ("schema_version", 2), ("runnable", True), ("unknown", True)):
            with self.subTest(field=field):
                self.git("reset", "--hard", base)
                changed = self.database_manifest()
                changed[field] = value
                self.write("versions.json", json.dumps(changed))
                self.commit("manifest change")
                self.assertEqual(self.outputs(base, self.git("rev-parse", "HEAD"))["run_database_qualification"], "true")
        for malformed in ("not JSON", '{"components": {}, "components": {}}', "[]"):
            with self.subTest(manifest=malformed):
                self.git("reset", "--hard", base)
                self.write("versions.json", malformed)
                self.commit("invalid manifest")
                self.assertEqual(self.outputs(base, self.git("rev-parse", "HEAD"))["run_database_qualification"], "true")

    def test_component_contract_change_and_removed_manifest_run_qualification(self):
        manifest, base = self.database_base()
        manifest["components"]["map"]["readiness_contract"] = 2
        self.write("versions.json", json.dumps(manifest))
        self.commit("contract change")
        self.assertEqual(self.outputs(base, self.git("rev-parse", "HEAD"))["run_database_qualification"], "true")
        (self.repo / "versions.json").unlink()
        self.commit("remove manifest")
        self.assertEqual(self.outputs(base, self.git("rev-parse", "HEAD"))["run_database_qualification"], "true")

    def test_contact_runtime_changes_keep_full_hosted_qualification(self):
        self.write("runner_connection.py")
        self.write("worker_host.py")
        self.write("distribution_health.py")
        self.write("tests/test_runner_connection.py")
        self.write("docs/installation.md")
        self.commit("contact helpers")
        result = self.outputs(self.base, self.merge(), "pull_request")
        self.assertEqual(result["local_first"], "false")
        self.assertEqual(result["local_first_toolkit"], "false")
        for check in ("python", "compose", "images", "network", "native_trust", "account"):
            self.assertEqual(result["run_" + check], "true")
        self.assertEqual(result["run_database_qualification"], "false")

    def test_component_pins_require_verified_non_runtime_diff(self):
        _, base = self.database_base()
        for name, path in (("map", b"backend/tests/test_models.py"),
                           ("runner", b"tests/test_config.py"),
                           ("gate", b"internal/model/model_test.go")):
            with self.subTest(component=name):
                self.git("reset", "--hard", base)
                manifest = self.database_manifest()
                manifest["components"][name]["commit"] = "b" * 40
                self.write("versions.json", json.dumps(manifest))
                self.write("tests/reviewed_manifest.py")
                self.commit("reviewed pin")
                result = self.outputs(base, self.git("rev-parse", "HEAD"))
                self.assertEqual(result["local_first"], "false")
                paths = {b"versions.json", b"tests/reviewed_manifest.py"}
                before = self.database_manifest()

                def manifest_bytes(*args):
                    return json.dumps(before if args[1].startswith(base) else manifest).encode()

                with patch.object(selector, "git", side_effect=manifest_bytes), \
                     patch.object(selector, "component_paths", return_value={path}) as compare:
                    self.assertEqual(selector.local_first_profile(paths, base, False, True),
                                     (True, name == "map"))
                    compare.assert_called_once_with(name, "a" * 40, "b" * 40)
                for changed in (None, {b"Dockerfile"}, {b"backend/routers/apikeys.py"},
                                {b"vardrrunner/tool_manifest.json"}, {b"go.mod"}):
                    with patch.object(selector, "git", side_effect=manifest_bytes), \
                         patch.object(selector, "component_paths", return_value=changed):
                        self.assertEqual(selector.local_first_profile(paths, base, False, True),
                                         (False, False))
                for check in ("images", "compose", "network"):
                    self.assertEqual(result["run_" + check], "true")

    def test_component_raw_diff_rejects_symlinks_gitlinks_and_unknown_records(self):
        header = b":100644 100644 abc def M\0"
        self.assertEqual(selector.regular_changed_paths(header + b"docs/guide.md\0"),
                         {b"docs/guide.md"})
        for bad in (b":100644 120000 abc def T\0docs/guide.md\0",
                    b":000000 160000 000 abc A\0docs/guide.md\0", header,
                    header + b"docs/guide.md"):
            self.assertIsNone(selector.regular_changed_paths(bad))
        self.assertEqual(selector.regular_changed_paths(b""), set())

    def test_component_fetch_failure_retains_full_qualification(self):
        with patch.object(selector.subprocess, "check_output", side_effect=subprocess.TimeoutExpired("git", 60)):
            self.assertIsNone(selector.component_paths("map", "a" * 40, "b" * 40))
        self.assertIsNone(selector.component_paths("unknown", "a" * 40, "b" * 40))

    def test_unknown_build_or_qualification_input_keeps_full_profile(self):
        _, base = self.database_base()
        for path in ("db/Dockerfile", "proxy/Dockerfile", "compose.yaml", "vardrsec.py",
                     "recovery.py", "updater.py", "uninstall.py", "new_helper.py",
                     "scripts/ci/guide_changes.py", ".github/workflows/compose.yml",
                     "qualification/native-runtime-SHA256SUMS", "tests/compose_acceptance.py"):
            with self.subTest(path=path):
                self.git("reset", "--hard", base)
                manifest = self.database_manifest()
                manifest["components"]["map"]["commit"] = "b" * 40
                self.write("versions.json", json.dumps(manifest))
                self.write(path)
                self.commit("mixed inputs")
                result = self.outputs(base, self.git("rev-parse", "HEAD"))
                self.assertEqual(result["local_first"], "false")
                self.assertEqual(result["local_first_toolkit"], "false")

    def test_invalid_manifest_and_manual_dispatch_keep_full_profile(self):
        manifest, base = self.database_base()
        for value in ("not JSON", json.dumps({**manifest, "images": {"db": {"reference": "changed"}}}),
                      json.dumps({**manifest, "unknown": True})):
            with self.subTest(value=value):
                self.git("reset", "--hard", base)
                self.write("versions.json", value)
                self.commit("changed manifest")
                result = self.outputs(base, self.git("rev-parse", "HEAD"))
                self.assertEqual(result["local_first"], "false")
                self.assertEqual(result["run_database_qualification"], "true")
        for event in ("workflow_dispatch", "pull_request"):
            result = self.outputs(base, base, event)
            self.assertEqual(result["local_first"], "false")
            self.assertEqual(result["local_first_toolkit"], "false")
            self.assertTrue(all(value == "true" for key, value in result.items() if key.startswith("run_")))

    def test_only_guides_defer_heavy_builds_not_selected_fixtures(self):
        self.write("docs/installation.md")
        self.commit("guide")
        result = self.outputs(self.base, self.git("rev-parse", "HEAD"))
        self.assertEqual(result["local_first"], "true")
        self.assertEqual(result["run_compose"], "true")
        self.assertEqual(result["run_account"], "true")
        self.assertEqual(result["run_native_trust"], "true")
        self.write("tests/reviewed_manifest.py")
        self.commit("manifest fixture without pin")
        self.assertEqual(self.outputs(self.base, self.git("rev-parse", "HEAD"))["local_first"], "false")
