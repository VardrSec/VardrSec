import json
from copy import deepcopy
from pathlib import Path
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from scripts.ci import refresh_component_pins as pins


class PinRefreshTests(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(Path("versions.json").read_bytes())
        self.repository = pins.COMPONENTS["map"]
        self.old = self.manifest["components"]["map"]["commit"]
        self.new = "a" * 40

    def test_update_preserves_fields_outside_the_changed_pin(self):
        update = {"commit": self.new, "review": f"https://github.com/{self.repository}/pull/12"}
        lookup = Mock(side_effect=[update, None, None])
        changed = pins.refresh(self.manifest, lookup)
        self.assertEqual(changed["components"]["map"], {**self.manifest["components"]["map"], **update})
        changed["components"]["map"] = self.manifest["components"]["map"]
        self.assertEqual(changed, self.manifest)
        lookup.assert_any_call(self.repository, self.old)

    @patch.object(pins, "github")
    def test_current_pin_requires_no_further_requests(self, github):
        github.return_value = {"sha": self.old}
        self.assertIsNone(pins.lookup(self.repository, self.old))
        github.assert_called_once()

    @patch.object(pins, "github")
    def test_future_pin_must_descend_and_have_matching_main_review(self, github):
        github.side_effect = [{"sha": self.new}, {"status": "diverged"}]
        with self.assertRaisesRegex(ValueError, "does not descend"):
            pins.lookup(self.repository, self.old)

        merge = {"merged_at": "2026-12-14", "merge_commit_sha": self.new, "base": {"ref": "main"}, "number": 12}
        github.side_effect = [{"sha": self.new}, {"status": "ahead"}, [dict(merge, merged_at=None)]]
        with self.assertRaisesRegex(ValueError, "matching merged PR"):
            pins.lookup(self.repository, self.old)

        github.side_effect = [{"sha": self.new}, {"status": "ahead"}, [merge]]
        self.assertEqual(pins.lookup(self.repository, self.old), {
            "commit": self.new, "review": f"https://github.com/{self.repository}/pull/12",
        })

    @patch.object(pins, "run", return_value="")
    @patch.object(pins, "github")
    def test_existing_manifest_pr_leaves_branch_and_review_alone(self, github, run):
        github.return_value = [{"number": 223, "files": [{"path": "versions.json"}]}]
        pins.publish(self.manifest, self.manifest)
        run.assert_called_once_with("git", "status", "--porcelain")
        github.assert_called_once()

    @patch.object(pins, "run", return_value="")
    @patch.object(pins, "github")
    def test_previously_closed_snapshot_is_not_reopened(self, github, run):
        github.side_effect = [[], [{"number": 222}]]
        pins.publish(self.manifest, self.manifest)
        run.assert_called_once_with("git", "status", "--porcelain")
        self.assertIn("all", github.call_args.args)

    @patch.object(pins, "run", return_value="")
    @patch.object(pins, "github", side_effect=[[], []])
    def test_new_snapshot_stages_only_manifest_and_pushes_only_automation_ref(self, github, run):
        updated = deepcopy(self.manifest)
        updated["components"]["map"]["commit"] = self.new
        with TemporaryDirectory() as directory:
            path = Path(directory) / "versions.json"
            with patch.object(pins, "MANIFEST", path):
                pins.publish(self.manifest, updated)
            self.assertEqual(json.loads(path.read_bytes()), updated)
            run.assert_any_call("git", "add", "--", str(path))

        pushes = [call.args for call in run.call_args_list if call.args[:2] == ("git", "push")]
        self.assertEqual(len(pushes), 1)
        self.assertRegex(pushes[0][3], r"^HEAD:refs/heads/automation/component-pins-[0-9a-f]{24}$")
        self.assertEqual(run.call_args.args[:3], ("gh", "pr", "create"))
        self.assertIn("main", run.call_args.args)
        self.assertIn(self.new[:12], run.call_args.kwargs["input_text"])
