"""Regression coverage for conservative reuse of full candidate checks."""

from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/ci"))
from pr_candidate_reuse import JOB, MARKER, REPOSITORY, WORKFLOW, previous_candidate


class CandidateReuseTests(unittest.TestCase):
    def setUp(self):
        self.merged, self.base, self.tree, self.head = (ch * 40 for ch in "abcd")
        self.pr = {"number": 12, "merge_commit_sha": self.merged, "merged_at": "2026-12-08T05:30:00Z",
                   "base": {"ref": "main", "repo": {"full_name": REPOSITORY}},
                   "head": {"sha": self.head, "repo": {"full_name": REPOSITORY}}}
        self.run = {"id": 42, "run_attempt": 1, "path": WORKFLOW, "event": "pull_request",
                    "head_sha": self.head, "head_repository": {"full_name": REPOSITORY},
                    "pull_requests": [{"number": 12, "head": {"sha": self.head},
                                       "base": {"ref": "main", "sha": self.base}}],
                    "status": "completed", "conclusion": "success", "updated_at": "2026-12-08T05:20:00Z"}
        self.job = {"name": JOB, "conclusion": "success", "steps": [
            {"name": MARKER + self.tree, "conclusion": "success"}]}
        self.data = [[self.pr], {"workflow_runs": [self.run]}, {"jobs": [self.job]}]

    def reuse(self):
        values = iter(self.data)
        return previous_candidate(lambda path: next(values), self.merged, self.base, self.tree)

    def test_exact_completed_candidate_is_reusable(self):
        self.assertTrue(self.reuse())

    def test_different_tree_or_skipped_marker_is_not_reusable(self):
        self.job["steps"][0]["name"] = MARKER + "e" * 40
        self.assertFalse(self.reuse())
        self.job["steps"][0] = {"name": MARKER + self.tree, "conclusion": "skipped"}
        self.assertFalse(self.reuse())

    def test_latest_failed_or_unfinished_run_cannot_reuse_earlier_success(self):
        latest = deepcopy(self.run)
        latest.update(id=43, conclusion="failure")
        self.data[1]["workflow_runs"].append(latest)
        self.assertFalse(self.reuse())
        latest.update(status="in_progress", conclusion=None)
        self.assertFalse(self.reuse())

    def test_wrong_base_or_fork_cannot_reuse(self):
        self.run["pull_requests"][0]["base"]["sha"] = "f" * 40
        self.assertFalse(self.reuse())
        self.run["pull_requests"][0]["base"]["sha"] = self.base
        self.pr["head"]["repo"]["full_name"] = "fork/VardrSec"
        self.assertFalse(self.reuse())

    def test_post_merge_completion_and_missing_metadata_are_not_reusable(self):
        self.run["updated_at"] = "2026-12-08T05:31:00Z"
        self.assertFalse(self.reuse())
        self.run["updated_at"] = "2026-12-08T05:20:00Z"
        self.run["pull_requests"] = []
        self.assertFalse(self.reuse())
        self.assertFalse(previous_candidate(lambda path: {}, self.merged, self.base, self.tree))
        def unavailable(path):
            raise OSError("unavailable")
        self.assertFalse(previous_candidate(unavailable, self.merged, self.base, self.tree))

    def test_candidate_job_must_succeed(self):
        self.job["conclusion"] = "failure"
        self.assertFalse(self.reuse())
        self.job["conclusion"] = "skipped"
        self.assertFalse(self.reuse())
