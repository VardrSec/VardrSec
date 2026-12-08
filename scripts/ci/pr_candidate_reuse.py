"""Reuse completed PR candidate checks only for the exact merged source tree."""

from datetime import datetime
from http.client import HTTPSConnection
import json
import os
import re
import subprocess


REPOSITORY = "VardrSec/VardrSec"
WORKFLOW = ".github/workflows/compose.yml"
JOB = "candidate-validation / candidate"
MARKER = "Verified full candidate tree "


def sha(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{40}", value)) and value != "0" * 40


def positive_int(value):
    return type(value) is int and value > 0


def timestamp(value):
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("Expected a GitHub UTC timestamp")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def previous_candidate(api, merged, base, tree):
    """Return true only for a completed, same-repository, pre-merge full run."""
    if not all(sha(value) for value in (merged, base, tree)):
        return False
    try:
        pulls = api(f"commits/{merged}/pulls?per_page=20")
        matches = [p for p in pulls if p.get("merge_commit_sha") == merged
                   and p.get("merged_at") and p["base"]["ref"] == "main"
                   and p["base"]["repo"]["full_name"] == REPOSITORY
                   and p["head"]["repo"]["full_name"] == REPOSITORY]
        if len(matches) != 1:
            return False
        pr = matches[0]
        head = pr["head"]["sha"]
        if not sha(head) or not positive_int(pr["number"]):
            return False
        runs = api(f"actions/workflows/compose.yml/runs?event=pull_request&head_sha={head}&per_page=20")
        matching = [run for run in runs["workflow_runs"]
                    if run["path"] == WORKFLOW and run["event"] == "pull_request"
                    and run["head_sha"] == head
                    and run["head_repository"]["full_name"] == REPOSITORY
                    and any(p["number"] == pr["number"] and p["head"]["sha"] == head
                            and p["base"]["ref"] == "main" and p["base"]["sha"] == base
                            for p in run["pull_requests"])]
        if not matching or not all(positive_int(run["id"]) for run in matching):
            return False
        latest = max(matching, key=lambda run: run["id"])
        if (latest["status"] != "completed" or latest["conclusion"] != "success"
                or not positive_int(latest["run_attempt"])
                or timestamp(latest["updated_at"]) > timestamp(pr["merged_at"])):
            return False
        jobs = api(f"actions/runs/{latest['id']}/attempts/{latest['run_attempt']}/jobs?per_page=100")
        candidates = [job for job in jobs["jobs"] if job["name"] == JOB]
        if len(candidates) != 1 or candidates[0]["conclusion"] != "success":
            return False
        markers = [step for step in candidates[0]["steps"] if step["name"] == MARKER + tree]
        return len(markers) == 1 and markers[0]["conclusion"] == "success"
    except (KeyError, TypeError, ValueError, OSError):
        return False


def github_api(path):
    # No redirects, no arbitrary host, and no write permissions are needed.
    connection = HTTPSConnection("api.github.com", timeout=10)
    try:
        connection.request("GET", f"/repos/{REPOSITORY}/{path}", headers={
            "Authorization": "Bearer " + os.environ["GH_TOKEN"],
            "Accept": "application/vnd.github+json", "User-Agent": "VardrSec-CI",
        })
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("GitHub metadata unavailable")
        data = response.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            raise ValueError("GitHub metadata exceeds the comparison limit")
        return json.loads(data)
    finally:
        connection.close()


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL, timeout=10).decode().strip()


def reusable():
    if (os.environ.get("GITHUB_EVENT_NAME") != "push" or
            os.environ.get("GITHUB_REF") != "refs/heads/main" or
            os.environ.get("GITHUB_REPOSITORY") != REPOSITORY):
        return False
    head, base = os.environ.get("GITHUB_SHA"), os.environ.get("BASE_SHA")
    if not sha(head) or not sha(base):
        return False
    try:
        if git("rev-parse", "HEAD") != head or git("rev-parse", "HEAD^1") != base:
            return False
        # Validation-policy changes must exercise the updated policy independently.
        subprocess.run(["git", "diff", "--quiet", base, head, "--", ".github/", "scripts/ci/",
                        "qualification/", "db/", "proxy/", "compose.yaml"], check=True, timeout=10)
        return previous_candidate(github_api, head, base, git("rev-parse", "HEAD^{tree}"))
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        return False


if __name__ == "__main__":
    reuse = reusable()
    print("Exact pre-merge candidate verified." if reuse else "No equivalent full candidate verified; run normal validation.")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"reuse={str(reuse).lower()}\n")
