"""Open one reviewable PR for newer component main revisions."""

import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

DIST = "VardrSec/VardrSec"
MANIFEST = Path("versions.json")
COMPONENTS = {
    "map": "VardrSec/VardrMap",
    "runner": "VardrSec/VardrRunner",
    "gate": "VardrSec/VardrGate",
}


def run(*args, input_text=None):
    return subprocess.check_output(args, input=input_text, encoding="utf-8").strip()


def github(*args):
    return json.loads(run("gh", *args))


def valid_sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def refresh(manifest, lookup):
    updated = deepcopy(manifest)
    components = updated["components"]
    if set(components) != set(COMPONENTS):
        raise ValueError("Unexpected distribution component list.")
    for name, repository in COMPONENTS.items():
        component = components[name]
        old = component["commit"]
        if component["repository"] != repository or not valid_sha(old):
            raise ValueError(f"Invalid existing pin for {name}.")
        changes = lookup(repository, old)
        if changes:
            component.update(changes)
    return updated


def lookup(repository, old):
    root = f"repos/{repository}"
    latest = github("api", f"{root}/commits/main")["sha"]
    if not valid_sha(latest):
        raise ValueError(f"Invalid main revision for {repository}.")
    if latest == old:
        return None
    comparison = github("api", f"{root}/compare/{old}...{latest}?per_page=1")
    if comparison.get("status") != "ahead":
        raise ValueError(f"{repository} main does not descend from the current pin.")

    pulls = github("api", f"{root}/commits/{latest}/pulls")
    merged = [pull for pull in pulls if pull.get("merged_at")
              and pull.get("merge_commit_sha") == latest
              and pull.get("base", {}).get("ref") == "main"
              and type(pull.get("number")) is int and pull["number"] > 0]
    if len(merged) != 1:
        raise ValueError(f"{repository} main does not identify one matching merged PR.")
    return {"commit": latest, "review": f"https://github.com/{repository}/pull/{merged[0]['number']}"}


def publish(before, after):
    if run("git", "status", "--porcelain"):
        raise ValueError("Publication requires a clean checkout.")
    open_prs = github("pr", "list", "--repo", DIST, "--base", "main",
                      "--limit", "100", "--json", "number,files")
    if len(open_prs) == 100 or any(len(pr["files"]) >= 100 for pr in open_prs):
        raise ValueError("Could not rule out additional open manifest PRs.")
    for pr in open_prs:
        if any(file["path"] == str(MANIFEST) for file in pr["files"]):
            print(f"PR #{pr['number']} already updates the manifest.")
            return

    payload = json.dumps(after, indent=2) + "\n"
    snapshot = json.dumps(after, sort_keys=True, separators=(",", ":"))
    branch = "automation/component-pins-" + hashlib.sha256(snapshot.encode("utf-8")).hexdigest()[:24]
    previous = github("pr", "list", "--repo", DIST, "--base", "main", "--head", branch,
                      "--state", "all", "--limit", "1", "--json", "number")
    if previous:
        print(f"PR #{previous[0]['number']} already covered these pins.")
        return

    ref = "refs/heads/" + branch
    if run("git", "ls-remote", "--heads", "origin", ref):
        # A previous run may have pushed successfully before PR creation failed.
        run("git", "fetch", "--no-tags", "origin", ref)
        if (run("git", "rev-list", "--count", "HEAD..FETCH_HEAD") != "1"
                or run("git", "diff", "--name-only", "HEAD...FETCH_HEAD") != str(MANIFEST)
                or json.loads(run("git", "show", f"FETCH_HEAD:{MANIFEST}")) != after):
            raise ValueError("The existing automation branch differs from the expected update.")
    else:
        MANIFEST.write_text(payload, encoding="utf-8")
        run("git", "add", "--", str(MANIFEST))
        run("git", "commit", "-s", "-m", "Refresh distribution component pins")
        run("git", "push", "origin", f"HEAD:{ref}")

    changes = [
        f"- {name}: {before['components'][name]['commit'][:12]} to {after['components'][name]['commit'][:12]}"
        f" ([merged component PR]({after['components'][name]['review']}))"
        for name in COMPONENTS if before["components"][name] != after["components"][name]
    ]
    body = (
        "Propose new component main revisions. An independent reviewer must confirm the pins "
        "and update the reviewed manifest baseline before this draft is ready. "
        "The existing CI and review requirements apply.\n\n" + "\n".join(changes)
    )
    print(run("gh", "pr", "create", "--repo", DIST, "--base", "main", "--head", branch,
              "--draft", "--title", "Refresh distribution component pins", "--body-file", "-", input_text=body))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Print candidate pins without creating a branch or PR.")
    options = parser.parse_args()
    before = json.loads(MANIFEST.read_bytes())
    if before.get("status") != "development" or before.get("source_installation") is not True:
        raise ValueError("Automatic pin updates require the source development manifest.")
    after = refresh(before, lookup)
    if after == before:
        print("Component pins are current.")
    elif options.check:
        print(json.dumps(after, indent=2))
    else:
        if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_REPOSITORY") != DIST
                or os.environ.get("GITHUB_REF") != "refs/heads/main"
                or run("git", "remote", "get-url", "origin").removesuffix(".git") != f"https://github.com/{DIST}"
                or run("git", "rev-parse", "HEAD") != run(
                    "git", "ls-remote", "origin", "refs/heads/main"
                ).split()[0]):
            raise ValueError("Publication requires the canonical VardrSec main workflow. Use --check locally.")
        publish(before, after)


if __name__ == "__main__":
    main()
