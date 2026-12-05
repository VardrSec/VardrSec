"""Transfer only each pinned commit and its checked-in tree between hosted CI jobs."""
import argparse
import json
from pathlib import Path
import re
import subprocess

REPOSITORIES = {"map": "VardrMap", "runner": "VardrRunner", "gate": "VardrGate"}


def git(repo, *args, **kwargs):
    return subprocess.run(["git", "-C", str(repo), *args], check=True,
                          stdout=kwargs.pop("stdout", subprocess.PIPE), **kwargs).stdout


def pinned_objects(repo, revision):
    if git(repo, "cat-file", "-t", revision).strip() != b"commit":
        raise ValueError("Pin must identify a commit")
    objects = {revision.encode(), git(repo, "rev-parse", revision + "^{tree}").strip()}
    for line in git(repo, "ls-tree", "-rt", "--format=%(objecttype) %(objectname)", revision).splitlines():
        kind, oid = line.split()
        if kind not in (b"tree", b"blob"):
            raise ValueError("Pinned source contains an unsupported Git link")
        objects.add(oid)
    return objects


def transfer(mode, manifest, source, destination):
    pins = json.loads(manifest.read_text(encoding="utf-8"))["components"]
    destination.mkdir(mode=0o700)
    if mode == "restore" and {p.name for p in source.iterdir()} != {n + ".pack" for n in REPOSITORIES}:
        raise ValueError("Unexpected component input files")
    for name, repository in REPOSITORIES.items():
        item = pins[name]
        revision = item["commit"]
        if item["repository"] != "VardrSec/" + repository or not re.fullmatch("[0-9a-f]{40}", revision):
            raise ValueError("Unexpected repository or pin for " + name)
        if mode == "pack":
            repo = source / (name + ".git")
            objects = pinned_objects(repo, revision)
            with (destination / (name + ".pack")).open("xb") as output:
                git(repo, "pack-objects", "--stdout", input=b"\n".join(sorted(objects)) + b"\n", stdout=output)
        else:
            repo = destination / (name + ".git")
            subprocess.run(["git", "init", "--quiet", "--bare", str(repo)], check=True)
            (repo / "shallow").write_bytes(revision.encode() + b"\n")
            with (source / (name + ".pack")).open("rb") as pack:
                git(repo, "index-pack", "--stdin", stdin=pack)
            expected = pinned_objects(repo, revision)
            present = git(repo, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)").splitlines()
            if expected != set(present):
                raise ValueError("Unexpected objects in " + name + " input")
            git(repo, "update-ref", "refs/heads/pinned", revision)
            git(repo, "symbolic-ref", "HEAD", "refs/heads/pinned")
            git(repo, "fsck", "--strict", "--no-reflogs")
    if mode == "restore":
        # Register the local mirrors only after all three packs passed.
        for name, repository in REPOSITORIES.items():
            mirror = (destination / (name + ".git")).resolve().as_uri()
            git(destination, "config", "--global", "url." + mirror + ".insteadOf",
                "https://github.com/VardrSec/" + repository + ".git")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("pack", "restore"))
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    transfer(args.mode, Path("versions.json"), args.source, args.destination)
