"""Select CI work from a verified PR merge or the complete push range."""

import json
import re
import subprocess
import sys


# Release evidence, inventories and unrecognized paths still require full checks.
GUIDES = {
    b"README.md", b"CHANGELOG.md", b"docs/assessment-example.md",
    b"docs/database-roles.md", b"docs/encrypted-backups.md", b"docs/installation.md",
    b"docs/limitations.md", b"docs/local-managed-setup.md",
    b"docs/managed-worker-operator.md", b"docs/mapless.md", b"docs/networking.md",
    b"docs/platforms.md", b"docs/recovery.md", b"docs/updates.md",
}
CHECKS = ("python", "compose", "images", "network", "native_trust", "account")
SELECTOR_INPUTS = {
    b"scripts/ci/guide_changes.py", b"tests/test_guide_changes.py",
    b".github/workflows/guide-changes.yml",
}
NATIVE_TESTS = {
    b"tests/test_native_trust_download.py", b"tests/test_ubuntu_trust.py",
    b"tests/test_uninstall_trust.py", b"tests/test_windows_trust.py",
}
WORKFLOW_CHECKS = {
    b"ci.yml": (), b"secrets.yml": (), b"source-release.yml": (),
    b"account-setup.yml": ("account",), b"native-trust.yml": ("native_trust",),
    b"compose.yml": ("compose",), b"image-evidence.yml": ("images",),
    b"tool-network.yml": ("network",),
    b"database-cache.yml": ("compose", "images"),
    b"component-inputs.yml": ("compose", "images", "network"),
    b"database-export.yml": ("compose", "images"),
    b"kerberos-image.yml": ("compose", "images"),
    b"kerberos-vm.yml": ("compose", "images"),
}


# Independent database qualification is separate from Compose integration.
# Include the recipe, producer/importer identity, and qualification harness.
DATABASE_INPUTS = {
    b".gitattributes", b".dockerignore", b"compose.yaml", b"vardrsec.py",
    b"installation_mode.py", b"database_image.py", b"database_release.py",
    b"image_evidence.py", b"source_notices.py", b"runtime_notice_evidence.py",
    b".github/workflows/kerberos-image.yml", b".github/workflows/database-cache.yml",
    b".github/workflows/database-export.yml", b".github/workflows/kerberos-vm.yml",
    b"qualification/database-libseccomp.sh", b"tests/test_acl_database_qualification.py",
    b"tests/test_runtime_notice_evidence.py", b"tests/database_bundle_acceptance.sh",
}
DATABASE_PREFIXES = (
    b"db/", b"qualification/kerberos-image/", b"qualification/kerberos-vm/",
    b"qualification/database-recipient/", b".github/actions/load-database/",
    b"scripts/ci/database_bundle.", b"tests/test_database_",
)


# Routine pin and contact-helper changes retain hosted fixtures and component
# checks; maintainers validate the affected live integration locally before merge.
LOCAL_FIRST_HOST = {
    b"runner_connection.py", b"worker_host.py", b"distribution_health.py",
    b"tests/test_runner_connection.py", b"tests/test_worker_host.py",
    b"tests/test_distribution_health.py",
}


def local_first_profile(paths, base, database_required):
    """Defer expensive qualification only for an explicit, reviewed scope."""
    if database_required:
        return False, False
    allowed = GUIDES | LOCAL_FIRST_HOST | {b".gitignore", b"versions.json"}
    if b"versions.json" in paths:
        allowed |= {b"tests/reviewed_manifest.py"}
    if not paths <= allowed:
        return False, False
    # Tool/network acceptance still builds the toolkit when its pins change.
    toolkit_unchanged = b"versions.json" not in paths or not any(
        component_changed(base, name) for name in ("runner", "gate"))
    return True, toolkit_unchanged


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def changed_paths(base, head, event="pull_request"):
    """A missing/rewritten range cannot justify skipping any validation."""
    if event not in ("pull_request", "push"):
        return None
    if any(not re.fullmatch(r"[0-9a-f]{40}", value) or value == "0" * 40
           for value in (base, head)):
        return None
    try:
        if event == "pull_request":
            if git("show", "-s", "--format=%P", "HEAD").split() != [base.encode(), head.encode()]:
                return None
        else:
            if git("rev-parse", "HEAD").strip() != head.encode():
                return None
            subprocess.run(["git", "merge-base", "--is-ancestor", base, head],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        diff = git("diff", "--no-renames", "--ignore-submodules=none", "--name-only",
                   "-z", base, "HEAD", "--")
        return set(diff.split(b"\0")[:-1]) or None
    except (OSError, subprocess.CalledProcessError):
        return None


def guide_only(base, head, event="pull_request"):
    paths = changed_paths(base, head, event)
    return paths is not None and paths <= GUIDES


def component_changed(base, component):
    try:
        before = json.loads(git("show", f"{base}:versions.json"))
        after = json.loads(git("show", "HEAD:versions.json"))
        return before["components"][component] != after["components"][component]
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError):
        return True


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate manifest key")
        result[key] = value
    return result


def manifest_without_component_pins(revision):
    """Only known component revision/review fields may be ignored."""
    data = json.loads(git("show", f"{revision}:versions.json"), object_pairs_hook=unique_object)
    if (not isinstance(data, dict) or set(data) != {
            "schema_version", "status", "distribution_release", "runnable", "images",
            "components", "source_installation"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or data["status"] != "development" or data["distribution_release"] is not None
            or data["runnable"] is not False or data["source_installation"] is not True
            or not isinstance(data["images"], dict) or set(data["images"]) - {"db"}):
        raise ValueError("Unrecognized distribution manifest")
    expected = {"map": "VardrSec/VardrMap", "runner": "VardrSec/VardrRunner", "gate": "VardrSec/VardrGate"}
    components = data["components"]
    if not isinstance(components, dict) or set(components) != set(expected):
        raise ValueError("Unrecognized component manifest")
    for name, repository in expected.items():
        item = components[name]
        fields = {"repository", "commit", "review"}
        if name != "gate":
            fields.add("readiness_contract")
        if (not isinstance(item, dict) or set(item) != fields or item["repository"] != repository
                or not isinstance(item["commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", item["commit"])
                or not isinstance(item["review"], str)
                or not re.fullmatch(r"https://github\.com/" + re.escape(repository) + r"/pull/[1-9][0-9]*", item["review"])
                or (name != "gate" and (type(item["readiness_contract"]) is not int
                                        or item["readiness_contract"] != 1))):
            raise ValueError("Unrecognized component pin")
        del item["commit"], item["review"]
    # Preserve every non-pin value, including the full database release record.
    # Canonical JSON comparison also distinguishes booleans from integers.
    return json.dumps(data, sort_keys=True, allow_nan=False)


def database_qualification_required(paths, base):
    if paths is None or paths & (SELECTOR_INPUTS | DATABASE_INPUTS):
        return True
    if any(path.startswith(DATABASE_PREFIXES) for path in paths):
        return True
    if b"versions.json" not in paths:
        return False
    try:
        return manifest_without_component_pins(base) != manifest_without_component_pins("HEAD")
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError):
        return True


def select_checks(base, head, event="pull_request"):
    paths = changed_paths(base, head, event)
    if paths is None or paths & SELECTOR_INPUTS:
        return {"guide_only": False, "local_first": False, "local_first_toolkit": False,
                "run_database_qualification": True,
                **{f"run_{name}": True for name in CHECKS}}
    database_required = database_qualification_required(paths, base)
    local_first, local_first_toolkit = local_first_profile(paths, base, database_required)
    result = {"guide_only": paths <= GUIDES, "local_first": local_first,
              "local_first_toolkit": local_first_toolkit,
              "run_database_qualification": database_required,
              **{f"run_{name}": False for name in CHECKS}}

    def select(*names):
        for name in names:
            result[f"run_{name}"] = True

    if paths & {b"README.md", b"docs/installation.md", b"docs/local-managed-setup.md"}:
        select("compose", "account", "native_trust")
    if paths & {b"docs/mapless.md", b"docs/recovery.md", b"docs/updates.md"}:
        select("compose")

    for path in paths - GUIDES:
        if path == b".gitignore":
            continue
        if path == b"scripts/ci/component_inputs.py" or path.startswith(b".github/actions/component-sources/"):
            select("network")
        select("python")
        if path == b"versions.json":
            select("compose", "images", "native_trust", "network")
            if component_changed(base, "map"):
                select("account")
        elif path.startswith(b".github/workflows/"):
            names = WORKFLOW_CHECKS.get(path.rsplit(b"/", 1)[1], CHECKS)
            select(*names)
        elif path in NATIVE_TESTS or path.startswith((b"tests/native_trust/", b"tests/test_powershell_")):
            select("native_trust")
        elif path.startswith((b"db/", b"proxy/", b"qualification/", b"docs/",
                              b"scripts/release/", b"scripts/ci/", b".github/actions/")):
            select("compose", "images")
        elif path in {b"LICENSE", b"NOTICE", b"NOTICE.source-patches.txt",
                      b"image_evidence.py", b"license_evidence.py", b"source_notices.py",
                      b"source_release.py", b"python_source_delivery.py", b"runtime_notice_evidence.py"}:
            select("compose", "images")
        else:
            # New runtime modules (including health/probe/version reporting),
            # recovery code, acceptance tests and unknown paths keep full coverage.
            select(*CHECKS)
    return result


if __name__ == "__main__":
    if sys.argv[1:2] == ["--outputs"]:
        for name, value in select_checks(*sys.argv[2:]).items():
            print(f"{name}={str(value).lower()}")
    else:
        print("guide_only=" + str(guide_only(*sys.argv[1:])).lower())
