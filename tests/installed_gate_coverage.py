"""Check offline operation coverage using the Gate binary in an installed toolkit."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


def verify_installed_coverage(image):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("Expected an immutable installed image ID")

    expected = {
        "/health": (0, 0, 0),
        "/projects": (1, 0, 0),
        "/reports": (1, 1, 0),
        "/invoices": (1, 1, 1),
    }
    spec = {"openapi": "3.0.0", "info": {"title": "Offline coverage", "version": "1"},
            "paths": {path: {"get": {"responses": {"default": {"description": "Response"}}}}
                      for path in expected}}
    cases, results = [], []
    for name in ("projects", "reports", "invoices"):
        case = {
            "id": name,
            "request": {"method": "GET", "url": "https://offline.invalid/" + name},
            "identities": [{"id": "anonymous", "credential": {"type": "static_header"}}],
            "expected_access": [{"identity_id": "anonymous", "decision": "deny"}],
        }
        cases.append(case)
        if name == "projects":
            continue
        # Native Gate hashes each compact case object with its original key order.
        compact = json.dumps(case, separators=(",", ":")).encode()
        status, decision = (503, "inconclusive") if name == "reports" else (403, "denied")
        results.append({
            "test_case_id": name,
            "input_digest": "sha256-json-compact-v1:" + hashlib.sha256(compact).hexdigest(),
            "executions": [{"identity_id": "anonymous", "status_code": status}],
            "assessments": [{"identity_id": "anonymous", "execution_index": 0,
                             "expected_access": "deny", "decision": decision}],
            "findings": [],
        })

    with tempfile.TemporaryDirectory(prefix="vardrsec-offline-coverage-") as tmp:
        directory = Path(tmp)
        directory.chmod(0o755)  # The toolkit's unprivileged user reads synthetic files.
        for name, value in (("spec", spec), ("cases", cases), ("results", results)):
            path = directory / (name + ".json")
            path.write_text(json.dumps(value), encoding="utf-8")
            path.chmod(0o644)
        command = [
            "docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=bind,src={directory},dst=/inputs,readonly",
            "--entrypoint", "/usr/local/bin/vardrgate", image, "coverage",
            "--spec", "/inputs/spec.json", "--cases", "/inputs/cases.json",
        ]
        for supplied in (False, True):
            flags = ["--results", "/inputs/results.json"] if supplied else []
            result = subprocess.run(command + flags, check=True, stdout=subprocess.PIPE, timeout=60)
            report = json.loads(result.stdout)
            assert report["schema_version"] == 2 and report["results_supplied"] is supplied, report
            assert not report.get("unattributed_results") and not report.get("id_only_results"), report
            counts = tuple(report[k] for k in ("total", "defined_count", "executed_count", "conclusive_count"))
            assert counts == ((4, 3, 2, 1) if supplied else (4, 3, 0, 0)), report
            fields = ("defined_cases", "executed_cases", "conclusive_cases")
            rows = {(op["method"], op["path"]): tuple(op[k] for k in fields) for op in report["operations"]}
            assert len(report["operations"]) == len(expected) and rows == {
                ("GET", path): counts if supplied else (counts[0], 0, 0)
                for path, counts in expected.items()
            }, report
    return {key: report[key] for key in ("total", "defined_count", "executed_count",
                                         "conclusive_count", "operations")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="immutable Runner image ID from the installation")
    print(json.dumps(verify_installed_coverage(parser.parse_args().image), indent=2))
