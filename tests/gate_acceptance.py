"""Installed Gate workflow, invoked only by the disposable Compose acceptance."""

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time

from write_lifecycle import (
    delivery_snapshot,
    verify_delivery,
    verify_write,
    verify_write_traffic,
    write_case,
)

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "vardrsec-compose-review"
ARTIFACTS = ROOT / "artifacts" / "installed-gate"
TARGET = f"{PROJECT}-gate-fixture"
BROWSER = f"{PROJECT}-gate-browser"
TARGET_HOST = "gate-fixture.test"
ORIGIN = f"http://{TARGET_HOST}:8080"
CANARIES = ("disposable-private-response-canary", "disposable-response-cookie-canary")


def docker(*args, **kwargs):
    return subprocess.run(
        ["docker", *args],
        check=kwargs.pop("check", True),
        timeout=kwargs.pop("timeout", 60),
        **kwargs,
    )


def reviewed_cases():
    identities = [
        {
            "id": name,
            "role": "user",
            "tenant_id": "fixture-tenant",
            "credential": {
                "type": "bearer",
                "value_env": f"FIXTURE_{name.upper()}_TOKEN",
            },
            "preflight": {
                "url": ORIGIN + "/session",
                "expected_status": 200,
                "json_fields": {"user.id": name},
            },
        }
        for name in ("owner", "peer")
    ] + [
        {
            "id": "anonymous",
            "credential": {"type": "static_header", "header": "", "value": ""},
        }
    ]
    return [
        {
            "name": mode,
            "spec": {
                "id": "installed-" + mode,
                "identities": identities,
                "request": {
                    "method": "GET",
                    "url": f"{ORIGIN}/{mode}/records/42?view=full&include=owner",
                },
                "expected_access": [
                    {
                        "identity_id": i["id"],
                        "decision": "allow" if i["id"] == "owner" else "deny",
                    }
                    for i in identities
                ],
                "resource": {
                    "type": "record",
                    "object_id": "42",
                    "owner_identity": "owner",
                    "tenant_id": "fixture-tenant",
                },
                "deny_status": [401, 403, 404],
            },
        }
        for mode in ("vulnerable", "fixed", "unavailable")
    ] + [write_case(ORIGIN, identities)]


def observations():
    result = docker(
        "exec",
        TARGET,
        "python",
        "-c",
        "import urllib.request; print(urllib.request.urlopen('http://localhost:8080/observations').read().decode())",
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)["requests"]


def no_contact_queue(request, env, *, blocked_job=None):
    """Exercise the installed launcher only on the empty or denied fixture queue."""
    pending = [job["id"] for job in request("/jobs/pending")["jobs"]]
    if pending != ([] if blocked_job is None else [blocked_job]):
        raise AssertionError("Unexpected pending jobs in the disposable Full queue")

    # Preserve the blocked case's credential preflight. Its tool must not
    # contact a target, even if application-level target validation regresses.
    args = [
        sys.executable, str(ROOT / "vardrsec.py"), "runner", "--env", "VARDRRUNNER_ALLOW_PRIVATE_TARGETS",
    ]
    if blocked_job is not None:
        for name in ("FIXTURE_OWNER_TOKEN", "FIXTURE_PEER_TOKEN", "FIXTURE_READER_TOKEN"):
            args.extend(("--env", name))
    args.extend(("--", "jobs", "run"))
    if blocked_job is not None:
        args.append("--yes")
    environment = {
        **env, "COMPOSE_PROJECT_NAME": PROJECT, "VARDRRUNNER_ALLOW_PRIVATE_TARGETS": "0",
        "VARDRRUNNER_PROTECTED_NETWORKS": "0.0.0.0/0,::/0",
    }
    return subprocess.run(
        args, cwd=ROOT, env=environment,
        stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
        timeout=120, check=False,
    )


def create_fixture_network(name):
    """Create one disposable bridge that the installed core does not join."""
    existing = docker("network", "inspect", name, check=False, capture_output=True, text=True)
    if existing.returncode == 0:
        raise AssertionError("Disposable fixture network already exists")
    created = docker(
        "network", "create", "--driver", "bridge", "--internal",
        "--label", f"com.vardrsec.target-project={PROJECT}",
        "--label", "com.vardrsec.target-network=isolated",
        name, capture_output=True, text=True,
    )
    network_id = created.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{64}", network_id):
        docker("network", "rm", name, check=False, capture_output=True)
        raise AssertionError("Docker did not return a fixture network ID")
    return network_id


def fixture_addresses(network_name, network_id):
    """Bind grants to the launched target's exact address on its sole bridge."""
    result = docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", TARGET,
                    capture_output=True, text=True)
    networks = json.loads(result.stdout)
    if not isinstance(networks, dict) or set(networks) != {network_name}:
        raise AssertionError("Disposable target has unexpected network attachments")
    attachment = networks[network_name]
    if attachment.get("NetworkID") != network_id:
        raise AssertionError("Disposable target network changed")
    addresses = [attachment.get(name) for name in ("IPAddress", "GlobalIPv6Address")]
    addresses = [address for address in addresses if address]
    if not addresses or any(ipaddress.ip_address(value).is_unspecified for value in addresses):
        raise AssertionError("Disposable target has no usable address")
    return addresses


def fixture_contact_queue(request, env, job_id, network_name, addresses):
    """Run one queued case through the installed guard and exact target grant."""
    if [job["id"] for job in request("/jobs/pending")["jobs"]] != [job_id]:
        raise AssertionError("Unexpected pending jobs in the disposable Full queue")
    grant = {"job_id": job_id, "destinations": [
        {"address": address, "protocol": "tcp", "port": 8080} for address in addresses
    ]}
    with tempfile.TemporaryDirectory(prefix="vardrsec-gate-grant-") as private:
        grant_path = Path(private) / "grant.json"
        grant_path.write_text(json.dumps(grant), encoding="utf-8")
        grant_path.chmod(0o600)
        args = [
            sys.executable, str(ROOT / "vardrsec.py"), "runner",
            "--target-network", network_name, "--network-grant", str(grant_path),
            "--env", "VARDRRUNNER_ALLOW_PRIVATE_TARGETS",
            "--env", "FIXTURE_OWNER_TOKEN", "--env", "FIXTURE_PEER_TOKEN",
            "--env", "FIXTURE_READER_TOKEN", "--", "jobs", "run", "--yes",
        ]
        environment = {
            **env, "COMPOSE_PROJECT_NAME": PROJECT, "VARDRRUNNER_ALLOW_PRIVATE_TARGETS": "1",
            "VARDRRUNNER_PROTECTED_NETWORKS": "0.0.0.0/0,::/0",
        }
        return subprocess.run(
            args, cwd=ROOT, env=environment,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
            timeout=120, check=False,
        )


def verify_records(request, base, job_id, case_id, scenario, delivery=None):
    job = next(j for j in request(base + "/jobs")["jobs"] if j["id"] == job_id)
    assessment = job["assessment"]
    assert assessment and assessment["case_id"] == case_id
    evidence = request(base + f"/evidence?job_id={job_id}")["evidence"]
    scans = request(base + f"/scans?job_id={job_id}")["scans"]
    if scenario == "blocked":
        assert job["status"] == "failed" and assessment["status"] == "inconclusive"
        assert not scans
    else:
        assert job["status"] == "done", job.get("error_message")
        assert assessment["case_snapshot_verified"] is True
        name = "write" if scenario.startswith("write-") else scenario
        spec = next(c["spec"] for c in reviewed_cases() if c["name"] == name)
        expected_hash = hashlib.sha256(
            json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        assert assessment["case_hash"] == expected_hash
        assert assessment["preflight"]["status"] == "passed"
        assert assessment["candidate_findings"] == len(scans)
        assert len(evidence) == 5  # Session diagnostics plus resource executions.
        resource = [e for e in evidence if e["expected_decision"] in ("allow", "deny")]
        if scenario.startswith("write-"):
            verify_write(assessment, evidence, scenario)
            assert bool(scans) == (scenario == "write-vulnerable")
            assert all(s["status"] == "new" for s in scans)
        elif scenario == "unavailable":
            assert (
                assessment["status"] == "inconclusive"
                and assessment["inconclusive"] == 3
            )
            assert assessment["baseline_valid"] is False and not scans
        else:
            assert (
                assessment["status"] == "conclusive"
                and assessment["baseline_valid"] is True
            )
            if scenario == "vulnerable":
                assert {"potential_bola", "missing_authentication"} <= {
                    s["type"] for s in scans
                }
                assert all(s["status"] == "new" for s in scans)
            else:
                assert not scans
        assert {e["identity_id"] for e in resource} == {
            i["id"] for i in spec["identities"]
        }
    for row in evidence:
        assert (
            row["job_id"] == job_id and row["case_id"] == case_id and row["identity_id"]
        )
        assert hashlib.sha256(row["body"].encode()).hexdigest() == row["content_hash"]
        assert (row["finding_id"] or "") == (delivery or {}).get("links", {}).get(
            row["id"], ""
        )
    expected = {delivery["finding"]["id"]} if delivery else set()
    assert {f["id"] for f in request(base + "/findings")["findings"]} == expected
    events = request(f"/jobs/{job_id}/events")["events"]
    assert "policy_warning" in {e["kind"] for e in events}
    if scenario != "blocked":
        assert {"started", "running", "uploaded", "done"} <= {e["kind"] for e in events}
    return {
        "scenario": scenario,
        "job": job_id,
        "case": case_id,
        "status": job["status"],
        "assessment": assessment,
        "evidence": [{"id": e["id"], "hash": e["content_hash"]} for e in evidence],
        "candidates": len(scans),
    }, (job, evidence, scans, events)


def verify_authorization_surface(request, base):
    # Synthetic traffic capture uses the normal ingest API, not database seeding.
    csrf = request("/auth/local/session")["csrfToken"]
    for mode in ("vulnerable", "fixed", "unavailable"):
        request(base + "/api/exchanges", {
            "method": "GET", "url": f"{ORIGIN}/{mode}/records/42",
            "identity_label": "owner", "response_status": 503 if mode == "unavailable" else 200,
        }, csrf=csrf)
    coverage = request(base + "/api/coverage")
    operations = {op["path_template"]: op for op in coverage["operations"]}
    expected = {"vulnerable": "violation_candidate", "fixed": "conclusive", "unavailable": "inconclusive"}
    for mode, state in expected.items():
        op = operations[f"/{mode}/records/{{id}}"]
        assert op["state"] == state, op
        assert len(op["cases"]) == 1 and op["cases"][0]["executed"]
        assert op["cases"][0]["latest_job_id"]
        assert op["priority_reasons"]
    vulnerable = operations["/vulnerable/records/{id}"]
    assert vulnerable["candidates"]["open"] > 0 and vulnerable["candidate_evidence"]
    relationships = request(base + "/api/relationships")
    assert relationships["identity_conflicts"] == []
    assert any(h["endpoint_id"] == operations["/unavailable/records/{id}"]["endpoint_id"]
               and h["boundary"] == "same_tenant_peer" and h["status"] == "inconclusive"
               for h in relationships["hypotheses"])
    return expected


def run_gate_workflow(compose, request, key, password):
    sys.path.insert(0, str(ROOT))
    import recovery

    # This helper never runs against an arbitrary/default installation or target.
    containers = compose(
        "ps", "--format", "json", capture_output=True, text=True
    ).stdout
    assert containers.strip()
    assert {json.loads(row)["Project"] for row in containers.splitlines()} == {PROJECT}
    for name in (TARGET, BROWSER):
        assert not docker(
            "ps",
            "-a",
            "--filter",
            f"name=^/{name}$",
            "--format",
            "{{.ID}}",
            capture_output=True,
            text=True,
        ).stdout.strip(), f"Fixture already exists: {name}"
    engagement = next(
        e
        for e in request("/engagements")["programs"]
        if e["name"] == "Compose trusted HTTPS acceptance"
    )
    base = "/engagements/" + engagement["id"]
    # The engagement was created by the prior real browser journey.
    assert not request(base + "/jobs")["jobs"]
    assert request(base + "/evidence")["total"] == 0
    # Client, testing window, scope and written authorization are recorded by the
    # browser journey through the interface; nothing is seeded through the API.
    assert not request(base)["client_id"]
    assert not request(base + "/authorizations")
    assert not request(base)["scope"]["in"]
    tokens = {
        f"FIXTURE_{who.upper()}_TOKEN": secrets.token_urlsafe(32)
        for who in ("owner", "peer", "reader")
    }
    secret_values = [key, password, *tokens.values(), *CANARIES]
    env = {
        **os.environ,
        **tokens,
        "VARDRMAP_API_KEY": key,
        "FIXTURE_PASSWORD": password,
        "FIXTURE_ENGAGEMENT": engagement["id"],
        "FIXTURE_ORIGIN": ORIGIN,
        "FIXTURE_CASES": json.dumps(reviewed_cases()),
    }

    def no_secrets(value):
        text = value if isinstance(value, str) else json.dumps(value)
        assert all(secret not in text for secret in secret_values), (
            "Fixture secret/value escaped redaction"
        )

    def runner(*command):
        if command[:2] == ("jobs", "run"):
            raise AssertionError("Queued jobs require the installed guarded launcher")
        result = compose(
            "run",
            "--rm",
            "--no-deps",
            "-e",
            "VARDRRUNNER_ALLOW_PRIVATE_TARGETS=0",
            "-e",
            "FIXTURE_OWNER_TOKEN",
            "-e",
            "FIXTURE_PEER_TOKEN",
            "-e",
            "FIXTURE_READER_TOKEN",
            "runner",
            *command,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
        record_runner(result, command[0])

    def record_runner(result, label):
        no_secrets(result.stdout + result.stderr)
        (artifacts / f"runner-{scenario}-{label}.log").write_text(
            result.stdout + result.stderr, encoding="utf-8"
        )
        assert result.returncode == 0, (
            "Runner invocation failed; inspect sanitized fixture logs"
        )

    def verify_empty_queue():
        empty = no_contact_queue(request, env)
        record_runner(empty, "jobs")
        assert "No pending jobs." in empty.stdout

    artifacts = ARTIFACTS / ("run-" + secrets.token_hex(6))
    artifacts.mkdir(parents=True)
    fixture_network = f"{PROJECT}-gate-{secrets.token_hex(6)}"
    network_id = None
    target_addresses = None
    target_started = False
    browser = None
    deadline = None
    receipt = {"engagement": engagement["id"], "jobs": [], "rendered": []}
    approvals_recorded = False
    try:
        network_id = create_fixture_network(fixture_network)
        docker(
            "run",
            "-d",
            "--rm",
            "--name",
            TARGET,
            "--network",
            network_id,
            "--network-alias",
            TARGET_HOST,
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--mount",
            f"type=bind,source={ROOT / 'tests' / 'gate'},target=/fixture,readonly",
            "-e",
            "FIXTURE_OWNER_TOKEN",
            "-e",
            "FIXTURE_PEER_TOKEN",
            "-e",
            "FIXTURE_READER_TOKEN",
            "--entrypoint",
            "python",
            recovery.container(ROOT, "api", PROJECT)["Image"],
            "/fixture/target.py",
            env=env,
            capture_output=True,
            text=True,
        )
        target_started = True
        target_addresses = fixture_addresses(fixture_network, network_id)
        for attempt in range(30):
            try:
                assert observations() == []
                break
            except subprocess.CalledProcessError:
                if attempt == 29:
                    raise RuntimeError("Disposable target did not start") from None
                time.sleep(0.2)
        scenario = "initial-empty-queue"
        verify_empty_queue()
        assert request(base + "/jobs")["jobs"] == []
        assert request(base + "/evidence")["total"] == 0
        assert observations() == []
        browser = subprocess.Popen(
            [
                "docker",
                "run",
                "--rm",
                "-i",
                "--name",
                BROWSER,
                "--network",
                f"container:{PROJECT}-proxy-1",
                "--mount",
                f"type=bind,source={ROOT / 'trust'},target=/trust,readonly",
                "--mount",
                f"type=bind,source={artifacts},target=/artifacts",
                "-e",
                "FIXTURE_PASSWORD",
                "-e",
                "FIXTURE_ENGAGEMENT",
                "-e",
                "FIXTURE_ORIGIN",
                "-e",
                "FIXTURE_CASES",
                "vardrsec-browser:acceptance",
                "node",
                "gate.cjs",
            ],
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        deadline = threading.Timer(600, browser.kill)
        deadline.start()
        for line in browser.stdout:
            no_secrets(line)
            if not line.startswith("GATE_EVENT "):
                print(line.rstrip(), flush=True)
                continue
            event = json.loads(line.removeprefix("GATE_EVENT "))
            if event["type"] == "surface":
                surface_before = (request(base + "/jobs"), request(base + "/test-cases"), observations())
                receipt["authorization_surface"] = verify_authorization_surface(request, base)
                browser.stdin.write('{"continue":true}\n')
                browser.stdin.flush()
                continue
            if event["type"] == "surface-rendered":
                assert (request(base + "/jobs"), request(base + "/test-cases"), observations()) == surface_before
                receipt["boundary_draft_rendered"] = True
                print("PASS: installed authorization coverage, evidence-backed candidates and boundary draft UI; no case saved, job queued or target contacted", flush=True)
                browser.stdin.write('{"continue":true}\n')
                browser.stdin.flush()
                continue
            if event["type"] == "reviewed":
                # The UI-recorded setup must be what the backend now holds.
                recorded = request(base)
                assert recorded["client_id"] and recorded["starts_at"] and recorded["ends_at"]
                assert [i["value"] for i in recorded["scope"]["in"]] == [ORIGIN]
                records = request(base + "/authorizations")
                assert len(records) == 1
                assert records[0]["authorized_by"] == "Disposable target owner"
                assert records[0]["status"] == "active"
                assert len(event["cases"]) == 4
                receipt["cases"] = event["cases"]
                assert observations() == []
                continue
            if event["type"] == "rendered":
                receipt["rendered"].append(event["scenario"])
                continue
            if event["type"] == "repair":
                result = docker(
                    "exec",
                    TARGET,
                    "python",
                    "-c",
                    "import urllib.request; urllib.request.urlopen(urllib.request.Request('http://localhost:8080/control/fix', data=b''), timeout=5).read()",
                    capture_output=True,
                    text=True,
                )
                no_secrets(result.stdout + result.stderr)
                browser.stdin.write('{"continue":true}\n')
                browser.stdin.flush()
                continue
            if event["type"] in {"confirmed", "delivered"}:
                snapshot = delivery_snapshot(
                    request, base, event["finding"], event["report"]
                )
                no_secrets(snapshot)
                if event["type"] == "delivered":
                    assert (
                        snapshot["revisions"]["1"]
                        == receipt["delivery"]["revisions"]["1"]
                    )
                    verify_delivery(snapshot)
                else:
                    assert snapshot["finding"]["status"] == "triaged" and set(
                        snapshot["revisions"]
                    ) == {"1"}
                receipt["delivery"] = snapshot
                browser.stdin.write('{"continue":true}\n')
                browser.stdin.flush()
                continue
            assert event["type"] == "queued"
            scenario, jid = event["scenario"], event["job"]
            mark = observations()
            if not approvals_recorded:
                # v0.54.0 resolves Gate identity references only after an operator
                # approval bound to this disposable engagement and target origin.
                for who in ("owner", "peer", "reader"):
                    runner(
                        "credentials", "approve",
                        "--engagement", engagement["id"],
                        "--origin", ORIGIN,
                        "--env", f"FIXTURE_{who.upper()}_TOKEN",
                    )
                runner("credentials", "approvals")
                approvals_recorded = True
                assert observations() == mark  # Approval sends no target traffic.
            runner("doctor", "--platform", "--offline", "--json")
            job = next(j for j in request(base + "/jobs")["jobs"] if j["id"] == jid)
            assert job["status"] == "pending" and not job["assessment"]
            assert request(base + f"/evidence?job_id={jid}")["total"] == 0
            assert observations() == mark
            if scenario == "blocked":
                record_runner(no_contact_queue(request, env, blocked_job=jid), "jobs")
            else:
                record_runner(fixture_contact_queue(request, env, jid, fixture_network, target_addresses), "jobs")
            records, raw = verify_records(
                request, base, jid, event["case"], scenario, receipt.get("delivery")
            )
            no_secrets(raw)
            receipt["jobs"].append(records)
            contacted = observations()[len(mark) :]
            (artifacts / f"{scenario}-traffic.json").write_text(
                json.dumps(contacted, indent=2) + "\n", encoding="utf-8"
            )
            if scenario == "blocked":
                assert not contacted
            elif scenario.startswith("write-"):
                verify_write_traffic(contacted, scenario)
            else:
                assert len(contacted) == 5
                assert [r["path"] for r in contacted[:2]] == ["/session", "/session"]
                assert {r["identity"] for r in contacted[2:]} == {
                    "owner",
                    "peer",
                    "anonymous",
                }
                assert all(
                    r["path"] == f"/{scenario}/records/42?view=full&include=owner"
                    for r in contacted[2:]
                )
            print(
                f"PASS: installed {scenario} job; explicit execution, reviewed provenance, hashed redacted evidence and candidate-only results",
                flush=True,
            )
            peer = next(
                (
                    e
                    for e in raw[1]
                    if e["identity_id"] == "peer" and e["expected_decision"] == "deny"
                ),
                None,
            )
            browser.stdin.write(
                json.dumps({"continue": True, "evidence": peer["id"] if peer else None})
                + "\n"
            )
            browser.stdin.flush()
        assert browser.wait(timeout=20) == 0, "Installed browser workflow failed"
        assert receipt["rendered"] == [
            "blocked",
            "vulnerable",
            "fixed",
            "unavailable",
            "write-vulnerable",
            "write-fixed",
        ]
        assert receipt["boundary_draft_rendered"] is True
        assert len(receipt["jobs"]) == 6
        verify_delivery(receipt["delivery"])
        writes = [j for j in receipt["jobs"] if j["scenario"].startswith("write-")]
        assert (
            writes[0]["case"] == writes[1]["case"]
            and writes[0]["assessment"]["case_hash"]
            == writes[1]["assessment"]["case_hash"]
        )
        mark = observations()
        scenario = "empty-queue"
        verify_empty_queue()
        assert observations() == mark
        for record in receipt["jobs"]:
            retained, _ = verify_records(
                request,
                base,
                record["job"],
                record["case"],
                record["scenario"],
                receipt.get("delivery"),
            )
            assert retained == record
        print(
            "PASS: explicit empty-queue invocation sends no target requests or duplicate evidence"
        )
        no_secrets(receipt)
        (artifacts / "receipt.json").write_text(
            json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
        )
        return receipt
    finally:
        if deadline:
            deadline.cancel()
        try:
            if browser:
                docker("rm", "-f", BROWSER, check=False, capture_output=True)
                if browser.poll() is None:
                    browser.kill()
                browser.wait(timeout=10)
        finally:
            try:
                if target_started:
                    docker("rm", "-f", TARGET, check=False, capture_output=True)
            finally:
                if network_id is not None:
                    docker("network", "rm", network_id, capture_output=True, text=True)


def verify_retained(request, receipt):
    base = "/engagements/" + receipt["engagement"]
    for record in receipt["jobs"]:
        retained, _ = verify_records(
            request,
            base,
            record["job"],
            record["case"],
            record["scenario"],
            receipt.get("delivery"),
        )
        assert retained == record
    delivery = receipt["delivery"]
    current = delivery_snapshot(
        request, base, delivery["finding"]["id"], delivery["report"]
    )
    verify_delivery(current)
    assert current == delivery
    print(
        "PASS: installed assessments, evidence links, finding history and delivered report revisions retain their hashes"
    )


def run_mapless_workflow():
    """One explicit fixed Gate assessment on a fresh disposable Mapless install."""
    import asyncio
    import re
    import shlex
    import shutil
    import sys
    import tempfile
    from installed_gate_coverage import verify_installed_coverage
    from installed_mcp import verify_installed_mcp
    from installation_mode import MARKER
    from recovery import MAPLESS_FILES
    from ubuntu_installation import host

    host()
    assert shutil.which("script"), "The existing util-linux PTY is required"
    project = "vardrsec-mapless-review"
    private = Path(tempfile.mkdtemp(prefix="vardrsec-mapless-", dir=os.environ["RUNNER_TEMP"]))
    install = private / "installation"
    install.mkdir(mode=0o700)
    for name in MAPLESS_FILES:
        if name != MARKER:
            shutil.copy2(ROOT / name, install / name)
    target, issuer = project + "-gate-fixture", project + "-issuer"
    tokens = {f"FIXTURE_{who.upper()}_TOKEN": secrets.token_urlsafe(32)
              for who in ("owner", "peer", "reader")}
    env = {**os.environ, **tokens, "COMPOSE_PROJECT_NAME": project,
           "VARDRRUNNER_ALLOW_PRIVATE_TARGETS": "1",
           "VARDRRUNNER_WORKER_CREDENTIAL_ENV": "FIXTURE_OWNER_TOKEN,FIXTURE_PEER_TOKEN"}

    def no_secrets(value):
        text = value if isinstance(value, str) else json.dumps(value)
        assert all(secret not in text for secret in (*tokens.values(), *CANARIES))

    def invoke(*args, tty=False, timeout=120, expected_error=None):
        argv = [sys.executable, str(install / "vardrsec.py"), *args]
        if tty:
            argv = ["script", "-qec", shlex.join(argv), "/dev/null"]
        result = subprocess.run(argv, cwd=install, env=env, capture_output=True,
                                text=True, input="APPROVE\n" if tty else None, timeout=timeout)
        no_secrets(result.stdout + result.stderr)
        if expected_error is not None:
            assert result.returncode == 1, (args, result.returncode)
            assert expected_error in " ".join((result.stdout + result.stderr).split()), expected_error
            return
        if result.returncode:
            print(json.dumps({"mapless_returncode": result.returncode,
                              "stdout_tail": result.stdout[-4096:],
                              "stderr_tail": result.stderr[-4096:]}), flush=True)
            if "--controlled" in args:
                diagnostic = {"host_free_bytes": shutil.disk_usage(private).free}
                try:
                    diagnostic["target_request_count"] = len(traffic())
                except Exception:
                    diagnostic["target_observation"] = "unavailable"
                retained = re.search(r"retained container (vardrsec-invocation-[a-f0-9]{32})\b", result.stderr)
                if retained:
                    state = docker("inspect", "--format",
                                   '{"exit_code":{{.State.ExitCode}},"oom_killed":{{.State.OOMKilled}},"running":{{.State.Running}}}',
                                   retained[1], capture_output=True, text=True, check=False)
                    if state.returncode == 0:
                        diagnostic["container_state"] = json.loads(state.stdout)
                audit = subprocess.run(
                    [sys.executable, str(install / "vardrsec.py"), "runner", "--",
                     "audit", "list", "--engagement", workspace, "--json"],
                    cwd=install, env=env, capture_output=True, text=True, timeout=30)
                no_secrets(audit.stdout + audit.stderr)
                if audit.returncode == 0:
                    diagnostic["runs"] = [{key: row.get(key) for key in
                                            ("phase", "status", "pid", "failure_category", "failure_reason")}
                                           for row in json.loads(audit.stdout)[:4]]
                else:
                    diagnostic["audit_returncode"] = audit.returncode
                no_secrets(diagnostic)
                print(json.dumps(diagnostic, sort_keys=True), flush=True)
        assert result.returncode == 0, "Mapless command failed; retain private fixture evidence"
        return result.stdout

    def traffic():
        result = docker("exec", target, "python", "-c",
                        "import urllib.request;print(urllib.request.urlopen('http://localhost:8080/observations',timeout=2).read().decode())",
                        capture_output=True, text=True)
        return json.loads(result.stdout)["requests"]

    invoke("install", "--mapless", timeout=4800)
    assert not (install / ".env").exists() and not (install / "trust").exists()
    assert json.loads((install / MARKER).read_text())["mode"] == "mapless"
    base = ["compose", "-f", str(install / "compose.mapless.json"), "-p", project]
    cid = docker(*base, "ps", "-a", "-q", "runner", capture_output=True, text=True).stdout.strip()
    assert re.fullmatch(r"[a-f0-9]{64}", cid)
    image = docker("inspect", "--format", "{{.Image}}", cid, capture_output=True, text=True).stdout.strip()
    assert re.fullmatch(r"sha256:[a-f0-9]{64}", image)
    assert docker("inspect", "--format", "{{.State.Running}}", cid, capture_output=True, text=True).stdout.strip() == "false"
    selected = json.loads((install / ".active-images.mapless.json").read_text())
    assert selected["services"]["runner"]["image"] == image
    operation_coverage = verify_installed_coverage(image)
    workspace = json.loads(invoke("runner", "--", "workspace", "create", "Synthetic fixed Gate"))["workspace_id"]
    invoke("runner", "--authority-volume", issuer, "--", "workspace", "authority-init", workspace,
           "--output", "/issuer/assessment")
    inputs = private / "inputs"
    inputs.mkdir(mode=0o700)
    case = next(row["spec"] for row in reviewed_cases() if row["name"] == "fixed")
    (inputs / "case.json").write_text(json.dumps(case))
    (inputs / "execution.json").write_text(json.dumps({
        "timeout_seconds": 20, "max_response_bytes": 65536, "allow_private_targets": True}))
    authorized, exported = private / "authorized", private / "exported"
    invoke("runner", "--authority-volume", issuer, "--input-directory", str(inputs),
           "--output-directory", str(authorized), "--", "workspace", "authorize", workspace,
           "--authority", "/issuer/assessment", "--case", "/inputs/case.json",
           "--execution", "/inputs/execution.json", "--output", "/exports/bundle", "--expires-in", "900", tty=True)
    bundle = authorized / "bundle"
    assert {p.name for p in bundle.iterdir()} == {
        "approval.json", "contract.json", "plan.json", "case.json", "execution.json", "trust.json"}
    started, complete = False, False
    try:
        docker("run", "-d", "--rm", "--name", target, "--network", project + "_runner",
               "--network-alias", TARGET_HOST, "--user", "10001:10001", "--read-only",
               "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--mount",
               f"type=bind,source={ROOT / 'tests/gate'},target=/fixture,readonly",
               *[part for name in tokens for part in ("-e", name)], "--entrypoint", "python",
               image, "/fixture/target.py", env=env, capture_output=True, text=True)
        started = True
        deadline = time.monotonic() + 20
        while True:
            try:
                assert traffic() == []
                break
            except subprocess.CalledProcessError:
                assert time.monotonic() < deadline, "Synthetic target did not become ready"
                time.sleep(0.2)
        invoke("runner", "--controlled", "--input-directory", str(bundle), "--output-directory", str(exported),
               "--", "--env", "FIXTURE_OWNER_TOKEN", "--env", "FIXTURE_PEER_TOKEN",
               "--env", "VARDRRUNNER_ALLOW_PRIVATE_TARGETS")
        requests = traffic()
        assert len(requests) == 5 and all(row["method"] == "GET" for row in requests)
        assert [row["path"] for row in requests[:2]] == ["/session", "/session"]
        assert {row["identity"] for row in requests[2:]} == {"owner", "peer", "anonymous"}
        assert all(row["path"] == "/fixed/records/42?view=full&include=owner" for row in requests[2:])
        runs = json.loads(invoke("runner", "--", "audit", "list", "--engagement", workspace, "--json"))
        assert len(runs) == 1
        run = runs[0]
        assert run["phase"] == run["status"] == "done" and run["pid"] is None and run["upload_state"] == "not_applicable"
        assert run["command_profile"]["controlled"] is True and run["command_profile"]["local_worker"] is True
        assert re.fullmatch(r"native_done_ack:[a-f0-9]{64}", run["last_event"])
        paths = {name: exported / "result" / name for name in ("artifact.json", "audit.json", "manifest.json")}
        documents = {name: json.loads(path.read_text()) for name, path in paths.items()}
        no_secrets(documents)
        artifact, manifest = documents["artifact.json"], documents["manifest.json"]
        assert artifact["test_case_id"] == case["id"] and artifact["case_hash"] == hashlib.sha256(
            json.dumps(case, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        assert len(artifact["preflight"]) == 2 and all(row["status"] == "passed" for row in artifact["preflight"])
        assert len(artifact["executions"]) == len(artifact["assessments"]) == 3 and artifact["findings"] == []
        assert {row["identity_id"]: row["status_code"] for row in artifact["executions"]} == {"owner": 200, "peer": 403, "anonymous": 401}
        assert {row["identity_id"]: row["decision"] for row in artifact["assessments"]} == {"owner": "allowed", "peer": "denied", "anonymous": "denied"}
        assert documents["audit.json"]["runs"] == runs
        assert manifest["run_id"] == run["run_id"] and manifest["artifact_sha256"] == hashlib.sha256(paths["artifact.json"].read_bytes()).hexdigest()
        assert any(row.get("code") == "redacted_export" and row.get("source_artifact_sha256") == run["artifact_sha256"]
                   for row in manifest["warnings"])
        repeated = private / "reexported"
        invoke("runner", "--output-directory", str(repeated), "--", "audit", "export-run", run["run_id"], "--output", "/exports/result")
        assert all(path.read_bytes() == (repeated / "result" / name).read_bytes() for name, path in paths.items())
        state = "/home/runner/.vardrmap"
        output = f"{state}/acceptance-audit-export.json"
        export = ("runner", "--", "audit", "export", "--output")

        def exported_bytes():
            return docker(*base, "run", "--rm", "--no-deps", "-T", "--entrypoint", "cat",
                          "runner", output, capture_output=True).stdout

        invoke(*export, output, "--engagement", workspace)
        original = exported_bytes()
        assert json.loads(original)["runs"] == runs
        empty = ("--engagement", workspace + "-unmatched")
        invoke(*export, output, *empty, expected_error="--overwrite")
        assert exported_bytes() == original
        invoke(*export, output, *empty, "--overwrite")
        assert json.loads(exported_bytes())["runs"] == []
        for suffix in ("", "-wal", "-shm", "-journal"):
            invoke(*export, f"{state}/runner-journal.sqlite3{suffix}", "--overwrite",
                   expected_error="SQLite sidecars are protected")
        other_workspace = json.loads(invoke("runner", "--", "workspace", "create", "MCP isolation check"))["workspace_id"]

        def check_locked():
            invoke("runner", "--", "--version", timeout=10, expected_error="Another installation operation is in progress")

        asyncio.run(verify_installed_mcp(install, workspace, other_workspace, run, check_locked))
        assert json.loads(invoke("runner", "--", "audit", "list",
                                 "--engagement", workspace, "--json")) == runs
        receipt = {"status": "passed", "audit_export_protection": "passed",
                   "offline_operation_coverage": operation_coverage,
                   "installed_mcp_workspace_read_and_lock": "passed",
                   "workspace_id": workspace, "run_id": run["run_id"],
                   "requests": requests, "image_id": image, "artifact_sha256": run["artifact_sha256"],
                   "sources": {name: row["commit"] for name, row in json.loads((install / "versions.json").read_text())["components"].items()
                               if name in ("runner", "gate")},
                   "exports": {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in paths.items()}}
        no_secrets(receipt)
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        (ARTIFACTS / "mapless.json").write_text(json.dumps(receipt, indent=2) + "\n")
        complete = True
    finally:
        if started:
            docker("rm", "-f", target, check=False, capture_output=True)
        if complete:
            docker(*base, "--profile", "tools", "down", "--volumes", "--remove-orphans", capture_output=True)
            docker("volume", "rm", issuer, capture_output=True)
