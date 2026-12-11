import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

import vardrsec


class LocalJournalRouting(unittest.TestCase):
    def test_only_local_full_audit_verbs(self):
        for verb in ("list", "show", "export-run"):
            self.assertTrue(vardrsec.local_journal_command("full", ["audit", verb]))
            self.assertFalse(vardrsec.local_journal_command("mapless", ["audit", verb]))
        for command in ([], ["audit"], ["audit", "export"], ["audit", "reconcile-managed"], ["jobs", "run"]):
            self.assertFalse(vardrsec.local_journal_command("full", command))

    def test_lookup_uses_only_verified_local_runtime(self):
        from argparse import Namespace
        from types import SimpleNamespace

        observer = SimpleNamespace(docker=("docker", "--context", "fixture"), state_volume="fixture_runner-state",
                                   images={"runner": "sha256:" + "1"*64})
        with patch.object(vardrsec, "read_mode", return_value="full"), \
                patch.object(vardrsec, "journal_installation", return_value=observer), \
                patch("runner_connection.for_runner", side_effect=AssertionError("credential handoff")), \
                patch.object(vardrsec, "run", return_value=SimpleNamespace(returncode=0)) as run:
            vardrsec.invoke_runner(Namespace(runner_args=["audit", "show", "run"]))
        argv = run.call_args.args
        self.assertEqual(argv[:4], (*observer.docker, "run"))
        self.assertEqual(argv[argv.index("--network")+1], "none")
        self.assertIn("--read-only", argv)
        self.assertIn("type=volume,src=fixture_runner-state,dst=/home/runner/.vardrmap,readonly,volume-nocopy", argv)
        self.assertIn(observer.images["runner"], argv)
        self.assertEqual(argv[-2:], ("show", "run"))

    def test_delayed_check_uses_read_only_local_runtime_without_exports(self):
        from types import SimpleNamespace

        run_id = "a" * 32
        match = ("job", "engagement", "https://fixture.invalid/backend", "b" * 64, "c" * 64, "failed", "request")
        installation = SimpleNamespace(docker=("docker", "--context", "fixture"), state_volume="fixture_runner-state",
                                       images={"runner": "sha256:" + "1" * 64})
        with (patch.object(vardrsec, "journal_installation", return_value=installation) as inspect,
              patch.object(vardrsec, "run", return_value=SimpleNamespace(returncode=0)) as run):
            vardrsec.verify_ordinary_witness(run_id, match)
        inspect.assert_called_once_with(expected_binding=match[3])
        argv = run.call_args.args
        self.assertEqual(argv[:5], (*installation.docker, "run", "--rm"))
        self.assertEqual(argv[argv.index("--network") + 1], "none")
        self.assertIn("type=volume,src=fixture_runner-state,dst=/home/runner/.vardrmap,readonly,volume-nocopy", argv)
        self.assertNotIn("--volume", argv)
        self.assertEqual(argv[-10:], ("--check-ordinary-local-witness", *match, "export-run", run_id))
        self.assertTrue(run.call_args.kwargs["capture_output"])

    def test_exact_ordinary_request_provenance_guards_offline_export(self):
        from contextlib import redirect_stderr
        from io import StringIO
        import sqlite3
        import stat
        from types import SimpleNamespace
        from unittest.mock import Mock

        job, engagement = (str(uuid.uuid4()) for _ in range(2))
        origin, binding, association = "https://fixture.invalid/backend", "a" * 64, "b" * 64
        request = str(uuid.uuid5(uuid.NAMESPACE_URL, f"urn:vardrmap:job-run-request:{job}"))
        provenance = {"request_id": request, "installation_binding": binding, "association_sha256": association}
        run = "c" * 32
        body = vardrsec.JOURNAL_READ_SOURCE.split("def recover(**params):", 1)[1].split(
            "with TemporaryDirectory() as scratch:", 1
        )[0]
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory)
            state = private / "state"
            state.mkdir()
            journal = state / "runner-journal.sqlite3"
            audit = Mock()
            opened = []

            def connect(*args, **kwargs):
                handle = sqlite3.connect(*args, **kwargs)
                opened.append(handle)
                return handle

            globals_for_audit = {
                "state": state, "scratch": private, "Path": Path, "stat": stat,
                "sqlite3": SimpleNamespace(connect=connect, Error=sqlite3.Error),
                "json": json, "sys": sys, "uuid5": uuid.uuid5, "NAMESPACE_URL": uuid.NAMESPACE_URL,
                "config": SimpleNamespace(), "SCHEMA_VERSION": 3, "verb": "export-run",
                "receipt_match": None, "audit_callback": audit,
            }
            # Use the existing offline guard against disposable SQLite data only.
            body = body.replace('    state = Path("/home/runner/.vardrmap")' + "\n", "")
            exec("def recover(**params):" + body, globals_for_audit)
            cases = [
                (request, False, None, "failed", None, None),
                (None, False, None, "failed", None, None),
                (request, True, None, "failed", None, 43),
                (None, False, provenance, "failed", None, 43),
                (request, False, provenance, "failed", None, 43),
                (request, False, {**provenance, "controlled": True}, "failed", None, None),
                (request, True, {**provenance, "controlled": True}, "failed", None, 43),
                (None, False, {**provenance, "controlled": True}, "failed", None, 43),
                (request, False, {**provenance, "controlled": True, "request_id": job}, "failed", None, 43),
                (job, False, None, "failed", None, 43),
                (request, True, {**provenance, "request_id": job}, "failed", None, 43),
                (request, True, {**provenance, "installation_binding": "d" * 64}, "failed", None, 43),
                (request, True, {**provenance, "association_sha256": "d" * 64}, "failed", None, 43),
                (request, True, provenance, "executing", None, 42),
                (request, True, provenance, "failed", 121, 42),
            ]
            delayed = "local-journal-v1"
            nonce = "e" * 64
            association_with_witness = hashlib.sha256(json.dumps(
                ["vardrsec-ordinary-claim-evidence-v1", request, job, engagement, origin, binding, run, nonce],
                ensure_ascii=True, separators=(",", ":"),
            ).encode("ascii")).hexdigest()
            witnessed = {**provenance, "association_sha256": association_with_witness}
            cases += [
                (request, delayed, {**witnessed, "verification": delayed, "nonces": [nonce]}, "failed", None, None),
                (request, delayed, {**witnessed, "verification": delayed, "nonces": []}, "failed", None, 43),
                (request, delayed, {**witnessed, "verification": delayed, "nonces": [nonce, nonce]}, "failed", None, 43),
                (request, delayed, {**witnessed, "verification": delayed, "nonces": ["f" * 64]}, "failed", None, 43),
                (request, delayed, {**witnessed, "verification": None, "nonces": [nonce]}, "failed", None, 43),
                (request, False, {**witnessed, "verification": delayed, "nonces": [nonce]}, "failed", None, 43),
            ]
            for identifier, plain, marker, phase, pid, error in cases:
                with self.subTest(identifier=identifier, plain=plain, marker=marker, phase=phase, pid=pid):
                    journal.unlink(missing_ok=True)
                    (private / "journal.sqlite3").unlink(missing_ok=True)
                    evidence_digest = marker["association_sha256"] if marker and "nonces" in marker else association
                    con = sqlite3.connect(journal)
                    with con:
                        con.execute("PRAGMA user_version=3")
                        con.execute("CREATE TABLE runs (run_id, job_id, engagement_id, backend_url, "
                                    "phase, pid, status, command_profile, run_dir)")
                        con.execute("CREATE TABLE ordinary_recovery (run_id, installation_binding, association_sha256)")
                        profile = {}
                        if marker is not None:
                            marker = marker.copy()
                            if marker.pop("controlled", False):
                                profile["controlled"] = True
                            else:
                                profile["claim_token_required"] = True
                            if marker.get("verification"):
                                profile["ordinary_evidence_verification"] = marker["verification"]
                            marker.pop("verification", None)
                            if "nonces" in marker:
                                con.execute("CREATE TABLE ordinary_claim_witness (run_id, nonce)")
                                con.executemany("INSERT INTO ordinary_claim_witness VALUES (?, ?)",
                                                [(run, value) for value in marker.pop("nonces")])
                            profile["ordinary_evidence"] = marker
                        con.execute("INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                    (run, job, engagement, origin, phase, pid, "failed", json.dumps(profile),
                                     str(state / "runs" / run)))
                        con.execute("INSERT INTO ordinary_recovery VALUES (?, ?, ?)", (run, binding, evidence_digest))
                        con.execute("INSERT INTO ordinary_recovery VALUES (?, ?, ?)", ("f" * 32, "e" * 64, "d" * 64))
                    con.close()
                    globals_for_audit["ordinary_receipt_match"] = (
                        job, engagement, origin, binding, evidence_digest, "failed", identifier, bool(plain)
                    )
                    audit.reset_mock()
                    kwargs = {"run_id": run, "output": Path("/exports/result")}
                    try:
                        with redirect_stderr(StringIO()):
                            if error is not None:
                                with self.assertRaises(SystemExit) as refused:
                                    globals_for_audit["recover"](**kwargs)
                                self.assertEqual(refused.exception.code, error)
                                audit.assert_not_called()
                            else:
                                if plain == delayed:
                                    globals_for_audit["recover"](run_id=run, verify_witness_only=True)
                                    audit.assert_not_called()
                                    with sqlite3.connect(private / "journal.sqlite3") as check:
                                        self.assertEqual(check.execute("SELECT name FROM sqlite_schema").fetchall(), [])
                                    check.close()
                                    for handle in opened:
                                        handle.close()
                                    opened.clear()
                                    (private / "journal.sqlite3").unlink()
                                globals_for_audit["recover"](**kwargs)
                                audit.assert_called_once_with(**kwargs)
                                with sqlite3.connect(private / "journal.sqlite3") as scratch:
                                    self.assertEqual(scratch.execute("SELECT * FROM ordinary_recovery").fetchall(),
                                                     [(run, binding, evidence_digest)])
                                    self.assertIsNone(scratch.execute(
                                        "SELECT name FROM sqlite_schema WHERE name='ordinary_claim_witness'"
                                    ).fetchone())
                                scratch.close()
                    finally:
                        for handle in opened:
                            handle.close()
                        opened.clear()

    def test_rejects_environment_and_mount_overrides_before_docker(self):
        from argparse import Namespace

        for options in ({"runner_args": ["--env", "EXAMPLE", "--", "audit", "list"]},
                        {"input_directory": Path(".")}, {"network_grant": Path("grant")},
                        {"authority_volume": "issuer"}, {"controlled": True}):
            args = Namespace(**({"runner_args": ["audit", "list"]} | options))
            with self.subTest(options=options), patch.object(vardrsec, "read_mode", return_value="full"), \
                    patch.object(vardrsec, "run", side_effect=AssertionError("Docker invoked")), \
                    self.assertRaises(ValueError):
                vardrsec.invoke_runner(args)


# Opt in with a cached toolkit image ID. Only disposable volumes are used.
IMAGE = os.environ.get("VARDRSEC_TEST_JOURNAL_IMAGE")
SEED = """
import hashlib, json, sqlite3
from vardrrunner import config
from vardrrunner.authorization.claim import ClaimStore
from vardrrunner.authorization.ledger import AuthorizationLedger
from vardrrunner.journal import Journal, Phase
config.CONFIG_FILE.write_text('{"api_key":"private-managed-key-canary"}')
j = Journal(config.journal_file())
run = j.begin(job_id="job", engagement_id="eng", backend_url="https://fixture.invalid/backend",
              job_type="fixture", tool="fixture", target_source="scope")
directory = config.runs_dir() / run.run_id
directory.mkdir(parents=True)
for phase in (Phase.VALIDATING, Phase.TARGETS_RESOLVED, Phase.CLAIMING, Phase.CLAIMED, Phase.EXECUTING):
    j.transition(run.run_id, phase, run_dir=str(directory))
artifact = directory / "result.json"
artifact.write_text(json.dumps({"result": "retained", "password": "private-test-value"}))
j.attach_artifact(run.run_id, artifact)
j.transition(run.run_id, Phase.UPLOADING, upload_state="failed")
j.finish(run.run_id, Phase.FAILED, status="failed", failure_category="upload_failed", failure_reason="upload unavailable")
ClaimStore(j)
ledger = AuthorizationLedger(j)
with sqlite3.connect(config.journal_file()) as con:
    con.execute("INSERT INTO authorization_contracts VALUES ('issuer','contract','approval',1,'job','attempt',1,1)")
    con.execute("INSERT INTO authorization_fences VALUES ('issuer','job',1)")
    con.execute("INSERT INTO managed_claim_intents (run_id,backend,job,owner,state,plan_sha256,case_sha256,"
                "tool_sha256,association_sha256,issuer,contract,attempt,fence,consumption_acknowledged) "
                "VALUES (?,?,'job','claim-token','consume_acknowledged','p','c','t',?,'issuer','contract','attempt',1,1)",
                (run.run_id, run.backend_url, 'a'*64))
print(run.run_id)
"""
FINGERPRINT = """
import hashlib, json
from pathlib import Path
root = Path("/home/runner/.vardrmap")
print(json.dumps({str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in root.rglob("*") if p.is_file()}, sort_keys=True))
"""


@unittest.skipUnless(IMAGE, "set VARDRSEC_TEST_JOURNAL_IMAGE to a cached frozen toolkit image ID")
class LocalJournalDocker(unittest.TestCase):
    def test_failed_upload_recovery(self):
        self.assertRegex(IMAGE, r"^sha256:[0-9a-f]{64}$")
        project = "vardrsec-journal-test-" + uuid.uuid4().hex
        state = project + "_runner-state"

        def docker(*args):
            return subprocess.check_output(["docker", *args], text=True).strip()

        def fixture(script, *, readonly=False):
            return docker("run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                          "--volume", state + ":/home/runner/.vardrmap" + (":ro" if readonly else ""),
                          "--entrypoint", "/usr/local/bin/python", IMAGE, "-I", "-B", "-c", script)

        docker("volume", "create", "--label", "com.docker.compose.project=" + project,
               "--label", "com.docker.compose.volume=runner-state", state)
        self.addCleanup(docker, "volume", "rm", state)
        run_id = fixture(SEED)
        before = fixture(FINGERPRINT, readonly=True)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            shutil.copyfile(vardrsec.ROOT / "compose.yaml", root / "compose.yaml")
            (root / ".env").write_text("COMPOSE_PROJECT_NAME=" + project + "\nPOSTGRES_PASSWORD=x\n"
                                       "POSTGRES_APP_PASSWORD=x\nBACKEND_JWT_SECRET=x\nAUTH_SECRET=x\n")
            (root / ".active-images.json").write_text(json.dumps({"services": {
                s: {"image": IMAGE} for s in ("db", "web", "api", "proxy", "runner")}}))
            (root / "trust").mkdir()
            (root / "trust/root.crt").write_text("-----BEGIN CERTIFICATE-----\neA==\n-----END CERTIFICATE-----\n")
            record = {"schema_version": 2, "owner": "local:fixture", "key_id": str(uuid.uuid4()),
                      "reference": "a" * 32, "stage": "active", "provider": "linux-secret-service",
                      "binding": {"root": str(root), "project": project, "backend": "https://vardrsec.localhost:8443/backend",
                                  "ca_sha256": hashlib.sha256(b"x").hexdigest()}}
            contact = root / ".runner-connection.json"
            contact.write_text(json.dumps(record))
            contact.chmod(0o600)
            (root / ".managed-worker.json").write_text("{}")
            original_run = vardrsec.run

            def observe(*argv, **kwargs):
                if vardrsec.JOURNAL_READ_SOURCE in argv:
                    self.assertNotIn("credential-canary", argv)
                    # Fail even if application code would catch a network or credential read error.
                    guard = ("import sys, os\ndef deny(event,args):\n"
                             "    if event in ('socket.connect','socket.getaddrinfo','socket.sendto'): os._exit(90)\n"
                             "    if event == 'open' and str(args[0]).endswith('/.vardrmap/config.json'): os._exit(91)\n"
                             "sys.addaudithook(deny)\n")
                    argv = tuple(guard + a if a == vardrsec.JOURNAL_READ_SOURCE else a for a in argv)
                    kwargs.update(capture_output=True, text=True)
                    result = original_run(*argv, **kwargs)
                    if result.returncode in (42, 43) and "--match-receipt" in argv:
                        return result
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if "list" in argv:
                        self.assertEqual([r["run_id"] for r in json.loads(result.stdout)], [run_id])
                    elif "show" in argv:
                        self.assertEqual(json.loads(result.stdout)["failure_category"], "upload_failed")
                    else:
                        name = argv[argv.index("--name") + 1]
                        info, = json.loads(docker("inspect", name))
                        self.assertEqual(info["HostConfig"]["NetworkMode"], "none")
                        self.assertTrue(info["HostConfig"]["ReadonlyRootfs"])
                        self.assertFalse(any("credential-canary" in e or e.startswith("VARDRMAP_API_KEY=")
                                             for e in info["Config"]["Env"]))
                        mounts = {m["Destination"]: m for m in info["Mounts"]}
                        self.assertEqual(mounts["/home/runner/.vardrmap"]["Name"], state)
                        self.assertFalse(mounts["/home/runner/.vardrmap"]["RW"])
                    return result
                return original_run(*argv, **kwargs)

            def launch(*argv):
                with patch.object(sys, "argv", ["vardrsec.py", *argv]):
                    vardrsec.main()

            with patch.object(vardrsec, "ROOT", root), patch.object(vardrsec, "run", side_effect=observe), \
                    patch.dict(os.environ, {"VARDRMAP_API_KEY": "credential-canary"}), \
                    patch("runner_connection.for_runner", side_effect=AssertionError("credential handoff")), \
                    patch("runner_connection.get_store", side_effect=AssertionError("keyring access")):
                launch("--runner-cli", "audit", "list", "--engagement", "eng", "--json")
                launch("--runner-cli", "audit", "show", run_id)
                launch("runner", "--output-directory", str(root / "out"), "--",
                       "audit", "export-run", run_id, "--output", "/exports/result")
                self.assertEqual(before, fixture(FINGERPRINT, readonly=True))
                from argparse import Namespace

                def selected(attempt, destination):
                    vardrsec.invoke_runner(
                        Namespace(runner_args=["audit", "export-run", attempt, "--output", "/exports/result"],
                                  output_directory=destination),
                        receipt_match=("job", "eng", "https://fixture.invalid/backend", "a"*64),
                    )

                selected("attempt", root / "selected")
                self.assertEqual((root / "out/result/artifact.json").read_bytes(),
                                 (root / "selected/result/artifact.json").read_bytes())
                with self.assertRaisesRegex(ValueError, "not exported"):
                    selected("other-attempt", root / "wrong")
                self.assertFalse((root / "wrong").exists())
                self.assertEqual(before, fixture(FINGERPRINT, readonly=True))
                # Keep a committed WAL frame without closing the final connection.
                fixture("import os, sqlite3; from vardrrunner import config; "
                        "c=sqlite3.connect(config.journal_file()); "
                        "c.execute(\"UPDATE runs SET failure_reason='retained WAL frame' WHERE job_id='job'\"); "
                        "c.commit(); os._exit(0)")
                wal_state = fixture(FINGERPRINT, readonly=True)
                self.assertIn("runner-journal.sqlite3-wal", json.loads(wal_state))
                launch("--runner-cli", "--host", "--output-directory", str(root / "wal-out"), "--",
                       "audit", "export-run", run_id, "-o", "/exports/result")
                wal_audit, = json.loads((root / "wal-out/result/audit.json").read_text())["runs"]
                self.assertEqual(wal_audit["failure_reason"], "retained WAL frame")
                self.assertEqual(wal_state, fixture(FINGERPRINT, readonly=True))
                # A lost managed upload reply leaves a nonterminal row, even with no PID.
                fixture("import sqlite3; from vardrrunner import config; "
                        "c=sqlite3.connect(config.journal_file()); "
                        "c.execute(\"UPDATE runs SET phase='uploading',upload_state='in_progress' WHERE job_id='job'\"); "
                        "c.commit(); c.close()")
                held = fixture(FINGERPRINT, readonly=True)
                with self.assertRaisesRegex(ValueError, "not exported"):
                    selected("attempt", root / "held")
                self.assertFalse((root / "held").exists())
                self.assertEqual(held, fixture(FINGERPRINT, readonly=True))
                record["binding"]["ca_sha256"] = "0" * 64
                contact.write_text(json.dumps(record))
                with self.assertRaisesRegex(ValueError, "binding differs"):
                    launch("runner", "--", "audit", "show", run_id)
            bundle = root / "out/result"
            manifest = json.loads((bundle / "manifest.json").read_text())
            exported = (bundle / "artifact.json").read_bytes()
            self.assertEqual(manifest["artifact_sha256"], hashlib.sha256(exported).hexdigest())
            self.assertNotIn(b"private-test-value", exported)
            audit, = json.loads((bundle / "audit.json").read_text())["runs"]
            self.assertEqual((audit["run_id"], audit["phase"], audit["upload_state"]), (run_id, "failed", "failed"))
