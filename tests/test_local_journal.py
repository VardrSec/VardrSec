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
