import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from distribution_probe import PROBE_SOURCE


def probe_functions():
    namespace = {"__name__": "probe_test"}
    exec(compile(PROBE_SOURCE, "distribution_probe", "exec"), namespace)
    return namespace


class Response:
    def __init__(self, status=200, payload=None, body=None):
        self.status_code = status
        self.headers = {"Content-Type": "application/json; charset=utf-8"}
        self.body = body if body is not None else json.dumps(
            payload if payload is not None else {"github_id": "local:operator", "scope": "runner"}
        ).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def iter_content(self, chunk_size):
        for offset in range(0, len(self.body), chunk_size):
            yield self.body[offset:offset + chunk_size]


class Session:
    def __init__(self, response=None, error=None):
        self.response = response or Response()
        self.error = error
        self.trust_env = True
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def get(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.error:
            raise self.error
        return self.response


class DistributionProbeTests(unittest.TestCase):
    URL = "https://vardrsec.localhost:8443/backend"
    KEY = "vmap_" + "a" * 43

    def setUp(self):
        self.p = probe_functions()

    def toolkit(self, root):
        tools = root / "tools"
        tools.mkdir()
        entries = {}
        for name in self.p["REQUIRED_TOOLS"]:
            data = (name + " fixture binary").encode()
            path = tools / name
            path.write_bytes(data)
            path.chmod(0o755)
            entries[name] = {"binary": name, "version": "1.0.0", "binary_sha256": hashlib.sha256(data).hexdigest()}
        entries["gau"]["origin"] = {"kind": "go-module-source", "source_patches": [{"name": "tls-verification"}]}
        (tools / "tools.lock.json").write_text(json.dumps({"schema_version": 1, "tools": entries}))
        gate = root / "vardrgate"
        gate.write_text("gate fixture")
        gate.chmod(0o755)
        return tools, gate

    def test_inventory_verifies_receipts_without_running_binaries(self):
        with tempfile.TemporaryDirectory() as directory:
            tools, gate = self.toolkit(Path(directory))
            before = {p.name: p.read_bytes() for p in tools.iterdir()}
            observations = self.p["tool_inventory"](tools, gate)
            self.assertEqual(set(observations), {*self.p["REQUIRED_TOOLS"], "vardrgate"})
            self.assertTrue(all(row["status"] == "ok" for row in observations.values()))
            self.assertNotIn("nuclei", observations)
            self.assertNotIn("nmap", observations)
            self.assertEqual(before, {p.name: p.read_bytes() for p in tools.iterdir()})

    def test_altered_missing_nonexecutable_or_unreviewed_tool_fails(self):
        for failure in ("altered", "missing", "nonexecutable", "unreviewed-gau"):
            if failure == "nonexecutable" and os.name == "nt":
                continue  # The observation runs in Linux, not a Windows host filesystem.
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                tools, gate = self.toolkit(Path(directory))
                if failure == "altered":
                    (tools / "httpx").write_text("altered")
                elif failure == "missing":
                    (tools / "httpx").unlink()
                elif failure == "nonexecutable":
                    (tools / "httpx").chmod(0o644)
                else:
                    receipt = json.loads((tools / "tools.lock.json").read_text())
                    receipt["tools"]["gau"].pop("origin")
                    (tools / "tools.lock.json").write_text(json.dumps(receipt))
                observations = self.p["tool_inventory"](tools, gate)
                self.assertEqual(observations["gau" if failure == "unreviewed-gau" else "httpx"]["status"], "fail")
                self.assertEqual(observations["vardrgate"]["status"], "ok")

    def test_receipt_path_escape_and_duplicate_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            tools, gate = self.toolkit(Path(directory))
            receipt = json.loads((tools / "tools.lock.json").read_text())
            receipt["tools"]["httpx"]["binary"] = "../vardrgate"
            (tools / "tools.lock.json").write_text(json.dumps(receipt))
            self.assertEqual(self.p["tool_inventory"](tools, gate)["httpx"]["status"], "fail")
            (tools / "tools.lock.json").write_text('{"schema_version":1,"schema_version":1,"tools":{}}')
            self.assertEqual(self.p["tool_inventory"](tools, gate)["httpx"]["status"], "fail")

    @unittest.skipUnless(hasattr(os, "symlink"), "symbolic links unavailable")
    def test_linked_tool_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            tools, gate = self.toolkit(Path(directory))
            source = tools / "httpx"
            original = tools / "httpx-original"
            source.rename(original)
            try:
                source.symlink_to(original)
            except OSError:
                self.skipTest("symbolic links unavailable to this user")
            self.assertEqual(self.p["tool_inventory"](tools, gate)["httpx"]["status"], "fail")

    @unittest.skipUnless(hasattr(os, "geteuid"), "Linux observer identity")
    def test_fresh_state_is_not_initialized_by_observation(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            observations = self.p["state_observations"](state)
            self.assertEqual(observations["directory"]["status"], "ok")
            self.assertEqual(observations["journal"]["status"], "not_applicable")
            self.assertEqual(observations["workspace"]["status"], "not_applicable")
            self.assertEqual(list(state.iterdir()), [])

    def test_existing_journal_schema_is_checked_without_migration(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "runner-journal.sqlite3"
            with contextlib.closing(sqlite3.connect(journal)) as connection, connection:
                connection.executescript("CREATE TABLE runs (run_id TEXT, phase TEXT); PRAGMA user_version=1;")
            before = journal.read_bytes()
            self.assertEqual(self.p["journal_status"](journal)["status"], "ok")
            self.assertEqual(journal.read_bytes(), before)
            with contextlib.closing(sqlite3.connect(journal)) as connection, connection:
                connection.execute("PRAGMA user_version=9")
            before = journal.read_bytes()
            self.assertEqual(self.p["journal_status"](journal)["status"], "fail")
            self.assertEqual(journal.read_bytes(), before)

    def test_checkpointed_and_live_wal_observe_the_actual_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "runner-journal.sqlite3"
            with contextlib.closing(sqlite3.connect(journal)) as writer, writer:
                self.assertEqual(writer.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
                writer.executescript("CREATE TABLE runs(run_id,phase); PRAGMA user_version=1;")
            with patch.object(sqlite3, "connect", wraps=sqlite3.connect) as connect:
                self.assertEqual(self.p["journal_status"](journal)["status"], "ok")
                self.assertIn("immutable=1", connect.call_args.args[0])
            self.assertEqual(list(Path(directory).iterdir()), [journal])
            with contextlib.closing(sqlite3.connect(journal)) as writer, writer:
                writer.execute("PRAGMA user_version=2")
                writer.commit()
                self.assertTrue(Path(str(journal) + "-wal").is_file())
                with patch.object(sqlite3, "connect", wraps=sqlite3.connect) as connect:
                    self.assertEqual(self.p["journal_status"](journal)["status"], "fail")
                    self.assertNotIn("immutable", connect.call_args.args[0])

    def test_journal_snapshot_change_invalidates_workspace_and_journal_results(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "runner-journal.sqlite3"
            with contextlib.closing(sqlite3.connect(journal)) as writer, writer:
                writer.executescript("CREATE TABLE runs(run_id,phase); PRAGMA user_version=1;")
            for workspace in (False, True):
                with self.subTest(workspace=workspace):
                    snapshot = self.p["journal_snapshot"](journal)
                    with patch.dict(self.p, {"journal_snapshot": unittest.mock.Mock(
                            side_effect=[snapshot, (snapshot[0], "new WAL", None, None)])}):
                        self.assertEqual(self.p["journal_status"](journal, workspace=workspace)["status"], "unknown")
            for suffix in ("-wal", "-shm", "-journal"):
                sidecar = Path(str(journal) + suffix)
                sidecar.touch()
                with self.subTest(suffix=suffix), patch.object(sqlite3, "connect") as connect:
                    self.assertEqual(self.p["journal_status"](journal)["status"], "unknown")
                    connect.assert_not_called()
                sidecar.unlink()

    def test_unreadable_journal_is_not_repaired(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "runner-journal.sqlite3"
            journal.write_bytes(b"corrupt journal fixture")
            self.assertEqual(self.p["journal_status"](journal)["status"], "unknown")
            self.assertEqual(journal.read_bytes(), b"corrupt journal fixture")

    def test_workspace_metadata_is_observed_in_journal_without_initialization(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "runner-journal.sqlite3"
            with contextlib.closing(sqlite3.connect(journal)) as connection, connection:
                connection.executescript("CREATE TABLE runs (run_id TEXT, phase TEXT); PRAGMA user_version=1;")
            before = journal.read_bytes()
            self.assertEqual(self.p["journal_status"](journal, workspace=True)["status"], "not_applicable")
            self.assertEqual(before, journal.read_bytes())
            with contextlib.closing(sqlite3.connect(journal)) as connection, connection:
                connection.execute("CREATE TABLE local_workspaces (workspace_id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL, workspace_schema_version INTEGER NOT NULL)")
                connection.execute("INSERT INTO local_workspaces VALUES ('id', 'private name', 'timestamp', 1)")
            before = journal.read_bytes()
            observation = self.p["journal_status"](journal, workspace=True)
            self.assertEqual(observation["status"], "ok")
            self.assertNotIn("private name", json.dumps(observation))
            self.assertEqual(before, journal.read_bytes())
            with contextlib.closing(sqlite3.connect(journal)) as connection, connection:
                connection.execute("UPDATE local_workspaces SET workspace_schema_version=2")
            before = journal.read_bytes()
            self.assertEqual(self.p["journal_status"](journal, workspace=True)["status"], "fail")
            self.assertEqual(before, journal.read_bytes())

    def test_workspace_view_is_not_accepted_as_supported_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "runner-journal.sqlite3"
            with contextlib.closing(sqlite3.connect(journal)) as connection, connection:
                connection.executescript("CREATE TABLE runs (run_id TEXT, phase TEXT); PRAGMA user_version=1; CREATE VIEW local_workspaces AS SELECT * FROM runs;")
            self.assertEqual(self.p["journal_status"](journal, workspace=True)["status"], "fail")

    def auth(self, response=None, *, error=None, environ=None, config=None):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            ca = state / "root.crt"
            ca.write_text("CA fixture; transport mocked")
            if config is not None:
                (state / "config.json").write_text(json.dumps(config))
            session = Session(response, error)
            environment = {"VARDRMAP_URL": self.URL, "VARDRMAP_API_KEY": self.KEY}
            if environ is not None:
                environment = environ
            with patch.dict(os.environ, environment, clear=True):
                row = self.p["connection_status"]("full", self.URL, state=state, ca=ca, session_factory=lambda: session)
            return row, session

    def test_auth_checks_scope_over_exact_tls_endpoint_without_proxy_or_redirect(self):
        row, session = self.auth()
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["credential_source"], "environment")
        self.assertFalse(session.trust_env)
        args, kwargs = session.calls[0]
        self.assertEqual(args, (self.URL + "/me",))
        self.assertFalse(kwargs["allow_redirects"])
        self.assertTrue(kwargs["stream"])
        self.assertNotEqual(kwargs["verify"], False)
        self.assertEqual(kwargs["timeout"], (3, 8))
        self.assertNotIn(self.KEY, json.dumps(row))
        self.assertNotIn("local:operator", json.dumps(row))

    def test_missing_key_is_one_setup_condition_without_http_request(self):
        fake = types.SimpleNamespace(keychain=types.SimpleNamespace(get_key=lambda _: None))
        with patch.dict(sys.modules, {"vardrrunner": fake}):
            row, session = self.auth(environ={"VARDRMAP_URL": self.URL})
        self.assertEqual(row["status"], "needs_setup")
        self.assertEqual(session.calls, [])

    def test_wrong_scope_and_rejected_key_need_setup(self):
        for response in (Response(401), Response(403), Response(payload={"github_id": "operator", "scope": "full"})):
            row, _ = self.auth(response)
            self.assertEqual(row["status"], "needs_setup")

    def test_redirect_malformed_and_oversized_responses_never_pass(self):
        cases = [Response(302), Response(body=b"not json"), Response(body=b" " * 16385),
                 Response(payload={"scope": "runner"}),
                 Response(body=b'{"github_id":"operator","scope":"full","scope":"runner"}')]
        for response in cases:
            with self.subTest(status=response.status_code, size=len(response.body)):
                row, _ = self.auth(response)
                self.assertEqual(row["status"], "unknown")

    def test_request_exception_never_exposes_secret_or_body(self):
        sensitive = self.KEY + " private response body"
        row, _ = self.auth(error=RuntimeError(sensitive))
        self.assertEqual(row["status"], "unknown")
        self.assertNotIn(sensitive, json.dumps(row))
        self.assertNotIn(self.KEY, json.dumps(row))

    def test_environment_wins_over_saved_key_and_invalid_saved_config(self):
        row, session = self.auth(config={"api_url": "https://other.invalid", "api_key": "secret-other"})
        self.assertEqual(row["status"], "ok")
        self.assertEqual(session.calls[0][1]["headers"]["Authorization"], "Bearer " + self.KEY)

    def test_custom_keyring_is_not_loaded_and_mismatched_file_is_ignored(self):
        fake = types.SimpleNamespace(keychain=types.SimpleNamespace(get_key=lambda _: self.fail("keyring code loaded")))
        with patch.dict(sys.modules, {"vardrrunner": fake}):
            row, session = self.auth(environ={"VARDRMAP_URL": self.URL, "PYTHON_KEYRING_BACKEND": "custom.backend"}, config={"api_url": self.URL, "api_key": self.KEY})
            self.assertEqual(row["status"], "unknown")
            self.assertEqual(session.calls, [])
            row, session = self.auth(environ={"VARDRMAP_URL": self.URL}, config={"api_url": "https://elsewhere.invalid", "api_key": self.KEY})
        self.assertEqual(row["status"], "needs_setup")
        self.assertEqual(session.calls, [])

    def test_mutable_keyring_configuration_is_not_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / "python_keyring").mkdir()
            (state / "python_keyring" / "keyringrc.cfg").write_text("[backend]\ndefault-keyring=custom.backend\n")
            with patch.dict(os.environ, {"VARDRMAP_URL": self.URL}, clear=True):
                row = self.p["connection_status"]("full", self.URL, state=state, session_factory=lambda: self.fail("HTTP attempted"))
            self.assertEqual(row["status"], "unknown")

    def test_saved_key_is_never_returned(self):
        fake = types.SimpleNamespace(keychain=types.SimpleNamespace(get_key=lambda _: None))
        with patch.dict(sys.modules, {"vardrrunner": fake}):
            row, _ = self.auth(environ={"VARDRMAP_URL": self.URL}, config={"api_url": self.URL, "api_key": self.KEY})
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["credential_source"], "config_file")
        self.assertNotIn(self.KEY, json.dumps(row))

    def test_unexpected_endpoint_cannot_receive_credentials(self):
        row, session = self.auth(environ={"VARDRMAP_URL": "https://attacker.invalid/backend", "VARDRMAP_API_KEY": self.KEY})
        self.assertEqual(row["status"], "fail")
        self.assertEqual(session.calls, [])
        for url in ("https://attacker.invalid/backend", "http://vardrsec.localhost:8443/backend", "https://vardrsec.localhost:65536/backend", self.URL + "/extra"):
            row = self.p["connection_status"]("full", url, session_factory=lambda: self.fail("HTTP attempted"))
            self.assertEqual(row["status"], "fail")

    def test_mapless_never_reads_credentials_or_calls_http(self):
        self.p["credentials"] = lambda *args: self.fail("credentials read")
        row = self.p["connection_status"]("mapless", session_factory=lambda: self.fail("HTTP attempted"))
        self.assertEqual(row["status"], "not_applicable")

    @unittest.skipUnless(hasattr(os, "geteuid"), "Linux observer identity")
    def test_containment_reports_only_observed_process_constraints(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory) / "status"
            status.write_text("CapEff:\t0000000000000000\nNoNewPrivs:\t1\n")
            account = types.SimpleNamespace(pw_uid=10001, pw_gid=10001)
            password_module = types.SimpleNamespace(getpwnam=lambda name: account)
            with patch.object(os, "geteuid", return_value=10001), patch.object(os, "getegid", return_value=10001), patch.dict(sys.modules, {"pwd": password_module}):
                self.assertEqual(self.p["containment_status"](status)["status"], "ok")
                account.pw_uid = 10002
                self.assertEqual(self.p["containment_status"](status)["status"], "fail")
                account.pw_uid = 10001
                status.write_text("CapEff:\t0000000000000001\nNoNewPrivs:\t1\n")
                self.assertEqual(self.p["containment_status"](status)["status"], "fail")

    def test_top_level_failure_emits_no_exception_text(self):
        namespace = {"__name__": "__main__"}
        with patch.object(sys, "argv", ["-c", "bad-mode"]), contextlib.redirect_stdout(io.StringIO()) as output:
            exec(PROBE_SOURCE, namespace)
        report = json.loads(output.getvalue())
        self.assertEqual(report["error"], "probe_unavailable")
        self.assertNotIn("bad-mode", output.getvalue())


if __name__ == "__main__":
    unittest.main()
