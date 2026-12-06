"""Secret framing, certificate binding and explicit onboarding boundaries."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import connection_runtime as runtime

KEY = "vmap_" + "synthetic_credential_value" * 2
IDENTITY = "5cd723b9-9525-4206-b8cd-37e60ee5c011"


class InjectionTests(unittest.TestCase):
    def run_source(self, packet, *, suffix="", environment=None):
        return subprocess.run([sys.executable, "-I", "-B", "-c", runtime.INJECT_SOURCE + "\n" + suffix],
                              input=packet.encode("ascii"), capture_output=True, timeout=5,
                              env=environment)

    def test_packet_keeps_key_in_stdin_and_leaves_following_input_untouched(self):
        source = "print(_vardr_json.dumps({'present': bool(_vardr_os.environ.get('VARDRMAP_API_KEY')), 'tail': _vardr_os.read(0, 100).decode()}))"
        result = self.run_source(runtime.packet(KEY) + "command input\n", suffix=source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"present": True, "tail": "command input\n"})
        self.assertNotIn(KEY.encode("ascii"), result.stdout + result.stderr)
        self.assertNotIn(KEY, repr(result.args))

    def test_absent_packet_key_clears_an_inherited_key(self):
        environment = {**os.environ, "VARDRMAP_API_KEY": KEY}
        result = self.run_source(runtime.packet(None), environment=environment,
                                 suffix="print('VARDRMAP_API_KEY' in _vardr_os.environ)")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), b"False")

    def test_apply_source_accepts_fifo_packet_without_reading_command_stdin(self):
        for value in (runtime.packet(KEY), runtime.packet(KEY).encode("ascii")):
            with patch.dict(os.environ, {}, clear=True), patch("os.read") as read:
                namespace = {"_connection_packet": value}
                exec(runtime.APPLY_SOURCE, namespace)
                self.assertEqual(os.environ.get("VARDRMAP_API_KEY"), KEY)
                self.assertIsNone(namespace["_connection_packet"])
                read.assert_not_called()

    def test_bad_input_refuses_without_echoing_the_record_or_running_the_command(self):
        invalid = [runtime.packet(KEY).rstrip("\n"), "x" * 1025 + "\n", "[1,2]\n",
                   '{"key":null,"key":null,"ca_sha256":null}\n',
                   json.dumps({"key": KEY, "ca_sha256": None, "command": "unexpected"}) + "\n",
                   json.dumps({"key": KEY + "\n", "ca_sha256": None}) + "\n",
                   json.dumps({"key": True, "ca_sha256": None}) + "\n",
                   json.dumps({"key": KEY, "ca_sha256": "not-a-digest"}) + "\n"]
        for value in invalid:
            with self.subTest(kind=value[:12]):
                result = self.run_source(value, suffix="print('command reached')")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr.strip(), b"Runner credential injection refused.")
                self.assertNotIn(KEY.encode("ascii"), result.stderr)

    def test_host_packet_validation_does_not_include_bad_values(self):
        for key, digest in ((KEY + "\n", None), (False, None), (KEY, "private-value")):
            with self.subTest(key_type=type(key).__name__), self.assertRaises(ValueError) as error:
                runtime.packet(key, digest)
            self.assertNotIn(KEY, str(error.exception))
            self.assertNotIn("private-value", str(error.exception))

    def inject_with_ca(self, path, digest):
        stream = io.BytesIO(runtime.packet(KEY, digest).encode("ascii"))
        namespace = {"__name__": "injection_test"}
        output, errors = io.StringIO(), io.StringIO()
        with (patch.dict(os.environ, {}, clear=True), patch("pathlib.Path", return_value=path),
              patch("os.read", side_effect=lambda fd, count: stream.read(count)),
              redirect_stdout(output), redirect_stderr(errors)):
            try:
                exec(runtime.INJECT_SOURCE, namespace)
                return os.environ.get("VARDRMAP_API_KEY"), None, output.getvalue(), errors.getvalue()
            except SystemExit as error:
                return os.environ.get("VARDRMAP_API_KEY"), error.code, output.getvalue(), errors.getvalue()

    def test_only_the_single_bound_regular_ca_allows_injection(self):
        der = b"synthetic-public-certificate-der"
        pem = ssl.DER_cert_to_PEM_cert(der)
        digest = hashlib.sha256(der).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "root.crt"
            path.write_text(pem)
            self.assertEqual(self.inject_with_ca(path, digest)[:2], (KEY, None))
            self.assertEqual(self.inject_with_ca(path, "0" * 64)[:2], (None, 2))
            path.write_text(pem + pem)
            self.assertEqual(self.inject_with_ca(path, digest)[:2], (None, 2))
            path.write_text("x" * 65537)
            self.assertEqual(self.inject_with_ca(path, digest)[:2], (None, 2))
            path.write_text(pem)
            linked = Path(temporary) / "linked.crt"
            try:
                linked.symlink_to(path)
            except (OSError, NotImplementedError):
                return
            self.assertEqual(self.inject_with_ca(linked, digest)[:2], (None, 2))


class ConnectTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.identity_path = Path(self.temporary.name) / "runner-identity.json"
        self.identity_path.write_text("existing identity")
        self.scope = Mock(return_value={"status": "ok"})
        self.state = Mock()
        self.configuration = Path(self.temporary.name) / "config.json"
        self.state.__truediv__ = Mock(return_value=self.configuration)
        self.state.is_dir.return_value = True
        self.state.is_symlink.return_value = False
        self.state.lstat.return_value = SimpleNamespace(st_uid=10001, st_gid=10001, st_mode=0o40700)
        self.api = ModuleType("vardrrunner.api")
        self.original_client = type("OriginalClient", (), {})
        self.api.VardrMapClient = self.original_client
        self.identity = SimpleNamespace(identity_file=lambda: self.identity_path,
            read_existing=Mock(return_value=SimpleNamespace(runner_id=IDENTITY)), load_or_create=Mock())
        self.block = object()
        self.compatibility = SimpleNamespace(CompatibilityLevel=SimpleNamespace(BLOCK=self.block))
        self.heartbeat = SimpleNamespace(send_heartbeat=Mock(return_value=SimpleNamespace(level=object())))
        self.runner = ModuleType("vardrrunner")
        self.runner.api, self.runner.compatibility, self.runner.identity = self.api, self.compatibility, self.identity
        self.commands = ModuleType("vardrrunner.commands")
        self.commands.heartbeat = self.heartbeat
        self.modules = {"vardrrunner": self.runner, "vardrrunner.commands": self.commands}
        self.namespace = {"__name__": "connect_test"}
        stream = io.BytesIO(runtime.packet(KEY).encode("ascii"))
        with patch.dict(os.environ, {}, clear=True), patch("os.read", side_effect=lambda fd, count: stream.read(count)):
            # Definitions are exercised with controlled HTTP/Runner boundaries.
            exec(runtime.CONNECT_SOURCE.rsplit("\nlogging.disable", 1)[0], self.namespace)
        self.namespace["_vardr_probe"]["connection_status"] = self.scope
        self.namespace["_vardr_probe"]["STATE"] = self.state

    def connect(self):
        with (patch.dict(sys.modules, self.modules),
              patch.object(sys, "argv", ["connect", "https://vardrsec.localhost:8443/backend"]),
              patch.dict(os.environ, {"VARDRMAP_API_KEY": KEY}, clear=True)):
            return self.namespace["_vardr_connect"]()

    def test_authentication_failure_never_creates_identity_or_sends_heartbeat(self):
        for status in ("needs_setup", "fail", "unknown"):
            self.scope.return_value = {"status": status}
            self.assertEqual(self.connect(), {"status": status, "heartbeat": False, "runner_id": None})
        self.identity.read_existing.assert_not_called()
        self.identity.load_or_create.assert_not_called()
        self.heartbeat.send_heartbeat.assert_not_called()

    def test_success_preserves_identity_and_restores_the_component_client(self):
        self.assertEqual(self.connect(), {"status": "ok", "heartbeat": True, "runner_id": IDENTITY})
        self.identity.read_existing.assert_called_once_with(self.identity_path)
        self.identity.load_or_create.assert_not_called()
        self.heartbeat.send_heartbeat.assert_called_once_with(quiet=True)
        self.assertIs(self.api.VardrMapClient, self.original_client)

    def test_failed_heartbeat_and_compatibility_block_are_not_success(self):
        self.heartbeat.send_heartbeat.return_value = None
        self.assertEqual(self.connect()["status"], "unknown")
        self.heartbeat.send_heartbeat.return_value = SimpleNamespace(level=self.block)
        result = self.connect()
        self.assertEqual(result["status"], "needs_setup")
        self.assertTrue(result["heartbeat"])

    def test_unprotected_state_is_not_repaired_or_used(self):
        self.state.lstat.return_value.st_mode = 0o40755
        with self.assertRaises(ValueError):
            self.connect()
        self.identity.load_or_create.assert_not_called()
        self.heartbeat.send_heartbeat.assert_not_called()

    def test_legacy_credentials_are_preserved_and_refused_before_identity_or_heartbeat(self):
        for saved in ({"api_url": "https://vardrsec.localhost:8443/backend", "api_key": KEY},
                      {"api_url": "https://different.example/backend"}):
            with self.subTest(kind="key" if "api_key" in saved else "backend"):
                self.configuration.write_text(json.dumps(saved))
                before = self.configuration.read_bytes()
                self.assertEqual(self.connect(), {"status": "needs_setup", "heartbeat": False,
                                                  "runner_id": None, "reason": "legacy_credentials"})
                self.assertEqual(self.configuration.read_bytes(), before)
        self.identity.read_existing.assert_not_called()
        self.identity.load_or_create.assert_not_called()
        self.heartbeat.send_heartbeat.assert_not_called()

    def test_component_errors_and_output_never_enter_the_public_result(self):
        def fail():
            print(KEY)
            print(KEY, file=sys.stderr)
            raise RuntimeError(KEY)
        self.namespace["_vardr_connect"] = fail
        output, errors = io.StringIO(), io.StringIO()
        entry = "logging.disable" + runtime.CONNECT_SOURCE.rsplit("\nlogging.disable", 1)[1]
        with redirect_stdout(output), redirect_stderr(errors), patch("logging.disable"):
            exec(entry, self.namespace)
        result = json.loads(output.getvalue())
        self.assertEqual(result["status"], "unknown")
        self.assertNotIn(KEY, output.getvalue() + errors.getvalue())
        self.assertEqual(set(result), {"status", "heartbeat", "runner_id", "schema_version", "component"})


if __name__ == "__main__":
    unittest.main()
