"""Protected host credentials remain original-installation-only during updates."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import installation_mode
import recovery
import runner_connection
import updater

KEY = "vmap_" + "synthetic_update_credential" * 2
CA = "a" * 64


class ConnectionUpdateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name).resolve()
        self.root = self.directory / "installation"
        self.root.mkdir()
        installation_mode.write_mode(self.root, "full")
        (self.root / "trust").mkdir()
        (self.root / "trust/root.crt").write_text("public fixture CA")

    def test_private_original_verification_uses_stdin_without_docker_environment_key(self):
        result = subprocess.CompletedProcess([], 0, stdout='{"healthy": true}', stderr="")
        with (patch.object(updater, "private_proxy", return_value=result) as proxy,
              patch.object(recovery, "container", return_value={"NetworkSettings": {"Ports": {"8443/tcp": None}}}),
              patch.dict(os.environ, {"VARDRMAP_API_KEY": "discarded-session-key"})):
            updater.verify_private(self.root, "installation", protected_connection=(KEY, CA))
        calls = [call for call in proxy.call_args_list if "run" in call.args]
        self.assertEqual(len(calls), 1)
        args, options = calls[0].args, calls[0].kwargs
        self.assertIn("-T", args)
        self.assertIn("--entrypoint", args)
        self.assertEqual(args[-3:], ("--platform", "--offline", "--json"))
        self.assertEqual(json.loads(options["input"]), {"key": KEY, "ca_sha256": CA})
        self.assertEqual(options["env"]["VARDRMAP_API_KEY"], "")
        self.assertNotIn(KEY, repr(args) + repr(options["env"]))
        self.assertTrue(all("input" not in call.kwargs for call in proxy.call_args_list if "run" not in call.args))

    def test_rehearsal_and_mapless_refuse_a_protected_key_before_any_docker_action(self):
        for mode, rehearsal in (("full", True), ("mapless", False)):
            with (self.subTest(mode=mode), patch.object(recovery, "read_mode", return_value=mode),
                  patch.object(updater, "private_proxy") as proxy, patch.object(updater, "verify_mapless") as mapless):
                with self.assertRaisesRegex(ValueError, "original Full"):
                    updater.verify_private(self.root, "other", rehearsal=rehearsal,
                                           protected_connection=(KEY, CA))
                proxy.assert_not_called()
                mapless.assert_not_called()

    def test_legacy_environment_verification_retains_its_existing_command(self):
        result = subprocess.CompletedProcess([], 0, stdout='{"healthy": true}', stderr="")
        with (patch.object(updater, "private_proxy", return_value=result) as proxy,
              patch.object(recovery, "container", return_value={"NetworkSettings": {"Ports": {}}})):
            updater.verify_private(self.root, "installation")
        call = next(call for call in proxy.call_args_list if "run" in call.args)
        self.assertEqual(call.args[-5:], ("runner", "doctor", "--platform", "--offline", "--json"))
        self.assertNotIn("input", call.kwargs)
        self.assertNotIn("env", call.kwargs)

    def update_fixture(self, stack, *, connection_failure=False):
        (self.root / runner_connection.CONNECTION_FILE).write_text("nonsecret fixture reference")
        images = {name: "sha256:" + "b" * 64 for name in recovery.SERVICES}
        configuration = {"name": "installation", "services": {
            "web": {"environment": {"AUTH_URL": "https://localhost:8443"}},
            "proxy": {"environment": {"HTTPS_PORT": "8443"}}}}
        backup, destination = self.directory / "backup", self.directory / "rehearsal"
        stack.enter_context(patch.dict(os.environ, {}, clear=True))
        stack.enter_context(patch.object(updater, "image_set", return_value=(configuration, images)))
        stack.enter_context(patch.object(updater, "candidate_set", return_value={"images": images, "components": {}}))
        stack.enter_context(patch.object(updater, "no_runner"))
        stack.enter_context(patch.object(recovery, "command", return_value=SimpleNamespace(stdout="28.0.0")))
        def save_backup(root, path):
            path.mkdir()
            (path / "snapshot.json").write_text("{}")
        made_backup = stack.enter_context(patch.object(recovery, "backup", side_effect=save_backup))
        stack.enter_context(patch.object(recovery, "validate", return_value={"images": images}))
        stack.enter_context(patch.object(recovery, "restore", side_effect=lambda *args, **kwargs: destination.mkdir()))
        stack.enter_context(patch.object(updater, "set_images"))
        verify = stack.enter_context(patch.object(updater, "verify_private"))
        stack.enter_context(patch.object(updater, "assert_quiesced"))
        stack.enter_context(patch.object(recovery, "compose"))
        def existing(root):
            self.assertFalse((root / updater.STATE).exists())
            if connection_failure:
                raise runner_connection.ConnectionError("The protected key is unavailable.")
            return SimpleNamespace(project="installation"), KEY, CA
        stack.enter_context(patch.object(runner_connection, "inspect_connection", return_value={"schema_version": 1}))
        resolver = stack.enter_context(patch.object(runner_connection, "for_runner", side_effect=existing))
        return backup, destination, made_backup, verify, resolver

    def test_update_captures_before_pending_state_and_never_sends_key_to_rehearsal_or_records(self):
        with ExitStack() as stack, redirect_stdout(io.StringIO()):
            backup, destination, _, verify, resolver = self.update_fixture(stack)
            updater.update(self.root, self.directory / "candidate.json", backup, destination,
                           "vardrsec-restore-check")
        resolver.assert_called_once_with(self.root)
        self.assertEqual(len(verify.call_args_list), 2)
        rehearsal, original = verify.call_args_list
        self.assertEqual(rehearsal.args, (destination, "vardrsec-restore-check"))
        self.assertTrue(rehearsal.kwargs["rehearsal"])
        self.assertNotIn("protected_connection", rehearsal.kwargs)
        self.assertEqual(original.args, (self.root, "installation"))
        self.assertEqual(original.kwargs, {"protected_connection": (KEY, CA)})
        self.assertFalse((self.root / updater.STATE).exists())
        self.assertNotIn(KEY, (self.root / ".last-update.json").read_text())
        self.assertNotIn(KEY, (backup / "snapshot.json").read_text())

    def test_contact_update_has_no_runner_credential_and_only_checks_original(self):
        record = {"schema_version": 2, "owner": "local:test"}
        with ExitStack() as stack, redirect_stdout(io.StringIO()):
            backup, destination, _, verify, legacy = self.update_fixture(stack)
            stack.enter_context(patch.object(runner_connection, "inspect_connection", return_value=record))
            preflight = stack.enter_context(patch.object(runner_connection, "verify_update_contact"))
            updater.update(self.root, self.directory / "candidate.json", backup, destination,
                           "vardrsec-restore-check")
        preflight.assert_called_once_with(self.root, record, "installation")
        legacy.assert_not_called()
        rehearsal, original = verify.call_args_list
        self.assertNotIn("contact", rehearsal.kwargs)
        self.assertEqual(original.kwargs, {"contact": record})
        self.assertNotIn("local:test", (self.root / ".last-update.json").read_text())

    def test_dispatcher_registration_failure_does_not_invalidate_verified_update(self):
        errors = io.StringIO()
        with ExitStack() as stack, redirect_stdout(io.StringIO()), redirect_stderr(errors):
            backup, destination, _, _, _ = self.update_fixture(stack)
            registration = stack.enter_context(patch("dashboard_dispatcher_service.register_if_ready",
                                                     side_effect=ValueError("fixture startup unavailable")))
            updater.update(self.root, self.directory / "candidate.json", backup, destination,
                           "vardrsec-restore-check")
        registration.assert_called_once_with(self.root)
        self.assertFalse((self.root / updater.STATE).exists())
        self.assertEqual(json.loads((self.root / ".last-update.json").read_text())["status"], "success")
        self.assertIn("Full dispatcher registration needs attention", errors.getvalue())

    def test_private_contact_requires_original_ca_and_matches_the_entire_identity(self):
        der = b"original CA"
        pem = ssl.DER_cert_to_PEM_cert(der)
        (self.root / "trust/root.crt").write_text(pem)
        record = {"owner": "local:test", "key_id": "credential-id", "provider": "test",
                  "binding": {"ca_sha256": hashlib.sha256(der).hexdigest(), "project": "installation",
                              "backend": "https://vardrsec.localhost:18443/backend"}}
        key = "vmct_" + "x" * 43
        image = "sha256:" + "a" * 64
        (self.root / ".active-images.json").write_text(json.dumps({"services": {"runner": {"image": image}}}))
        healthy = subprocess.CompletedProcess([], 0, stdout='{"healthy":true}')
        with (patch.object(recovery, "command", return_value=healthy) as docker,
              patch.object(runner_connection, "inspect_connection", return_value=record),
              patch.object(runner_connection, "get_store"),
              patch.object(runner_connection, "_stored_key", return_value=key) as read):
            updater.verify_private_contact(self.root, "installation", record)
            call, doctor = docker.call_args_list
            self.assertEqual(call.args[call.args.index("--network") + 1], "installation_runner")
            self.assertEqual(doctor.args[doctor.args.index("--network") + 1], "none")
            self.assertEqual(doctor.args[-5:], (image, "doctor", "--standalone", "--offline", "--json"))
            for invocation in (call, doctor):
                self.assertFalse({"-e", "--env", "-v", "--volume", "--mount"} & set(invocation.args))
            self.assertNotIn("input", doctor.kwargs)
            self.assertNotIn(key, repr(call.args))
            packet = json.loads(call.kwargs["input"])
            self.assertEqual(packet, {"port": 18443, "ca": pem, "key": key,
                                      "identity": runner_connection._identity(record)})
            read.reset_mock()
            (self.root / "trust/root.crt").write_text(ssl.DER_cert_to_PEM_cert(b"changed"))
            with self.assertRaisesRegex(ValueError, "certificate authority changed"):
                updater.verify_private_contact(self.root, "installation", record)
            read.assert_not_called()

    def test_unavailable_saved_connection_fails_before_pending_state_and_backup(self):
        with ExitStack() as stack:
            backup, destination, made_backup, verify, _ = self.update_fixture(stack, connection_failure=True)
            with self.assertRaises(runner_connection.ConnectionError):
                updater.update(self.root, self.directory / "candidate.json", backup, destination,
                               "vardrsec-restore-check")
        self.assertFalse((self.root / updater.STATE).exists())
        made_backup.assert_not_called()
        verify.assert_not_called()

    def test_pending_update_blocks_connect_but_allows_explicit_disconnect_recovery(self):
        updater.save(self.root / updater.STATE, {"phase": "rehearsal"})
        with self.assertRaisesRegex(ValueError, "pending or failed"):
            with updater.operation_guard(self.root, "connect"):
                self.fail("connect entered")
        with updater.operation_guard(self.root, "disconnect"):
            pass


if __name__ == "__main__":
    unittest.main()
