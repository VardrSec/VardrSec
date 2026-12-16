import argparse
from datetime import datetime, timezone
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

import runner_connection
import vardrsec
from worker_host import HostRefused, OwnerSession


class FinishSetupTests(unittest.TestCase):
    def test_redirected_input_and_mapless_never_offer_trust(self):
        with patch.object(vardrsec.sys.stdin, "isatty", return_value=False):
            self.assertIsNone(vardrsec.interactive_trust_provider())
        args = argparse.Namespace(action="finish-setup", username="operator")
        with patch.object(vardrsec, "read_mode", return_value="mapless"), \
                patch.object(vardrsec, "interactive_trust_provider") as provider:
            with self.assertRaisesRegex(ValueError, "Full installation"):
                vardrsec.dispatch(args, None)
            provider.assert_not_called()

    def test_only_local_tls_endpoint_can_reach_consent(self):
        consent = Mock()
        for address in ("https://example.com:8443", "http://localhost:8443", "https://localhost:65536"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                vardrsec.finish_full_setup(consent, address, "operator")
        consent.assert_not_called()

    def test_export_and_proxy_must_match_before_localhost_tls_check(self):
        public = b"sample certificate for isolated verification"
        pem = ssl.DER_cert_to_PEM_cert(public)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "trust").mkdir()
            (root / "trust/root.crt").write_text(pem, encoding="ascii")

            def copy_live(command, source, destination, **options):
                self.assertEqual((command, source), ("cp", "proxy:/data/caddy/pki/authorities/local/root.crt"))
                Path(destination).write_text(live_pem, encoding="ascii")

            with patch.object(vardrsec, "ROOT", root), patch.object(vardrsec, "compose", side_effect=copy_live), \
                    patch.object(vardrsec.ssl, "SSLContext") as context, \
                    patch.object(vardrsec.socket, "create_connection") as connect:
                live_pem = ssl.DER_cert_to_PEM_cert(b"another root")
                with self.assertRaisesRegex(ValueError, "differs"):
                    vardrsec.verify_browser_ca("https://localhost:9443")
                connect.assert_not_called()
                live_pem = pem
                self.assertEqual(vardrsec.verify_browser_ca("https://localhost:9443"), public)
                context.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
                context.return_value.load_verify_locations.assert_called_once_with(cadata=pem)
                connect.assert_called_once_with(("127.0.0.1", 9443), timeout=10)
                context.return_value.wrap_socket.assert_called_once_with(
                    connect.return_value.__enter__.return_value, server_hostname="localhost")

    def test_failed_verification_or_declined_trust_stops_onboarding(self):
        consent = Mock(return_value=False)
        with patch.object(vardrsec, "verify_browser_ca", side_effect=ssl.SSLError("untrusted peer")) as verify, \
                patch("builtins.input") as ask, patch("webbrowser.open") as browser:
            with self.assertRaises(ssl.SSLError):
                vardrsec.finish_full_setup(consent, "https://localhost:9443", "operator")
            consent.assert_not_called()
            verify.side_effect = None
            verify.return_value = b"verified"
            vardrsec.finish_full_setup(consent, "https://localhost:9443", "operator")
            consent.assert_called_once_with(b"verified")
            ask.assert_not_called()
            browser.assert_not_called()

    def test_existing_account_goes_to_browser_and_new_account_bootstraps_first(self):
        address = "https://localhost:9443"
        observer = Mock(port=9443, ca=b"cert", model={"services": {"api": {"environment": {}}, "runner": {}}})
        with patch.object(vardrsec, "verify_browser_ca", return_value=b"cert"), \
                patch("runner_connection.observe", return_value=observer), \
                patch("runner_connection.inspect_connection", return_value=None), \
                patch("runner_connection.contact_client", return_value=MagicMock()) as client, \
                patch("credential_store.get_store"), patch("runner_connection.enroll_contact") as enroll, \
                patch("runner_connection.setup_runner_status") as setup_runner, \
                patch.object(vardrsec.sys, "platform", "win32"), patch("getpass.getpass", return_value="private fixture passphrase") as prompt, \
                patch("builtins.input", side_effect=["n", "yes", "y", "y"]), \
                patch.object(vardrsec, "compose", return_value=Mock(returncode=0)) as bootstrap, patch("webbrowser.open") as browser:
            vardrsec.finish_full_setup(Mock(return_value=True), address, "operator")
            bootstrap.assert_not_called()
            browser.assert_called_once_with(address)
            browser.reset_mock()
            actions = MagicMock()
            actions.attach_mock(bootstrap, "bootstrap")
            actions.attach_mock(enroll, "enroll")
            actions.attach_mock(setup_runner, "setup_runner")
            actions.attach_mock(browser, "browser")
            vardrsec.finish_full_setup(Mock(return_value=True), address, "alice")
            self.assertEqual([c[0] for c in actions.mock_calls], ["bootstrap", "enroll", "setup_runner", "browser"])
            self.assertNotIn("private fixture passphrase", repr(bootstrap.call_args.args))
            self.assertEqual(bootstrap.call_args.kwargs["input"], b'"private fixture passphrase"')
            client.return_value.owner_session.assert_called_with("alice", "private fixture passphrase")
            self.assertEqual(prompt.call_count, 3)
            browser.reset_mock()
            bootstrap.side_effect = subprocess.CalledProcessError(1, "bootstrap")
            with self.assertRaises(subprocess.CalledProcessError):
                vardrsec.finish_full_setup(Mock(return_value=True), address, "alice")
            browser.assert_not_called()


    def test_active_contact_retries_runner_setup_without_enrolling_again(self):
        address = "https://localhost:9443"
        observer = Mock(port=9443, ca=b"cert", model={"services": {"api": {"environment": {}}, "runner": {}}})
        record = {"schema_version": 2, "stage": "active", "provider": "fixture"}
        with patch.object(vardrsec, "verify_browser_ca", return_value=b"cert"), \
                patch("runner_connection.inspect_connection", return_value=record), \
                patch("runner_connection.observe", return_value=observer), \
                patch("runner_connection.check_contact") as contact, \
                patch.object(vardrsec, "register_contact_link", return_value=False), \
                patch("runner_connection.contact_client", return_value=MagicMock()) as client, \
                patch("runner_connection.enroll_contact") as enroll, \
                patch("runner_connection.setup_runner_status") as setup, \
                patch.object(vardrsec.sys, "platform", "win32"), \
                patch("getpass.getpass", return_value="fixture passphrase") as password, \
                patch("webbrowser.open") as browser:
            setup.side_effect = runner_connection.ConnectionError("Report unavailable")
            with self.assertRaisesRegex(runner_connection.ConnectionError, "Report unavailable"):
                vardrsec.finish_full_setup(Mock(return_value=True), address, "operator")
            browser.assert_not_called()
            setup.side_effect = None
            vardrsec.finish_full_setup(Mock(return_value=True), address, "operator")
            self.assertEqual(password.call_count, 2)
            self.assertEqual(contact.call_count, 2)
            session = client.return_value.owner_session.return_value.__enter__.return_value
            setup.assert_called_with(observer, session)
            enroll.assert_not_called()
            browser.assert_called_once_with(address)

    def test_full_setup_report_must_be_visible_in_map(self):
        session = OwnerSession(Mock(), "fixture-cookie", "fixture-csrf")
        session._owner_call = Mock()
        now = datetime.now(timezone.utc).isoformat()
        report = {"hostname": "vardrsec-fixture", "version": "1.0", "os": "linux", "tools": {}}
        reply = {"ok": True, "last_seen": now.removesuffix("+00:00")}
        status = {"schema_version": 1, "checked_at": now, "runners": []}
        session._owner_call.side_effect = [reply, status]
        with self.assertRaises(HostRefused):
            session.verify_runner_report(report)

        status["runners"] = [{**report, "last_seen": now, "freshness": "recent", "online": True}]
        session._owner_call.side_effect = [reply, status]
        session.verify_runner_report(report)

    def test_runner_setup_uses_verified_volume_and_no_network_or_job_credential(self):
        binding = {"project": "fixture"}
        record = {"schema_version": 2, "stage": "active", "owner": "owner", "binding": binding}
        observer = Mock(project="fixture", state_volume=None, docker=("docker",),
                        images={"runner": "sha256:fixture"}, observed_images={"runner"},
                        model={"volumes": {"runner-state": {"name": "fixture_runner-state"}}})
        observer.call.return_value.stdout = ""
        observer.runner_state_volume.side_effect = lambda: setattr(observer, "state_volume", "fixture_runner-state")
        observer.json_call.return_value = {
            "component": "vardrsec-runtime-probe", "schema_version": 1,
            "observed_at": datetime.now(timezone.utc).isoformat(), "runner_version": "1.0",
            "containment": {"status": "ok"}, "state": {
                "directory": {"status": "ok"}, "journal": {"status": "not_applicable"},
                "workspace": {"status": "not_applicable"},
            },
            "tools": {name: {"status": "ok"} for name in
                      ("httpx", "subfinder", "dnsx", "naabu", "katana", "gau", "ffuf", "dalfox", "vardrgate")},
        }
        session = Mock()
        session.owner_id.return_value = "owner"
        with patch("runner_connection.inspect_connection", return_value=record), \
                patch("runner_connection.binding_for_observer", return_value=binding), \
                patch("runner_connection._identity", return_value={"binding": "a" * 64}), \
                patch("runner_connection.compose_files", return_value=[Path("compose.yaml")]):
            runner_connection.setup_runner_status(observer, session)
            command = observer.json_call.call_args.args
            self.assertEqual(command[command.index("--network") + 1], "none")
            self.assertIn("sha256:fixture", command)
            self.assertEqual(observer.json_call.call_args.kwargs["env"]["VARDRMAP_API_KEY"], "")
            self.assertEqual(session.verify_runner_report.call_args.args[0]["hostname"], "vardrsec-" + "a" * 24)
            observer.state_volume = None
            observer.call.return_value.stdout = "fixture_runner-state"
            with self.assertRaisesRegex(runner_connection.ConnectionError, "volume could not be verified"):
                runner_connection.setup_runner_status(observer, session)
            session.verify_runner_report.assert_called_once()
