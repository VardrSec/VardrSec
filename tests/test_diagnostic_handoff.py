"""A local confirmation, the Map start receipt and Docker start are distinct."""

from contextlib import ExitStack
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

import diagnostic_handoff as handoff
import runner_connection as connection


class DiagnosticHandoffTests(TestCase):
    def setUp(self):
        self.root = Path("installation")
        self.record = {"schema_version": 2, "stage": "active", "owner": "operator", "provider": "fixture"}
        self.identity = {"id": "contact", "binding": "a" * 64, "owner": "operator"}
        self.request = {"owner": "operator", "binding": "a" * 64, "engagement_id": "eng", "request_id": "req"}
        self.pending = {**self.request, "state": "pending", "stop_requested": False, "result": None}
        self.starting = {**self.pending, "state": "starting"}
        self.running = {**self.pending, "state": "running"}
        self.uncertain = {**self.pending, "state": "uncertain"}
        self.result = {"checks_completed": 1, "child_processes_started": 1, "child_processes_reaped": 1}
        self.completed = {**self.pending, "state": "completed", "result": self.result}
        self.api, self.session = Mock(), Mock()
        self.session.diagnostic_request.return_value = self.pending
        stack = ExitStack()
        self.addCleanup(stack.close)
        def stub(name, **kwargs):
            return stack.enter_context(patch(name, **kwargs))
        stub("builtins.print")
        self.consent = stub("builtins.input", return_value="APPROVE")
        stub("diagnostic_handoff.time.sleep")
        stub("runner_connection._identity", return_value=self.identity)
        stub("runner_connection.require_active_owned_contact")
        stub("runner_connection.inspect_connection", return_value=self.record)
        stub("runner_connection._stored_key", return_value="test contact")
        stub("runner_connection.get_store")
        self.prepare = stub("diagnostic_handoff.preparation", return_value=(
            {"issuer_id": "issuer", "operator_key_id": "operator"}, Mock(), "public"))
        self.sign = stub("worker_job.helper", return_value={"purpose": "local-diagnostic"})
        self.start = stub("diagnostic_runtime.ensure_run", return_value={"state": "running", "result": None})
        self.observe = stub("diagnostic_runtime.observe_run", return_value={"state": "completed", "result": self.result})

    def run_handoff(self, *, recover=False):
        handoff.handoff(self.root, self.api, self.record, self.session, "eng", "req", recover=recover)

    def test_decline_is_inert_and_other_installation_cannot_reach_confirmation(self):
        self.consent.return_value = ""
        self.run_handoff()
        self.session.diagnostic_request.return_value = {**self.pending, "binding": "b" * 64}
        with self.assertRaises(connection.ConnectionError):
            self.run_handoff()
        self.consent.assert_called_once()
        self.prepare.assert_not_called()
        self.sign.assert_not_called()
        self.start.assert_not_called()
        self.api.diagnostic_contact.assert_not_called()

    def test_start_requires_acknowledged_exact_request(self):
        self.api.diagnostic_contact.side_effect = [self.pending, self.pending, OSError("reply lost")]
        with self.assertRaises(OSError):
            self.run_handoff()
        self.sign.assert_called_once()
        self.start.assert_not_called()

    def test_approved_once_and_second_link_never_starts(self):
        self.api.diagnostic_contact.side_effect = [
            self.pending, self.pending, self.starting, self.starting, self.running, self.running, self.completed,
        ]
        self.run_handoff()
        self.session.diagnostic_request.return_value = self.completed
        self.run_handoff()
        self.start.assert_called_once()
        self.sign.assert_called_once()
        self.consent.assert_called_once()

    def test_recovery_keeps_uncertainty_until_original_terminal_evidence(self):
        self.session.diagnostic_request.return_value = self.uncertain
        self.consent.return_value = "yes"
        self.api.diagnostic_contact.side_effect = [self.uncertain, self.uncertain, self.uncertain, self.completed]
        self.observe.side_effect = [{"state": "running"}, {"state": "completed", "result": self.result}]
        self.run_handoff(recover=True)
        posted = [item.args[-1] for item in self.api.diagnostic_contact.call_args_list if item.args[-1] is not None]
        self.assertEqual(posted, [{"state": "completed", "result": self.result}])
        self.start.assert_not_called()
        self.sign.assert_not_called()
