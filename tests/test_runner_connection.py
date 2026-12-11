"""Host connection lifecycle: bindings and secret custody, without a Docker daemon."""

import argparse
from contextlib import ExitStack, contextmanager, redirect_stdout
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import credential_store
import installation_mode
import runner_connection as connection
import vardrsec


KEY = "vmap_" + "synthetic_value" * 3
NEW_KEY = "vmap_" + "replacement_value" * 3


class Store:
    name = "linux-secret-service"

    def __init__(self):
        self.values = {}
        self.fail_write = False
        self.fail_delete = False

    def read(self, reference):
        return self.values.get(reference)

    def write(self, reference, value):
        assert reference not in self.values
        self.values[reference] = value
        if self.fail_write:
            raise credential_store.StoreUnavailable("Provider unavailable")

    def delete(self, reference):
        if self.fail_delete:
            raise credential_store.StoreUnavailable("Provider unavailable")
        self.values.pop(reference, None)


class ConnectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="connection path ")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        (self.root / ".env").write_text("POSTGRES_PASSWORD=fixture\nBACKEND_JWT_SECRET=fixture\nAUTH_SECRET=fixture\nCOMPOSE_PROJECT_NAME=fixture\n")
        installation_mode.write_mode(self.root, "full")
        self.observer = SimpleNamespace(root=self.root, mode="full", project="fixture", port=8443,
                                        ca=b"fixture public root", state_volume="fixture_runner-state",
                                        docker=("docker", "--context", "default"))
        self.observer.model = {"services": {"runner": {"environment": {
            "VARDRMAP_URL": "https://vardrsec.localhost:8443/backend", "VARDRMAP_API_KEY": ""}}}}
        self.observer.call = Mock()
        self.store = Store()

    @contextmanager
    def session(self, key=KEY, **verify_options):
        output = io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(redirect_stdout(output))
            for stream in ("stdin", "stdout", "stderr"):
                stack.enter_context(patch.object(getattr(connection.sys, stream), "isatty", return_value=True))
            stack.enter_context(patch.object(connection, "observe", return_value=self.observer))
            stack.enter_context(patch.object(connection, "get_store", return_value=self.store))
            prompt = stack.enter_context(patch.object(connection.getpass, "getpass", return_value=key))
            verify = stack.enter_context(patch.object(connection, "verify_and_report", **verify_options))
            yield output, prompt, verify

    def saved(self):
        with self.session():
            connection.connect(self.root)
        return connection.inspect_connection(self.root)

    def test_connect_persists_only_reference_and_reopens_protected_key(self):
        with self.session() as (output, prompt, verify):
            connection.connect(self.root)
            record = connection.inspect_connection(self.root)
            self.assertEqual(connection.key_for_observer(self.observer), KEY)
        self.assertNotIn(KEY, (self.root / connection.CONNECTION_FILE).read_text())
        self.assertNotIn(KEY, output.getvalue())
        self.assertEqual(record["binding"], connection.binding_for_observer(self.observer))
        self.assertEqual(json.loads(self.store.values[record["reference"]])["key"], KEY)
        prompt.assert_called_once_with("Runner API key: ")
        verify.assert_called_once_with(self.observer, KEY)
        if os.name != "nt":
            self.assertEqual((self.root / connection.CONNECTION_FILE).stat().st_mode & 0o777, 0o600)

    def test_repeated_connect_verifies_saved_key_without_prompt_or_replacement(self):
        before = self.saved()
        with self.session(NEW_KEY) as (_, prompt, verify):
            connection.connect(self.root)
            prompt.assert_not_called()
            verify.assert_called_once_with(self.observer, KEY)
        self.assertEqual(before, connection.inspect_connection(self.root))
        self.assertEqual(len(self.store.values), 1)

    def test_successful_rotation_commits_new_record_then_removes_old(self):
        old = self.saved()
        with self.session(NEW_KEY):
            connection.connect(self.root, replace=True)
        new = connection.inspect_connection(self.root)
        self.assertNotEqual(old["reference"], new["reference"])
        self.assertNotIn(old["reference"], self.store.values)
        self.assertEqual(json.loads(self.store.values[new["reference"]])["key"], NEW_KEY)

    def test_invalid_or_revoked_replacement_preserves_working_connection(self):
        old = self.saved()
        before = dict(self.store.values)
        with self.session(NEW_KEY, side_effect=connection.ConnectionError("Runner key rejected")):
            with self.assertRaises(connection.ConnectionError):
                connection.connect(self.root, replace=True)
        self.assertEqual(old, connection.inspect_connection(self.root))
        self.assertEqual(before, self.store.values)

    def test_uncertain_provider_write_and_failed_atomic_publish_keep_old(self):
        old = self.saved()
        before = dict(self.store.values)
        self.store.fail_write = True
        with self.session(NEW_KEY), self.assertRaises(connection.ConnectionError):
            connection.connect(self.root, replace=True)
        self.assertEqual(self.store.values, before)
        self.store.fail_write = False
        with self.session(NEW_KEY), patch.object(connection.os, "replace", side_effect=OSError("fixture")):
            with self.assertRaises(connection.ConnectionError):
                connection.connect(self.root, replace=True)
        self.assertEqual(old, connection.inspect_connection(self.root))
        self.assertEqual(self.store.values, before)
        self.assertFalse(list(self.root.glob("*.tmp")))

    def test_reference_collision_leaves_published_credential_intact(self):
        old = self.saved()
        before = dict(self.store.values)
        with self.session(NEW_KEY), patch.object(connection.uuid, "uuid4",
                return_value=SimpleNamespace(hex=old["reference"])):
            with self.assertRaisesRegex(connection.ConnectionError, "already occupied"):
                connection.connect(self.root, replace=True)
        self.assertEqual(self.store.values, before)
        self.assertEqual(connection.inspect_connection(self.root), old)

    def test_contact_resume_reuses_protected_candidate_and_checks_owner_before_issuance(self):
        from worker_host import HostRefused

        owner = Mock()
        owner.owner_id.return_value = "local:fixture"
        client = Mock()
        with self.session(), patch.object(connection, "contact_client", return_value=client):
            owner.register_contact.side_effect = HostRefused()
            with self.assertRaisesRegex(connection.ConnectionError, "unconfirmed"):
                connection.enroll_contact(self.observer, self.store, owner)
            pending = connection.inspect_connection(self.root)
            self.assertEqual(pending["stage"], "pending")
            request = owner.register_contact.call_args
            stored = dict(self.store.values)
            secret = json.loads(stored[pending["reference"]])["key"]
            self.assertNotIn(secret, repr(request))
            self.assertNotIn(secret, (self.root / connection.CONNECTION_FILE).read_text())
            owner.owner_id.return_value = "local:other"
            with self.assertRaisesRegex(connection.ConnectionError, "owner"):
                connection.enroll_contact(self.observer, self.store, owner)
            self.assertEqual(owner.register_contact.call_count, 1)
            owner.owner_id.return_value = pending["owner"]
            owner.register_contact.side_effect = None
            identity = connection._identity(pending)
            owner.register_contact.return_value = identity
            client.installation_contact.return_value = identity
            connection.enroll_contact(self.observer, self.store, owner)
            self.assertEqual(owner.register_contact.call_args, request)
            self.assertEqual(self.store.values, stored)
            self.assertEqual(connection.inspect_connection(self.root)["stage"], "active")
            with self.assertRaisesRegex(connection.ConnectionError, "separate owner authorization"):
                connection.key_for_observer(self.observer)
            connection.disconnect(self.root, quiet=True)
            self.assertEqual(self.store.values, {})

    def test_contact_diagnostic_reports_revocation_only_for_an_exact_identity_check(self):
        import worker_host

        owner = Mock()
        owner.owner_id.return_value = "local:fixture"
        owner.register_contact.side_effect = lambda key, binding, *_: {
            "id": key, "binding": binding, "scope": "contact", "owner": "local:fixture"}
        client = worker_host.HostClient.__new__(worker_host.HostClient)
        with self.session(), patch.object(connection, "contact_client", return_value=client), patch.object(client, "_request") as send:
            with patch.object(connection, "check_contact"):
                connection.enroll_contact(self.observer, self.store, owner)
            record = connection.inspect_connection(self.root)
            identity = connection._identity(record)
            for status, reason in ((410, "revoked"), (401, "rejected"), (503, None)):
                send.side_effect = worker_host.HostRefused(registration_failure={
                    "checkpoint": "request", "request_stage": "status", "http_status": status})
                with self.subTest(status=status), self.assertRaises(connection.ConnectionError) as caught:
                    connection.check_contact(self.observer, record)
                self.assertEqual(caught.exception.reason, reason)
                self.assertEqual(send.call_args.kwargs["headers"]["X-Contact-Identity"],
                                 f"{identity['id']}:{identity['binding']}")
                self.assertNotIn("vmct_", str(caught.exception))

    def test_manual_reconnect_resumes_only_the_registered_candidate_without_new_consent(self):
        import uuid
        from worker_host import HostRefused

        owner = Mock()
        owner.owner_id.return_value = "local:fixture"
        binding = connection.binding_for_observer(self.observer)
        revoked = {"owner": "local:fixture", "id": str(uuid.uuid4()), "binding": connection._binding_digest(binding),
                   "scope": "contact", "revoked": True}
        owner.owned_contact.return_value = revoked
        owner.register_contact.side_effect = HostRefused()
        with self.session(), patch.object(connection, "contact_client") as transport, patch.object(connection, "contact_link"):
            with self.assertRaisesRegex(connection.ConnectionError, "unconfirmed"):
                connection.enroll_contact(self.observer, self.store, owner, reconnect=True)
            pending = connection.inspect_connection(self.root)
            self.assertEqual(pending["predecessor"], revoked["id"])
            with self.assertRaisesRegex(connection.ConnectionError, "--reconnect"):
                connection.enroll_contact(self.observer, self.store, owner)
            owner.register_contact.assert_called_once()
            with self.assertRaisesRegex(connection.ConnectionError, "unconfirmed"):
                connection.enroll_contact(self.observer, self.store, owner, reconnect=True)
            fresh = connection.inspect_connection(self.root)
            self.assertEqual(fresh["predecessor"], revoked["id"])
            self.assertNotEqual(fresh["key_id"], pending["key_id"])
            self.assertNotIn(pending["reference"], self.store.values)

            identity = connection._identity(fresh)
            owner.owned_contact.return_value = {**identity, "revoked": False}
            transport.return_value.installation_contact.return_value = identity
            owner.register_contact.reset_mock()
            connection.enroll_contact(self.observer, self.store, owner)
            owner.register_contact.assert_not_called()
            self.assertEqual(connection.inspect_connection(self.root), {**fresh, "stage": "active"})
            connection.observe.assert_called_with(self.root, expected_contact=fresh)

    def test_rotation_reuses_the_activated_slot_after_lost_reply_and_failed_cleanup(self):
        import uuid
        from worker_host import HostRefused

        owner = Mock()
        owner.owner_id.return_value = "local:fixture"
        owner.register_contact.side_effect = lambda key, binding, *_: {
            "id": key, "binding": binding, "scope": "contact", "owner": "local:fixture"}
        op = str(uuid.uuid4())
        with self.session(), patch.object(connection, "check_contact") as check, \
                patch.object(connection, "contact_client") as transport, patch("builtins.input", return_value="yes") as consent:
            connection.enroll_contact(self.observer, self.store, owner)
            old = connection.inspect_connection(self.root)
            status = {"id": op, "key_id": old["key_id"], "owner": old["owner"], "action": "rotate",
                      "binding": connection._binding_digest(old["binding"]), "stage": "requested",
                      "expires_at": "2099-01-01T00:00:00+00:00"}
            owner.contact_operation.side_effect = lambda _: dict(status)

            for field, wrong in (("owner", "local:other"), ("binding", "0" * 64)):
                with patch.dict(status, {field: wrong}), self.assertRaises(connection.ConnectionError):
                    connection.replace_contact(self.observer, self.store, owner, op)
            consent.return_value = "no"
            connection.replace_contact(self.observer, self.store, owner, op)
            owner.contact_step.assert_not_called()
            self.assertEqual(connection.inspect_connection(self.root), old)
            self.assertEqual(list(self.store.values), [old["reference"]])
            consent.return_value = "yes"
            contact = transport.return_value.installation_contact
            contact.return_value = {"id": op, "owner": old["owner"], "binding": status["binding"], "scope": "contact"}

            def advance(operation, binding, step, *_):
                if step == "stage":
                    self.assertEqual(connection.inspect_connection(self.root)["key_id"], old["key_id"])
                    status["stage"] = "staged"
                elif step == "activate":
                    self.assertEqual(connection.inspect_connection(self.root)["key_id"], op)
                    candidate = connection.inspect_connection(self.root)
                    contact.assert_called_with(connection._stored_key(candidate, self.store), report=True, operation=op)
                    status.update(stage="activated", key_id=op)
                    raise HostRefused()  # Map committed before the helper received the reply
                else:
                    return {"id": operation, "finished": True}
                return dict(status)

            owner.contact_step.side_effect = advance
            with patch.dict(contact.return_value, {"binding": "0" * 64}), self.assertRaises(connection.ConnectionError):
                connection.replace_contact(self.observer, self.store, owner, op)
            self.assertEqual(connection.inspect_connection(self.root)["key_id"], old["key_id"])
            self.assertEqual([call.args[2] for call in owner.contact_step.call_args_list], ["stage"])
            with self.assertRaises(HostRefused):
                connection.replace_contact(self.observer, self.store, owner, op)
            self.assertEqual(len(self.store.values), 2)
            check.side_effect = connection.ConnectionError("contact unavailable")
            with self.assertRaisesRegex(connection.ConnectionError, "contact unavailable"):
                connection.replace_contact(self.observer, self.store, owner, op)
            self.assertEqual(len(self.store.values), 2)
            self.assertEqual(connection.inspect_connection(self.root)["key_id"], op)
            check.side_effect = None
            self.store.fail_delete = True
            with self.assertRaises(credential_store.StoreError):
                connection.replace_contact(self.observer, self.store, owner, op)
            self.store.fail_delete = False
            connection.replace_contact(self.observer, self.store, owner, op)
            self.assertEqual([call.args[2] for call in owner.contact_step.call_args_list], ["stage", "stage", "activate", "finish"])
            active = connection.inspect_connection(self.root)
            self.assertEqual(active["key_id"], op)
            self.assertEqual(list(self.store.values), [active["reference"]])
            self.assertNotIn("replacement", active)
            self.assertNotIn("vmct_", (self.root / connection.CONNECTION_FILE).read_text())

    def test_contact_helper_and_separately_enrolled_worker_keep_distinct_custody(self):
        owner = Mock()
        owner.owner_id.return_value = "local:fixture"
        owner.register_contact.side_effect = lambda key, binding, *_: {
            "id": key, "binding": binding, "scope": "contact", "owner": "local:fixture"}
        with self.session(), patch.object(connection, "check_contact"):
            connection.enroll_contact(self.observer, self.store, owner)
        record = connection.inspect_connection(self.root)
        pointer = self.root / ".managed-worker.json"
        pointer.write_bytes(b"separate worker custody")
        saved = dict(self.store.values)
        with patch("distribution_health.Observer") as observer:
            with self.assertRaisesRegex(connection.ConnectionError, "separate credential custody"):
                connection.observe(self.root)
            observer.assert_not_called()
            # The finite contact helper still has to pass ordinary installation verification.
            observer.return_value.installation.return_value = False
            with self.assertRaisesRegex(connection.ConnectionError, "Complete the Full installation"):
                connection.observe(self.root, expected_contact=record)
        with self.assertRaisesRegex(connection.ConnectionError, "contact-only"):
            connection.key_for_observer(self.observer)
        self.assertEqual(pointer.read_bytes(), b"separate worker custody")
        self.assertEqual(self.store.values, saved)

    def test_recovery_link_checks_owner_and_closes_session_before_export(self):
        job, attempt, engagement, key = (str(connection.uuid.uuid4()) for _ in range(4))
        binding = connection.binding_for_observer(self.observer)
        record = {"schema_version": 2, "stage": "active", "binding": binding,
                  "owner": "local:fixture", "key_id": key}
        digest = connection._binding_digest(binding)
        link = f"vardrsec-contact-{digest}:recover/{job}/{attempt}"
        recovery = {"installations": [digest], "engagement_id": engagement, "association_sha256": "a" * 64}
        receipt = {"job_id": job, "managed_attempt_id": attempt, "origin": binding["backend"],
                   "state": "uncertain", "journal_recovery": recovery}
        owner = Mock()
        owner.owner_id.return_value = record["owner"]
        owner.owned_contact.return_value = {**connection._identity(record), "revoked": False}
        owner.execution_receipt.return_value = receipt
        owner.execution_receipt.side_effect = [
            receipt,
            {**receipt, "journal_recovery": {**recovery, "installations": ["b" * 64, digest]}},
        ]
        client = MagicMock()
        client.owner_session.return_value.__enter__.return_value = owner

        def offline(args, *, receipt_match):
            client.owner_session.return_value.__exit__.assert_called_once()
            self.assertEqual(receipt_match, (job, engagement, binding["backend"], "a" * 64))
            self.assertEqual(args.runner_args, ["audit", "export-run", attempt, "--output", "/exports/evidence"])

        with (self.session(), patch.object(connection, "inspect_connection", return_value=record),
              patch.object(connection, "contact_client", return_value=client),
              patch.object(connection, "get_store", side_effect=AssertionError("keyring accessed")),
              patch.object(vardrsec, "invoke_runner", side_effect=offline) as export,
              patch("builtins.input", side_effect=["user", "yes", "user", "no", "user", "user"])):
            connection.open_contact_link(self.root, link)
            client.owner_session.assert_called_once_with("user", KEY, expected_transport=client._owner_transport())
            self.assertEqual(owner.execution_receipt.call_count, 2)
            self.assertEqual(owner.owned_contact.call_count, 2)
            owner.execution_receipt.side_effect = None
            connection.open_contact_link(self.root, link)
            self.assertEqual(owner.execution_receipt.call_count, 3)
            self.assertEqual(owner.owned_contact.call_count, 3)
            owner.execution_receipt.return_value = {**receipt, "managed_attempt_id": job}
            with self.assertRaises(connection.ConnectionError):
                connection.open_contact_link(self.root, link)
            owner.owner_id.return_value = "local:other"
            with self.assertRaises(connection.ConnectionError):
                connection.open_contact_link(self.root, link)
            export.assert_called_once()

    def test_managed_recovery_holds_when_consent_outlives_contact_or_receipt(self):
        job, attempt, engagement, key = (str(connection.uuid.uuid4()) for _ in range(4))
        binding = connection.binding_for_observer(self.observer)
        digest = connection._binding_digest(binding)
        link = f"vardrsec-contact-{digest}:recover/{job}/{attempt}"
        record = {"schema_version": 2, "stage": "active", "binding": binding,
                  "owner": "local:fixture", "key_id": key}
        contact = {**connection._identity(record), "revoked": False}
        recovery = {"installations": [digest], "engagement_id": engagement, "association_sha256": "a" * 64}
        receipt = {"job_id": job, "managed_attempt_id": attempt, "origin": binding["backend"],
                   "state": "cancel_requested", "journal_recovery": recovery}
        scenarios = {
            "revoked contact": ({"owned_contact": {**contact, "revoked": True}}, record),
            "rotated contact": ({"owned_contact": {**contact, "id": attempt}}, record),
            "changed local contact": ({}, {**record, "key_id": attempt}),
            "new uncertain state": ({"execution_receipt": {**receipt, "state": "uncertain"}}, record),
            "changed attempt": ({"execution_receipt": {**receipt, "managed_attempt_id": job}}, record),
            "changed association": ({"execution_receipt": {**receipt, "journal_recovery": {
                **recovery, "association_sha256": "b" * 64,
            }}}, record),
            "lost installation eligibility": ({"execution_receipt": {**receipt, "journal_recovery": {
                **recovery, "installations": ["b" * 64],
            }}}, record),
            "missing fresh receipt": ({"execution_receipt": None}, record),
        }
        for name, (changes, current_record) in scenarios.items():
            with self.subTest(name=name):
                client = MagicMock()
                owner = client.owner_session.return_value.__enter__.return_value
                owner.owner_id.return_value = record["owner"]
                owner.owned_contact.return_value = contact
                owner.execution_receipt.return_value = receipt

                def confirm(message):
                    if message == "Local Map username: ":
                        return "user"
                    self.assertIn("Export this terminal run's evidence?", message)
                    for method, result in changes.items():
                        getattr(owner, method).return_value = result
                    stored.return_value = current_record
                    return "yes"

                with (self.session(),
                      patch.object(connection, "inspect_connection", return_value=record) as stored,
                      patch.object(connection, "contact_client", return_value=client),
                      patch.object(connection, "get_store", side_effect=AssertionError("keyring accessed")),
                      patch.object(vardrsec, "invoke_runner") as export,
                      patch("builtins.input", side_effect=confirm)):
                    with self.assertRaises(connection.ConnectionError):
                        connection.open_contact_link(self.root, link)
                    export.assert_not_called()

    def test_unsigned_link_only_reaches_the_existing_review_for_the_exact_active_owner(self):
        import uuid
        import worker_job

        binding = connection.binding_for_observer(self.observer)
        digest = connection._binding_digest(binding)
        key_id, engagement, job = [str(uuid.uuid4()) for _ in range(3)]
        record = {"schema_version": 2, "stage": "active", "binding": binding, "owner": "local:fixture", "key_id": key_id}
        link = f"vardrsec-contact-{digest}:review/{engagement}/{job}"
        (self.root / ".managed-worker.json").write_text("{}")
        client = MagicMock()
        session = client.owner_session.return_value.__enter__.return_value
        session.owner_id.return_value = record["owner"]
        session.owned_contact.return_value = {"id": key_id, "owner": record["owner"], "scope": "contact",
                                              "binding": digest, "revoked": False}
        with (self.session(), patch.object(connection, "inspect_connection", return_value=record),
              patch.object(connection, "contact_client", return_value=client), patch("builtins.input", return_value="user"),
              patch("worker_cli.setup_path", return_value=self.root / "prepared.json"),
              patch.object(worker_job, "review", return_value={"state": "declined"}) as review,
              patch.object(connection, "get_store", side_effect=AssertionError("unexpected keyring access")),
              patch("worker_cli.dispatch", side_effect=AssertionError("unexpected worker operation"))):
            connection.open_contact_link(self.root, link)
            args = review.call_args.args[1]
            self.assertEqual((args.action, args.job_id, args.engagement_id, args.allow_private_targets),
                             ("job-review", job, engagement, False))
            self.assertEqual(review.call_args.kwargs, {"contact_binding": digest})
            session.owned_contact.return_value["revoked"] = True
            with self.assertRaises(connection.ConnectionError):
                connection.open_contact_link(self.root, link)
            session.owner_id.return_value = "local:other"
            with self.assertRaises(connection.ConnectionError):
                connection.open_contact_link(self.root, link)
            for action in ("approve", "register", "start", "run"):
                with self.assertRaises(connection.ConnectionError):
                    connection.open_contact_link(self.root, link.replace(":review/", ":" + action + "/"))
            review.assert_called_once()

    def test_context_link_confirms_and_reads_only_the_selected_job(self):
        key_id, engagement, job = (str(connection.uuid.uuid4()) for _ in range(3))
        installation = connection.binding_for_observer(self.observer)
        digest = connection._binding_digest(installation)
        record = {"schema_version": 2, "stage": "active", "binding": installation,
                  "owner": "local:fixture", "key_id": key_id}
        link = f"vardrsec-contact-{digest}:context/{engagement}/{job}"
        client = MagicMock()
        session = client.owner_session.return_value.__enter__.return_value
        session.owner_id.return_value = record["owner"]
        session.owned_contact.return_value = {**connection._identity(record), "revoked": False}
        session.job_context.return_value = "registered"

        with (self.session() as (output, _, _),
              patch.object(connection, "inspect_connection", return_value=record),
              patch.object(connection, "contact_client", return_value=client),
              patch.object(connection, "get_store", side_effect=AssertionError("unexpected keyring access")),
              patch.object(vardrsec, "invoke_runner", side_effect=AssertionError("unexpected Runner operation")),
              patch("builtins.input", side_effect=["no", "yes", "user", "yes", "user", "yes", "user"])):
            connection.open_contact_link(self.root, link)
            client.owner_session.assert_not_called()
            connection.open_contact_link(self.root, link)
            self.assertIn(f"Selected job {job} in engagement {engagement}.", output.getvalue())
            self.assertIn("Map approval status: registered.", output.getvalue())
            client.owner_session.assert_called_once_with("user", KEY, expected_transport=client._owner_transport())
            session.job_context.assert_called_once_with(job, engagement, digest)

            with self.assertRaises(connection.ConnectionError):
                connection.open_contact_link(self.root, link.replace(digest, "b" * 64))
            session.owned_contact.return_value["revoked"] = True
            with self.assertRaises(connection.ConnectionError):
                connection.open_contact_link(self.root, link)
            session.owner_id.return_value = "local:other"
            with self.assertRaises(connection.ConnectionError):
                connection.open_contact_link(self.root, link)
            session.job_context.assert_called_once_with(job, engagement, digest)

    def test_ordinary_review_routes_exact_request_and_rejects_changes_before_runner(self):
        job, engagement, key = (str(connection.uuid.uuid4()) for _ in range(3))
        binding = connection.binding_for_observer(self.observer)
        digest = connection._binding_digest(binding)
        record = {"schema_version": 2, "stage": "active", "binding": binding, "owner": "local:fixture", "key_id": key}
        link = f"vardrsec-contact-{digest}:ordinary-review/{engagement}/{job}"
        client = MagicMock()
        owner = client.owner_session.return_value.__enter__.return_value
        owner.owner_id.return_value = record["owner"]
        owner.owned_contact.return_value = {**connection._identity(record), "revoked": False}
        receipt = {"job_id": job, "engagement_id": engagement, "binding": digest,
                   "requested_at": "2026-12-09T12:00:00+00:00", "tool": "httpx", "target_source": "scope"}
        owner.ordinary_run_review.side_effect = [
            receipt, receipt, receipt, receipt, {**receipt, "target_source": "recon"},
        ]
        with (self.session() as (output, _, _),
              patch.object(connection, "inspect_connection", return_value=record),
              patch.object(connection, "contact_client", return_value=client),
              patch.object(vardrsec, "open_ordinary_request") as launch,
              patch.object(connection, "get_store", side_effect=AssertionError("unexpected keyring access")),
              patch("builtins.input", return_value="owner"),
              patch.object(connection.getpass, "getpass", side_effect=["pw", "", "pw", KEY, "pw", KEY, "pw"])):
            with self.assertRaisesRegex(connection.ConnectionError, "does not match"):
                connection.open_contact_link(self.root, link.replace(digest, "f" * 64))
            connection.open_contact_link(self.root, link)
            launch.assert_not_called()
            connection.open_contact_link(self.root, link)
            launch.assert_called_once_with(self.observer, receipt, KEY)
            self.assertIn(f"Job {job} in engagement {engagement}.", output.getvalue())
            with self.assertRaisesRegex(connection.ConnectionError, "selected run request changed"):
                connection.open_contact_link(self.root, link)
            owner.owned_contact.return_value["revoked"] = True
            with self.assertRaises(connection.ConnectionError):
                connection.open_contact_link(self.root, link)
        self.assertEqual(launch.call_count, 1)
        self.assertEqual(owner.ordinary_run_review.call_count, 5)
        owner.ordinary_run_review.assert_called_with(job, engagement, digest)

    def test_ordinary_queue_evidence_is_public_and_bound_to_the_verified_grant(self):
        job = str(connection.uuid.uuid4())
        binding = connection.binding_for_observer(self.observer)
        grant = self.root / "selected-grant.json"
        grant.write_text(json.dumps({"job_id": job, "destinations": []}))
        with (patch.object(connection, "observe", return_value=self.observer) as observe,
              patch.object(connection, "get_store", side_effect=AssertionError("credential access"))):
            self.assertEqual(connection.ordinary_queue_evidence(self.root, grant),
                             {"job_id": job, "origin": binding["backend"],
                              "installation_hint": connection._binding_digest(binding)})
            observe.assert_called_once_with(self.root)
            observe.reset_mock()
            grant.write_text(json.dumps({"job_id": job.upper(), "destinations": []}))
            self.assertIsNone(connection.ordinary_queue_evidence(self.root, grant))
            observe.assert_not_called()
            grant.write_text(json.dumps({"job_id": job, "destinations": []}))
            observe.side_effect = connection.ConnectionError("wrong installation")
            self.assertIsNone(connection.ordinary_queue_evidence(self.root, grant))

    def test_plain_ordinary_receipt_requires_canonical_request_and_no_stop_inference(self):
        job, engagement = (str(connection.uuid.uuid4()) for _ in range(2))
        binding = "a" * 64
        origin = "https://vardrsec.localhost:8443/backend"
        association = {"run_id": "b" * 32, "association_sha256": "c" * 64, "job_id": job,
                       "engagement_id": engagement, "binding": binding, "observed_at": "", "expires_at": ""}
        legacy = {"job_id": job, "origin": origin, "state": "failed", "termination_confirmed": False,
                  "ordinary_journal_recovery": association}
        request = str(connection.uuid.uuid5(connection.uuid.NAMESPACE_URL, f"urn:vardrmap:job-run-request:{job}"))
        plain = {**legacy, "ordinary_claim_observed": True, "ordinary_request_id": request,
                 "ordinary_run_id": association["run_id"]}
        args = job, engagement, binding, origin
        self.assertEqual(connection.ordinary_recovery_receipt(legacy, *args), ("b"*32, "c"*64, "failed"))
        controlled = {**legacy, "ordinary_request_id": request}
        self.assertEqual(connection.ordinary_recovery_receipt(controlled, *args),
                         ("b"*32, "c"*64, "failed", request))
        marker = {"ordinary_evidence_verification": "local-journal-v1"}
        self.assertEqual(connection.ordinary_recovery_receipt({**plain, **marker}, *args),
                         ("b"*32, "c"*64, "failed", request, "local-journal-v1"))
        for invalid in (
            plain,
            {**legacy, **marker},
            {**controlled, **marker},
            {**plain, "ordinary_evidence_verification": "unrecognized"},
            {**plain, "ordinary_evidence_verification": None},
            {**plain, **marker, "ordinary_run_id": "d" * 32},
            {**legacy, "ordinary_claim_observed": True},
            {**legacy, "ordinary_request_id": engagement},
            {**plain, "ordinary_request_id": engagement},
            {**plain, "ordinary_run_id": "d" * 32},
            {**plain, "ordinary_run_id": None},
            {**plain, "ordinary_claim_observed": 1},
            {**plain, "state": "cancelled", "termination_confirmed": True},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(connection.ConnectionError):
                connection.ordinary_recovery_receipt(invalid, *args)

    def test_ordinary_recovery_exports_only_after_consent_and_a_fresh_terminal_receipt(self):
        job, engagement, key = (str(connection.uuid.uuid4()) for _ in range(3))
        binding = connection.binding_for_observer(self.observer)
        digest = connection._binding_digest(binding)
        record = {"schema_version": 2, "stage": "active", "binding": binding, "owner": "local:fixture", "key_id": key}
        link = f"vardrsec-contact-{digest}:ordinary-recover/{engagement}/{job}"
        client = MagicMock()
        session = client.owner_session.return_value.__enter__.return_value
        session.owner_id.return_value = record["owner"]
        session.owned_contact.return_value = {**connection._identity(record), "revoked": False}
        association = {"job_id": job, "engagement_id": engagement, "binding": digest, "run_id": "1" * 32,
                       "association_sha256": "2" * 64, "observed_at": "fixture", "expires_at": "fixture"}
        receipt = {"job_id": job, "origin": binding["backend"], "state": "failed",
                   "termination_confirmed": False, "ordinary_journal_recovery": association}
        session.execution_receipt.side_effect = [
            receipt, receipt, receipt, receipt, {**receipt, "state": "uncertain"},
        ]

        def export_after_owner_session(args, *, ordinary_receipt_match):
            self.assertEqual(client.owner_session.return_value.__exit__.call_count, 2)
            self.assertEqual(ordinary_receipt_match, (job, engagement, binding["backend"], digest, "2" * 64, "failed"))
            self.assertEqual(args.runner_args[:3], ["audit", "export-run", "1" * 32])

        with (self.session(),
              patch.object(connection, "inspect_connection", return_value=record),
              patch.object(connection, "contact_client", return_value=client),
              patch.object(connection, "get_store", side_effect=AssertionError("unexpected keyring access")),
              patch.object(vardrsec, "invoke_runner", side_effect=export_after_owner_session) as export,
              patch("builtins.input", side_effect=["owner", "", "owner", "yes", "owner", "yes", "owner"])):
            connection.open_contact_link(self.root, link)
            export.assert_not_called()
            connection.open_contact_link(self.root, link)
            with self.assertRaisesRegex(connection.ConnectionError, "verified terminal Ordinary"):
                connection.open_contact_link(self.root, link)
            session.owned_contact.return_value["revoked"] = True
            with self.assertRaises(connection.ConnectionError):
                connection.open_contact_link(self.root, link)
        export.assert_called_once()

    def test_delayed_ordinary_recovery_requires_local_verification_before_consent(self):
        job, engagement, key = (str(connection.uuid.uuid4()) for _ in range(3))
        binding = connection.binding_for_observer(self.observer)
        digest = connection._binding_digest(binding)
        record = {"schema_version": 2, "stage": "active", "binding": binding, "owner": "local:fixture", "key_id": key}
        link = f"vardrsec-contact-{digest}:ordinary-recover/{engagement}/{job}"
        client = MagicMock()
        session = client.owner_session.return_value.__enter__.return_value
        session.owner_id.return_value = record["owner"]
        session.owned_contact.return_value = {**connection._identity(record), "revoked": False}
        run, association = "1" * 32, "2" * 64
        request = str(connection.uuid.uuid5(connection.uuid.NAMESPACE_URL, f"urn:vardrmap:job-run-request:{job}"))
        session.execution_receipt.return_value = {
            "job_id": job, "origin": binding["backend"], "state": "failed", "termination_confirmed": False,
            "ordinary_claim_observed": True, "ordinary_run_id": run, "ordinary_request_id": request,
            "ordinary_evidence_verification": "local-journal-v1",
            "ordinary_journal_recovery": {"job_id": job, "engagement_id": engagement, "binding": digest,
                                          "run_id": run, "association_sha256": association,
                                          "observed_at": "fixture", "expires_at": "fixture"},
        }
        with (self.session(),
              patch.object(connection, "inspect_connection", return_value=record),
              patch.object(connection, "contact_client", return_value=client),
              patch.object(vardrsec, "verify_ordinary_witness") as verify,
              patch.object(vardrsec, "invoke_runner") as export,
              patch("builtins.input", side_effect=["owner", "owner", "yes"]) as prompt):
            verify.side_effect = ValueError("Local evidence could not be verified.")
            with self.assertRaisesRegex(ValueError, "could not be verified"):
                connection.open_contact_link(self.root, link)
            self.assertEqual(prompt.call_count, 1)
            export.assert_not_called()
            verify.side_effect = None
            connection.open_contact_link(self.root, link)
            expected_match = (job, engagement, binding["backend"], digest, association, "failed", request)
            verify.assert_called_with(run, expected_match)
            self.assertEqual(export.call_args.kwargs["ordinary_receipt_match"], (*expected_match, "local-journal-v1"))

    def test_context_reply_requires_exact_job_engagement_binding_and_status(self):
        from worker_host import HostRefused, OwnerSession

        job, engagement = (str(connection.uuid.uuid4()) for _ in range(2))
        digest = "a" * 64
        session = OwnerSession(Mock(), "owner-cookie", "csrf")
        exact = {"job_id": job, "engagement_id": engagement, "binding": digest, "approval_state": "registered"}
        with patch.object(session, "_owner_call", return_value=exact) as request:
            self.assertEqual(session.job_context(job, engagement, digest), "registered")
            request.assert_called_once_with("GET", f"/engagements/{engagement}/jobs/{job}/local-context/{digest}")
            for changed in ({"job_id": engagement}, {"engagement_id": job}, {"binding": "b" * 64},
                            {"approval_state": "unexpected"}, {"credential": "unexpected"}):
                request.return_value = {**exact, **changed}
                with self.subTest(changed=changed), self.assertRaises(HostRefused):
                    session.job_context(job, engagement, digest)

    def test_managed_setup_preserves_contact_and_legacy_execution_custody(self):
        import worker_cli

        legacy = self.saved()
        binding = legacy["binding"]
        api, owner, client = Mock(), Mock(), Mock()
        model = {**deepcopy(self.observer.model), "name": "fixture"}
        selected = {"origin": binding["backend"]}
        key = "11111111-1111-4111-8111-111111111111"
        contact = {**legacy, "schema_version": 2, "owner": "local:operator", "key_id": key, "stage": "active"}
        with self.assertRaisesRegex(ValueError, "legacy"):
            worker_cli.setup_contact(self.root, api, client, model=model, preparation=selected)
        self.assertEqual(connection.inspect_connection(self.root), legacy)
        connection._publish(self.root, contact, legacy)
        before = (self.root / connection.CONNECTION_FILE).read_bytes()
        with patch.object(connection, "observe", return_value=self.observer), \
                patch.object(connection, "contact_client", return_value=api), \
                patch.object(connection, "get_store", side_effect=AssertionError("contact secret access")):
            self.assertEqual(worker_cli.setup_contact(self.root, api, client, model=model, preparation=selected), contact)
            for candidate, project, preparation in [(Mock(), "fixture", selected), (api, "elsewhere", selected),
                                                     (api, "fixture", {"origin": None})]:
                with self.subTest(project=project), self.assertRaisesRegex(ValueError, "verified installation"):
                    worker_cli.setup_contact(self.root, candidate, client, model={**model, "name": project}, preparation=preparation)
            for effective in (self.observer.model, model):
                env = effective["services"]["runner"]["environment"]
                with patch.dict(env, VARDRMAP_API_KEY="fixture-only"), \
                        patch("worker_prepare._compose", return_value=json.dumps(model).encode()):
                    with self.assertRaisesRegex(ValueError, "legacy Runner execution credential"):
                        worker_cli.setup_contact(self.root, api, client, preparation=selected)
            expected = {**connection._identity(contact), "revoked": False}
            owner.owner_id.return_value = contact["owner"]
            owner.owned_contact.return_value = expected
            connection.require_active_owned_contact(owner, contact)
            for field, value in (("revoked", True), ("scope", "runner"), ("id", "other"), ("binding", "other")):
                owner.owned_contact.return_value = {**expected, field: value}
                with self.subTest(field=field), self.assertRaises(connection.ConnectionError):
                    connection.require_active_owned_contact(owner, contact)
            owner.owner_id.return_value = "local:other"
            owner.owned_contact.reset_mock()
            with self.assertRaisesRegex(connection.ConnectionError, "owner"):
                connection.require_active_owned_contact(owner, contact)
            owner.owned_contact.assert_not_called()
        self.assertEqual((self.root / connection.CONNECTION_FILE).read_bytes(), before)

    def test_desktop_report_requires_exact_active_local_contact(self):
        record = {"schema_version": 2, "stage": "active", "binding": connection.binding_for_observer(self.observer),
                  "owner": "local:fixture", "key_id": str(connection.uuid.uuid4()), "provider": self.store.name}
        client = Mock()
        key = "vmct_" + "a" * 43
        with patch.object(connection, "contact_client", return_value=client), \
                patch.object(connection, "_stored_key", return_value=key), \
                patch.object(connection, "get_store", return_value=self.store), \
                patch.object(connection, "inspect_connection", return_value=record) as inspect:
            for selected, current, report, expected in (
                (record, record, True, {"desktop_link": True}),
                (record, None, True, {}),
                (record, record, False, {}),
                ({**record, "stage": "pending"}, record, True, {}),
                ({**record, "replacement": {}}, record, True, {}),
            ):
                with self.subTest(stage=selected["stage"], expected=expected):
                    identity = connection._identity(selected)
                    inspect.return_value = current
                    client.installation_contact.return_value = identity
                    connection.check_contact(self.observer, selected, report=report, desktop_link=True)
                    client.installation_contact.assert_called_with(key, report=report, identity=identity, **expected)

    def test_contact_heartbeat_only_verifies_existing_windows_registration(self):
        (self.root / connection.CONNECTION_FILE).write_text("fixture")
        helper = self.root / "runner_connection.py"
        helper.write_text("# inert fixture")
        record = {"schema_version": 2, "stage": "active", "binding": connection.binding_for_observer(self.observer)}
        command = f'"{Path(sys.executable).absolute()}" -E -s "{helper}" "%1"'
        registry = Mock()
        registry.REG_SZ = 1
        registry.OpenKey.side_effect = FileNotFoundError
        args = argparse.Namespace(runner_args=["heartbeat"])
        files = set(self.root.iterdir())
        with patch.object(vardrsec, "ROOT", self.root), \
                patch.object(connection, "inspect_connection", return_value=record), \
                patch.object(connection, "observe", return_value=self.observer), \
                patch.object(connection, "check_contact") as report, \
                patch.object(connection, "_windows_desktop_dispatch", return_value=True) as dispatch, \
                patch.object(connection.sys, "platform", "win32"), \
                patch.dict(sys.modules, {"winreg": registry}), \
                patch.object(vardrsec, "compose") as compose, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(vardrsec.invoke_runner(args).returncode, 0)
            report.assert_called_once_with(self.observer, record, report=True, desktop_link=False)
            dispatch.assert_not_called()

            registry.OpenKey.side_effect = None
            registry.OpenKey.return_value = MagicMock()
            registry.QueryInfoKey.side_effect = [(1, 2), (1, 0), (1, 0), (0, 1)]
            registry.QueryValueEx.side_effect = [
                ("URL:VardrSec installation contact", registry.REG_SZ),
                ("", registry.REG_SZ),
                (command, registry.REG_SZ),
            ]
            report.reset_mock()
            self.assertEqual(vardrsec.invoke_runner(args).returncode, 0)
            report.assert_called_once_with(self.observer, record, report=True, desktop_link=True)
            dispatch.assert_called_once_with("vardrsec-contact-" + connection._binding_digest(record["binding"]), command)
            registry.CreateKey.assert_not_called()
            registry.SetValueEx.assert_not_called()
            registry.DeleteKey.assert_not_called()
            compose.assert_not_called()
        self.assertEqual(set(self.root.iterdir()), files)

    @unittest.skipUnless(sys.platform == "linux", "Linux desktop registration layout")
    def test_linux_verify_only_never_creates_file_or_updates_desktop_database(self):
        helper = self.root / "runner_connection.py"
        helper.write_text("# inert fixture")
        record = {"schema_version": 2, "stage": "active", "binding": connection.binding_for_observer(self.observer)}
        directory = self.root / "applications"
        scheme = "vardrsec-contact-" + connection._binding_digest(record["binding"])
        path = directory / (scheme + ".desktop")
        contents = ("[Desktop Entry]\nType=Application\nName=VardrSec installation contact\n"
                    f'Exec="{Path(sys.executable).absolute()}" -E -s "{helper}" %u\nTerminal=true\nNoDisplay=true\n'
                    f"MimeType=x-scheme-handler/{scheme};\n").encode()
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(self.root)}), \
                patch.object(connection.subprocess, "run") as run, \
                patch.object(connection, "_linux_desktop_dispatch", return_value=True) as dispatch:
            self.assertFalse(connection.verify_registered_contact_link(self.root, record))
            self.assertFalse(directory.exists())
            dispatch.assert_not_called()
            directory.mkdir()
            path.write_bytes(contents)
            self.assertTrue(connection.verify_registered_contact_link(self.root, record))
            dispatch.assert_called_once_with(scheme, path, contents)
            self.assertEqual(path.read_bytes(), contents)
            run.assert_not_called()

    def test_refresh_reports_without_capability_if_desktop_proof_fails(self):
        record = {"schema_version": 2, "stage": "active"}
        with patch.object(connection, "inspect_connection", return_value=record), \
                patch.object(connection, "contact_link", side_effect=[True, subprocess.TimeoutExpired("fixture", 5)]) as register, \
                patch.object(connection, "check_contact") as report, \
                patch.object(vardrsec.sys, "stderr", io.StringIO()):
            vardrsec.refresh_contact_link(self.observer)
            report.assert_called_with(self.observer, record, report=True, desktop_link=True)
            vardrsec.refresh_contact_link(self.observer)
            report.assert_called_with(self.observer, record, report=True, desktop_link=False)
            register.assert_called_with(vardrsec.ROOT, record, verify_desktop=True)

    def test_linux_dispatch_requires_active_graphical_session_and_exact_default(self):
        path = self.root / "fixture.desktop"
        contents = b"verified desktop entry"
        path.write_bytes(contents)
        session = SimpleNamespace(stdout="Active=yes\nRemote=no\nType=wayland\nUser=1000\n")
        default = SimpleNamespace(stdout=path.name + "\n")

        with patch.object(connection.os, "geteuid", return_value=1000, create=True), \
                patch.dict(connection.os.environ, {"WAYLAND_DISPLAY": "wayland-0"}, clear=True), \
                patch.object(connection.subprocess, "run", side_effect=[session, default]) as run:
            self.assertTrue(connection._linux_desktop_dispatch("fixture", path, contents))
            self.assertEqual(run.call_args.args[0], ["/usr/bin/xdg-mime", "query", "default", "x-scheme-handler/fixture"])
            default.stdout = "unrelated.desktop\n"
            run.side_effect = [session, default]
            self.assertFalse(connection._linux_desktop_dispatch("fixture", path, contents))
            default.stdout = path.name + "\n"
            run.side_effect = [session, default]
            path.write_bytes(b"changed desktop entry")
            self.assertFalse(connection._linux_desktop_dispatch("fixture", path, contents))
            session.stdout = session.stdout.replace("Active=yes", "Active=no")
            run.reset_mock(side_effect=True)
            run.return_value = session
            self.assertFalse(connection._linux_desktop_dispatch("fixture", path, contents))
            run.assert_called_once()

        for env in ({}, {"WAYLAND_DISPLAY": "wayland-0", "SSH_CONNECTION": "fixture"}):
            with self.subTest(env=env), patch.object(connection.os, "geteuid", return_value=1000, create=True), \
                    patch.dict(connection.os.environ, env, clear=True), patch.object(connection.subprocess, "run") as run:
                self.assertFalse(connection._linux_desktop_dispatch("fixture", path, contents))
                run.assert_not_called()

    def test_windows_dispatch_requires_visible_station_and_exact_shell_command(self):
        import ctypes

        expected = '"local-python" -E -s "local-helper" "%1"'
        visible = False
        selected_command = expected
        association_status = 0
        user32 = Mock()
        user32.GetProcessWindowStation.return_value = 42

        def station_flags(station, selector, output, size, needed):
            self.assertEqual((station, selector), (42, 1))
            output._obj.flags = int(visible)
            return True

        def default_command(flags, selector, scheme, verb, output, length):
            self.assertEqual((flags, selector, scheme, verb), (0x1020, 1, "fixture", None))
            output.value = selected_command
            return association_status

        user32.GetUserObjectInformationW.side_effect = station_flags
        shell = Mock()
        shell.AssocQueryStringW.side_effect = default_command
        with patch.object(ctypes, "WinDLL", side_effect=lambda name, **kwargs: {
            "user32": user32, "shlwapi": shell,
        }[name], create=True):
            self.assertFalse(connection._windows_desktop_dispatch("fixture", expected))
            shell.AssocQueryStringW.assert_not_called()
            visible = True
            self.assertTrue(connection._windows_desktop_dispatch("fixture", expected))
            association_status = 0x80004003  # E_POINTER, including an insufficient buffer.
            self.assertFalse(connection._windows_desktop_dispatch("fixture", expected))
            association_status = 0
            selected_command = "unrelated command"
            self.assertFalse(connection._windows_desktop_dispatch("fixture", expected))

    def test_protocol_handler_preserves_another_applications_registration(self):
        record = {"schema_version": 2, "binding": connection.binding_for_observer(self.observer)}
        if os.name == "nt":
            import winreg
            def info(entry):
                return next(layout)
            with patch.object(winreg, "OpenKey", return_value=MagicMock()), patch.object(winreg, "QueryInfoKey", side_effect=info), \
                    patch.object(winreg, "QueryValueEx", return_value=("independent handler", winreg.REG_SZ)), \
                    patch.object(winreg, "DeleteKey") as delete, patch.object(winreg, "SetValueEx") as write:
                layout = iter([(1, 2), (1, 0), (1, 0), (0, 1)] * 2)
                with self.assertRaisesRegex(connection.ConnectionError, "Another application"):
                    connection.contact_link(self.root, record)
                connection.contact_link(self.root, record, remove=True)
                delete.assert_not_called()
                write.assert_not_called()
        elif connection.sys.platform == "linux":
            directory = self.root / "applications"
            directory.mkdir()
            path = directory / ("vardrsec-contact-" + connection._binding_digest(record["binding"]) + ".desktop")
            path.write_text("independent handler")
            with patch.dict(os.environ, {"XDG_DATA_HOME": str(self.root)}):
                with self.assertRaisesRegex(connection.ConnectionError, "Another application"):
                    connection.contact_link(self.root, record)
                connection.contact_link(self.root, record, remove=True)
                self.assertEqual(path.read_text(), "independent handler")
        else:
            self.skipTest("Windows and Linux desktop registrations")

    def test_uncertain_save_never_deletes_a_different_protected_value(self):
        old = self.saved()
        def conflict(reference, value):
            self.store.values[reference] = "different protected record"
            raise credential_store.StoreError("reference occupied")

        with self.session(NEW_KEY), patch.object(self.store, "write", side_effect=conflict):
            with self.assertRaises(connection.ConnectionError):
                connection.connect(self.root, replace=True)
        self.assertIn("different protected record", self.store.values.values())
        self.assertEqual(connection.inspect_connection(self.root), old)

    def test_key_scope_or_installation_verification_finishes_before_provider_write(self):
        with self.session(side_effect=connection.ConnectionError("Wrong scope")), \
                patch.object(self.store, "write") as write:
            with self.assertRaises(connection.ConnectionError):
                connection.connect(self.root)
            write.assert_not_called()
        self.assertIsNone(connection.inspect_connection(self.root))

    def test_interruption_after_publication_keeps_the_published_key(self):
        old = self.saved()
        publish = connection._publish

        def interrupted(*args):
            publish(*args)
            raise KeyboardInterrupt

        with self.session(NEW_KEY), patch.object(connection, "_publish", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                connection.connect(self.root, replace=True)
        new = connection.inspect_connection(self.root)
        self.assertNotEqual(old["reference"], new["reference"])
        self.assertEqual(json.loads(self.store.values[new["reference"]])["key"], NEW_KEY)
        self.assertIn(old["reference"], self.store.values)

    def test_changed_ca_or_backend_refuses_before_reading_secret(self):
        self.saved()
        for change in ({"ca": b"different"}, {"port": 9443}):
            observer = deepcopy(self.observer)
            for name, value in change.items():
                setattr(observer, name, value)
            with self.subTest(change=change), patch.object(connection, "get_store") as provider:
                with self.assertRaises(connection.ConnectionError):
                    connection.key_for_observer(observer)
                provider.assert_not_called()

    def test_installation_change_during_verification_does_not_publish(self):
        changed = deepcopy(self.observer)
        changed.ca = b"changed while verifying"
        with self.session(), patch.object(connection, "observe", side_effect=[self.observer, changed]):
            with self.assertRaisesRegex(connection.ConnectionError, "changed during"):
                connection.connect(self.root)
        self.assertEqual(self.store.values, {})
        self.assertIsNone(connection.inspect_connection(self.root))

    def test_hidden_input_unavailable_and_bad_format_never_authenticate_or_persist(self):
        for key in ("password", KEY + "\nother", ""):
            with self.subTest(key_length=len(key)), self.session(key) as (output, _, verify):
                with self.assertRaises(connection.ConnectionError):
                    connection.connect(self.root)
                verify.assert_not_called()
                self.assertNotIn(KEY, output.getvalue())
        with self.session() as (_, prompt, verify), patch.object(connection.sys.stdin, "isatty", return_value=False):
            with self.assertRaisesRegex(connection.ConnectionError, "interactive"):
                connection.connect(self.root)
            prompt.assert_not_called()
            verify.assert_not_called()
        self.assertEqual(self.store.values, {})

    def test_getpass_echo_fallback_is_refused(self):
        with self.session() as (_, prompt, verify):
            prompt.side_effect = connection.getpass.GetPassWarning("fixture")
            with self.assertRaisesRegex(connection.ConnectionError, "hidden"):
                connection.connect(self.root)
            verify.assert_not_called()
        self.assertIsNone(connection.inspect_connection(self.root))

    def test_foreign_checkout_or_project_cannot_read_or_remove_original_key(self):
        old = self.saved()
        original = self.root / connection.CONNECTION_FILE
        for kind in ("root", "project"):
            value = deepcopy(old)
            value["binding"][kind] = str(self.root / "other") if kind == "root" else "other"
            original.write_text(json.dumps(value))
            with self.subTest(kind=kind), patch.object(connection, "get_store") as provider:
                with self.assertRaises(connection.ConnectionError):
                    connection.disconnect(self.root)
                provider.assert_not_called()
        self.assertIn(old["reference"], self.store.values)

    def test_metadata_symlinks_hardlinks_and_public_permissions_are_refused(self):
        self.saved()
        path = self.root / connection.CONNECTION_FILE
        original = path.read_bytes()
        if os.name != "nt":
            path.chmod(0o644)
            with self.assertRaises(connection.ConnectionError):
                connection.inspect_connection(self.root)
            path.chmod(0o600)
        copy = self.root / "copied-reference"
        os.link(path, copy)
        with self.assertRaises(connection.ConnectionError):
            connection.inspect_connection(self.root)
        path.unlink()
        try:
            path.symlink_to(copy)
        except OSError as error:
            if getattr(error, "winerror", None) == 1314:
                self.skipTest("Windows symlink privilege unavailable")
            raise
        with self.assertRaises(connection.ConnectionError):
            connection.inspect_connection(self.root)
        self.assertEqual(copy.read_bytes(), original)

    def test_locked_store_and_conflicting_environment_do_not_fall_back(self):
        self.saved()
        with patch.object(connection, "get_store", side_effect=credential_store.StoreUnavailable("Unlock your keyring")):
            with self.assertRaisesRegex(connection.ConnectionError, "Unlock"):
                connection.key_for_observer(self.observer)
        self.observer.model["services"]["runner"]["environment"]["VARDRMAP_API_KEY"] = NEW_KEY
        with patch.object(connection, "get_store") as provider:
            with self.assertRaisesRegex(connection.ConnectionError, "conflicts"):
                connection.key_for_observer(self.observer)
            provider.assert_not_called()

    def test_disconnect_is_offline_exact_idempotent_and_retains_other_state(self):
        self.saved()
        retained = self.root / "assessment-evidence"
        retained.write_text("keep")
        with patch.object(connection, "get_store", return_value=self.store), \
                patch.object(connection, "observe") as network:
            connection.disconnect(self.root, quiet=True)
            connection.disconnect(self.root, quiet=True)
            network.assert_not_called()
        self.assertEqual(self.store.values, {})
        self.assertFalse((self.root / connection.CONNECTION_FILE).exists())
        self.assertEqual(retained.read_text(), "keep")

    def test_failed_disconnect_preserves_reference_and_key(self):
        old = self.saved()
        self.store.fail_delete = True
        with patch.object(connection, "get_store", return_value=self.store):
            with self.assertRaises(connection.ConnectionError):
                connection.disconnect(self.root)
        self.assertEqual(old, connection.inspect_connection(self.root))
        self.assertIn(old["reference"], self.store.values)

    def test_managed_worker_prevents_using_an_ordinary_saved_key(self):
        self.saved()
        (self.root / ".managed-worker.json").write_text("{}")
        with patch.object(connection, "get_store") as provider:
            with self.assertRaisesRegex(connection.ConnectionError, "managed-worker"):
                connection.key_for_observer(self.observer)
            provider.assert_not_called()

    def test_mapless_refuses_connect_and_dispatch_without_provider(self):
        (self.root / installation_mode.MARKER).unlink()
        installation_mode.write_mode(self.root, "mapless")
        with patch.object(connection, "get_store") as provider:
            with self.assertRaisesRegex(connection.ConnectionError, "Mapless"):
                connection.observe(self.root)
            with patch.object(vardrsec, "ROOT", self.root):
                for action in ("connect", "disconnect"):
                    with self.assertRaisesRegex(ValueError, "Full installation"):
                        vardrsec.dispatch(argparse.Namespace(action=action), None)
            provider.assert_not_called()

    def test_connect_rejects_key_arguments_without_echoing_them(self):
        errors = io.StringIO()
        with patch.object(vardrsec, "ROOT", self.root), patch.object(vardrsec.sys, "argv", ["vardrsec", "connect", "--key", KEY]), \
                patch.object(vardrsec.sys, "stderr", errors), patch.object(connection, "connect") as connect:
            with self.assertRaises(SystemExit) as stopped:
                vardrsec.main()
            self.assertEqual(stopped.exception.code, 2)
            connect.assert_not_called()
        self.assertNotIn(KEY, errors.getvalue())
        self.assertIn("hidden prompt", errors.getvalue())

    def test_connected_launcher_uses_fixed_transport_without_taking_terminal_input(self):
        import connection_transport

        self.saved()
        self.observer.images = {"runner": "sha256:" + "b" * 64}
        args = argparse.Namespace(runner_args=["heartbeat"], component_cli=True)
        bound = (self.observer, KEY, connection.binding_for_observer(self.observer)["ca_sha256"])
        with patch.object(vardrsec, "ROOT", self.root), patch.object(connection, "for_runner", return_value=bound), \
                patch.object(connection_transport, "run", return_value=subprocess.CompletedProcess([], 0)) as transport, \
                patch.object(vardrsec, "compose") as original:
            vardrsec.invoke_runner(args)
            original.assert_not_called()
        command, = transport.call_args.args
        options = transport.call_args.kwargs
        self.assertNotIn(KEY, repr(command))
        self.assertEqual(options["image"], self.observer.images["runner"])
        self.assertEqual(options["backend"], connection.binding_for_observer(self.observer)["backend"])
        self.assertEqual(options["env"]["VARDRMAP_API_KEY"], "")
        self.assertEqual(options["user"], "10001:10001")
        self.assertEqual(command[-1], "heartbeat")
        self.assertIn(connection_transport.RUNNER_SOURCE, command)
        self.assertIn("com.vardrsec.connection=" + options["name"], command)
        self.assertNotIn("-T", command)

    def test_help_and_bare_console_do_not_fetch_saved_key(self):
        self.saved()
        with patch.object(vardrsec, "ROOT", self.root), patch.object(connection, "for_runner") as provider, \
                patch.object(vardrsec, "compose", return_value=subprocess.CompletedProcess([], 0)):
            for command in ([], ["--help"], ["jobs", "--help"], ["workspace", "list"]):
                vardrsec.invoke_runner(argparse.Namespace(runner_args=command, component_cli=True))
            provider.assert_not_called()

    def test_auth_and_runtime_overrides_are_refused_before_secret_retrieval(self):
        self.saved()
        with patch.object(vardrsec, "ROOT", self.root), patch.object(connection, "for_runner") as provider:
            for command in (["login"], ["init"], ["logout"], ["--env", "PATH", "heartbeat"],
                            ["--env", "VARDRMAP_URL", "heartbeat"], ["--env", "PYTHONPATH", "heartbeat"]):
                with self.subTest(command=command), self.assertRaises(ValueError):
                    vardrsec.invoke_runner(argparse.Namespace(runner_args=command))
            provider.assert_not_called()

    def test_connect_container_receives_key_only_on_stdin(self):
        response = {"schema_version": 1, "component": "vardrsec-connect", "status": "ok", "heartbeat": True,
                    "runner_id": "0c61b97f-149e-4126-a548-3fb4110c0157"}
        with patch.object(connection.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(response))) as run:
            connection.verify_and_report(self.observer, KEY)
        args, = run.call_args.args
        options = run.call_args.kwargs
        self.assertNotIn(KEY, repr(args))
        self.assertNotIn(KEY, repr(options["env"]))
        self.assertEqual(json.loads(options["input"])["key"], KEY)
        self.assertIn("--no-deps", args)
        self.assertIn("-T", args)
        self.assertEqual(args[-1], "https://vardrsec.localhost:8443/backend")

    def test_failed_heartbeat_never_counts_as_connection(self):
        for status, heartbeat in (("unknown", False), ("needs_setup", True), ("ok", False)):
            response = {"schema_version": 1, "component": "vardrsec-connect", "status": status, "heartbeat": heartbeat,
                        "runner_id": None}
            with self.subTest(status=status, heartbeat=heartbeat), patch.object(connection.subprocess, "run",
                    return_value=subprocess.CompletedProcess([], 0, json.dumps(response))):
                with self.assertRaises(connection.ConnectionError):
                    connection.verify_and_report(self.observer, KEY)


if __name__ == "__main__":
    unittest.main()
