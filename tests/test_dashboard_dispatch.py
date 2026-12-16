"""The development dispatcher recognizes only its exact selected launch."""
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

import dashboard_dispatch as dispatch
import vardrsec


class DashboardDispatchTests(TestCase):
    def setUp(self):
        self.binding = "a" * 64
        self.launch = {
            "job_id": str(uuid4()), "engagement_id": str(uuid4()),
            "binding": self.binding, "requested_at": "2026-12-10T14:00:00+00:00",
            "profile": dispatch.PROFILE, "key": "vmap_dashboard_" + "a" * 43,
            "target": "https://example.test",
        }

    def test_no_work_and_valid_original(self):
        self.assertIsNone(dispatch._launch({"launch": None}, self.binding))
        self.assertEqual(dispatch._launch({"launch": self.launch}, self.binding), self.launch)

    def test_wrong_installation_and_generic_keys_refused(self):
        for key, value in [
            ("binding", "b" * 64), ("key", "vmap_" + "a" * 43),
            ("profile", "other"), ("job_id", "-flag"), ("requested_at", "invalid"),
            ("target", []),
        ]:
            with self.subTest(key=key):
                launch = deepcopy(self.launch)
                launch[key] = value
                with self.assertRaises(ValueError):
                    dispatch._launch({"launch": launch}, self.binding)

    def test_revoked_or_missing_contact_does_not_poll(self):
        with patch.object(dispatch, "operation_guard") as lock, \
                patch.object(dispatch.connection, "inspect_connection", return_value=None), \
                patch.object(dispatch.connection, "contact_client") as client:
            lock.return_value.__enter__ = Mock()
            lock.return_value.__exit__ = Mock(return_value=False)
            with self.assertRaises(ValueError):
                dispatch.dispatch_once(Path("."))
            client.assert_not_called()

    def test_private_target_grant_is_exact_and_bound_to_isolated_bridge(self):
        observer = Mock(project="fixture", docker=("docker",), model={"networks": {}})
        request = {"job_id": self.launch["job_id"], "target": "http://10.240.0.10:8080/health"}
        network_id = "b" * 64
        with TemporaryDirectory() as folder, patch.object(
            vardrsec, "_queue_target_network", return_value=(network_id, {"10.240.0.0/24"})
        ) as bridge:
            mounts, name, observed_id = vardrsec._dashboard_target_grant(observer, request, folder)
            self.assertEqual((name, observed_id), ("fixture-target", network_id))
            bridge.assert_called_once_with(("docker",), observer.model, "fixture-target")
            self.assertEqual(mounts[0], "--volume")
            self.assertEqual(json.loads(Path(folder, "dashboard-grant.json").read_text()), {
                "job_id": request["job_id"],
                "destinations": [{"address": "10.240.0.10", "protocol": "tcp", "port": 8080}],
            })
            with self.assertRaisesRegex(ValueError, "outside the isolated target bridge"):
                vardrsec._dashboard_target_grant(observer, {**request, "target": "http://10.241.0.10:8080"}, folder)
            with self.assertRaisesRegex(ValueError, "HTTP URL"):
                vardrsec._dashboard_target_grant(observer, {**request, "target": "10.240.0.10"}, folder)
            self.assertEqual(vardrsec._dashboard_target_grant(
                observer, {**request, "target": "https://example.test"}, folder), ([], None, None))

    def test_advanced_full_review_keeps_its_existing_request_without_dashboard_target(self):
        observer = Mock(root=vardrsec.ROOT, ca=b"test-ca")
        request = {
            "job_id": self.launch["job_id"], "engagement_id": self.launch["engagement_id"],
            "binding": self.binding, "requested_at": self.launch["requested_at"],
            "tool": "httpx", "target_source": "scope",
        }
        with patch("runner_connection.binding_for_observer", return_value={}), \
                patch("runner_connection._binding_digest", return_value=self.binding), \
                patch.object(vardrsec, "_dashboard_target_grant", side_effect=AssertionError("dashboard only")), \
                patch.object(vardrsec, "guarded_queue_run", return_value=Mock(returncode=0)) as run:
            vardrsec.open_ordinary_request(observer, request, "vmap_" + "a" * 20)
        self.assertEqual(run.call_args.args[2], [])
        self.assertFalse(run.call_args.kwargs["dashboard_grant"])
