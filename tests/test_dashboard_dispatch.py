"""The development dispatcher recognizes only its exact selected launch."""
from copy import deepcopy
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

import dashboard_dispatch as dispatch


class DashboardDispatchTests(TestCase):
    def setUp(self):
        self.binding = "a" * 64
        self.launch = {
            "job_id": str(uuid4()), "engagement_id": str(uuid4()),
            "binding": self.binding, "requested_at": "2026-12-10T14:00:00+00:00",
            "profile": dispatch.PROFILE, "key": "vmap_dashboard_" + "a" * 43,
        }

    def test_no_work_and_valid_original(self):
        self.assertIsNone(dispatch._launch({"launch": None}, self.binding))
        self.assertEqual(dispatch._launch({"launch": self.launch}, self.binding), self.launch)

    def test_wrong_installation_and_generic_keys_refused(self):
        for key, value in [
            ("binding", "b" * 64), ("key", "vmap_" + "a" * 43),
            ("profile", "other"), ("job_id", "-flag"), ("requested_at", "invalid"),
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
