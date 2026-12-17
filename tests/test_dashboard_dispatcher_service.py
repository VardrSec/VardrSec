"""Startup registration contains only a per-user command, never a contact key."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipIf
from unittest.mock import patch

import dashboard_dispatcher_service as service


class DispatcherStartupTests(TestCase):
    @skipIf(os.name == "nt", "Linux user service paths require a Linux host")
    def test_linux_registration_is_idempotent_and_removable(self):
        with TemporaryDirectory() as directory:
            root = Path(directory) / "install"
            root.mkdir()
            (root / "vardrsec.py").write_text("# entry\n")
            startup = Path(directory) / "user.service"
            with patch.object(service.sys, "platform", "linux"), patch.object(service, "_startup", return_value=startup), \
                    patch.object(service.subprocess, "run") as run:
                service.register(root)
                original = startup.read_text()
                service.register(root)
                self.assertEqual(startup.read_text(), original)
                self.assertIn("dashboard-dispatch-watch", original)
                self.assertNotIn("vmct_", original)
                self.assertEqual(run.call_count, 4)
                service.remove(root)
                self.assertFalse(startup.exists())

    @skipIf(os.name == "nt", "Linux user service paths require a Linux host")
    def test_occupied_entry_is_preserved(self):
        with TemporaryDirectory() as directory:
            root, startup = Path(directory) / "install", Path(directory) / "user.service"
            root.mkdir()
            (root / "vardrsec.py").write_text("# entry\n")
            startup.write_text("unrelated service")
            with patch.object(service.sys, "platform", "linux"), patch.object(service, "_startup", return_value=startup):
                with self.assertRaises(ValueError):
                    service.register(root)
                self.assertEqual(startup.read_text(), "unrelated service")

    def test_windows_startup_uses_current_user_and_rejects_percent_path(self):
        with TemporaryDirectory() as directory:
            root = Path(directory) / "install"
            root.mkdir()
            (root / "vardrsec.py").write_text("# entry\n")
            startup_dir = Path(directory) / "Microsoft/Windows/Start Menu/Programs/Startup"
            startup_dir.mkdir(parents=True)
            with patch.object(service.sys, "platform", "win32"), patch.dict(os.environ, {"APPDATA": directory}), \
                    patch.object(service.subprocess, "DETACHED_PROCESS", 8, create=True), \
                    patch.object(service.subprocess, "CREATE_NEW_PROCESS_GROUP", 512, create=True), \
                    patch.object(service, "watcher_running", side_effect=[False, True, False]), \
                    patch.object(service.subprocess, "Popen") as popen:
                service.register(root)
                service.register(root)
                service.register(root)
                startup = startup_dir / (service._name(root) + ".vbs")
                self.assertTrue(startup.exists())
                self.assertIn("dashboard-dispatch-watch", startup.read_text())
                self.assertEqual(popen.call_count, 2)
                service.remove(root)
                self.assertFalse(startup.exists())
                bad = Path(directory) / "bad%name"
                bad.mkdir()
                (bad / "vardrsec.py").write_text("# entry\n")
                with self.assertRaises(ValueError):
                    service.register(bad)

    def test_windows_watcher_hides_distribution_docker_calls(self):
        import vardrsec

        result = service.subprocess.CompletedProcess(("docker", "info"), 0)
        with patch.object(service.sys, "platform", "win32"), \
                patch.object(service.sys, "argv", ["vardrsec.py", "dashboard-dispatch-watch"]), \
                patch.object(service.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
                patch.object(vardrsec.subprocess, "run", return_value=result) as run:
            vardrsec.run("docker", "info")
        self.assertEqual(run.call_args.kwargs["creationflags"], 0x08000000)

        with patch.object(service.sys, "platform", "win32"), \
                patch.object(service.sys, "argv", ["vardrsec.py", "runner"]), \
                patch.object(vardrsec.subprocess, "run", return_value=result) as run:
            vardrsec.run("docker", "info")
        self.assertNotIn("creationflags", run.call_args.kwargs)

    @skipIf(os.name != "nt", "Windows watcher locking requires Windows")
    def test_windows_watcher_lock_detects_live_process_and_releases_after_exit(self):
        with TemporaryDirectory() as directory:
            with service.watch_lock(directory) as acquired:
                self.assertTrue(acquired)
                self.assertTrue(service.watcher_running(directory))
                with service.watch_lock(directory) as second:
                    self.assertFalse(second)
            self.assertFalse(service.watcher_running(directory))

    def test_existing_full_start_registers_only_with_active_contact_and_enabled_dispatch(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            record = {"schema_version": 2, "stage": "active"}
            model = '{"services":{"api":{"environment":{"VARDRMAP_AUTO_DISPATCH":"1","VARDRMAP_DASHBOARD_RUN_AUTHORITY":"1"}}}}'
            with patch("runner_connection.inspect_connection", return_value=record), \
                    patch("recovery.compose", return_value=type("Result", (), {"stdout": model})()), \
                    patch.object(service, "register") as register:
                self.assertTrue(service.register_if_ready(root))
                register.assert_called_once_with(root.resolve())
                register.reset_mock()
                (root / ".managed-worker.json").write_text("{}")
                self.assertFalse(service.register_if_ready(root))
                register.assert_not_called()
                (root / ".managed-worker.json").unlink()
                with patch("runner_connection.inspect_connection", return_value=None):
                    self.assertFalse(service.register_if_ready(root))
                register.assert_not_called()
                disabled = model.replace('"VARDRMAP_AUTO_DISPATCH":"1"', '"VARDRMAP_AUTO_DISPATCH":"0"')
                with patch("recovery.compose", return_value=type("Result", (), {"stdout": disabled})()):
                    self.assertFalse(service.register_if_ready(root))
                register.assert_not_called()
