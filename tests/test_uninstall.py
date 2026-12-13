import contextlib
from dataclasses import replace
import hashlib
import io
import os
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest.mock import ANY, patch

import recovery
import uninstall
import uninstall_docker
from uninstall_docker import authorize as check_ownership
import vardrsec


class UninstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.env = self.root / ".env"
        self.env.write_text("POSTGRES_PASSWORD=a\nBACKEND_JWT_SECRET=b\nAUTH_SECRET=c\n"
                            "COMPOSE_PROJECT_NAME=first\nCOMPOSE_PROJECT_NAME=recorded\n")
        self.trust = self.root / "trust"
        self.trust.mkdir()
        self.der = b"test-only synthetic certificate bytes"
        self.cert = self.trust / "root.crt"
        self.cert.write_text(ssl.DER_cert_to_PEM_cert(self.der))
        self.docker = uninstall_docker.DockerPlan("daemon", (), (), (), (), (), "proxy", None, ())
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.inventory = stack.enter_context(patch("uninstall_docker.plan", return_value=self.docker))
        self.socket = ("docker", "--host", "unix:///fixture.sock")
        stack.enter_context(patch("uninstall_docker.local_command", return_value=self.socket))
        self.authorize = stack.enter_context(patch("uninstall_docker.authorize"))
        self.remove_docker = stack.enter_context(patch("uninstall_docker.remove"))
        self.read_ca = stack.enter_context(patch("uninstall._docker_ca", return_value=self.der))
        self.untrust = stack.enter_context(patch("uninstall_trust.remove_trust"))
        self.windows_root_absent = stack.enter_context(patch("uninstall_trust.windows_root_absent", return_value=False))
        stack.enter_context(patch("uninstall_files.inspect_pipx_packages", return_value=()))
        stack.enter_context(patch("uninstall_files.inspect_pipx_launchers", return_value=()))
        stack.enter_context(patch("uninstall_files.inspect_component_checkouts", return_value=((), ())))
        stack.enter_context(patch("uninstall_files.runner_profile", return_value=None))
        stack.enter_context(patch("uninstall_files.inspect_windows_gate", return_value=()))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def cli(self, *args):
        with patch.object(vardrsec, "ROOT", self.root), patch.object(sys, "argv", ["vardrsec.py", "uninstall", *args]):
            vardrsec.main()

    def test_preview_and_decline_preserve_runtime_trust_and_configuration(self):
        with patch.object(os, "environ", {**os.environ, "COMPOSE_PROJECT_NAME": "other"}):
            self.cli("--remove-ca-trust", "--dry-run")
            self.assertFalse((self.root / ".update-lock").exists())
            self.inventory.assert_called_once_with(self.root, "recorded", run=ANY)
            with patch("builtins.input", return_value="n"):
                self.cli("--remove-ca-trust")
        self.assertIn("Uninstall cancelled", self.out.getvalue())
        self.read_ca.assert_not_called()
        self.untrust.assert_not_called()
        self.remove_docker.assert_not_called()
        self.authorize.assert_not_called()
        self.assertTrue(self.cert.exists())
        self.assertTrue(self.env.exists())

    def test_uninstalling_either_shared_ca_installation_preserves_host_trust(self):
        for selected, receipt in (("original", True), ("restored", True), ("restored", False)):
            with self.subTest(selected=selected, receipt=receipt), tempfile.TemporaryDirectory() as directory:
                installations = {name: Path(directory).resolve() / name for name in ("original", "restored")}
                for name, root in installations.items():
                    (root / "trust").mkdir(parents=True)
                    project = "original" if name == "original" else "vardrsec-restore-copy"
                    (root / ".env").write_text(
                        "POSTGRES_PASSWORD=a\nBACKEND_JWT_SECRET=b\nAUTH_SECRET=c\n"
                        f"COMPOSE_PROJECT_NAME={project}\n")
                    (root / "trust/root.crt").write_text(ssl.DER_cert_to_PEM_cert(self.der))
                if receipt:
                    (installations["restored"] / "restore-receipt.json").write_text("{}")
                target = installations[selected]
                survivor = installations["restored" if selected == "original" else "original"]
                survivor_env = (survivor / ".env").read_bytes()
                survivor_ca = (survivor / "trust/root.crt").read_bytes()

                uninstall.main(target, ["--yes"])

                self.untrust.assert_not_called()
                project = "original" if selected == "original" else "vardrsec-restore-copy"
                self.remove_docker.assert_called_with(target, project, expected=self.docker, verified_orphan_ca=ANY, run=ANY)
                self.assertFalse((target / ".env").exists())
                self.assertFalse((target / "trust/root.crt").exists())
                self.assertEqual((survivor / ".env").read_bytes(), survivor_env)
                self.assertEqual((survivor / "trust/root.crt").read_bytes(), survivor_ca)

    def test_uninstall_flags_do_not_authorize_host_trust_removal(self):
        env = self.env.read_text()
        options = (("--yes",), ("--yes", "--include-native"),
                   ("--yes", "--ca-sha256", hashlib.sha256(self.der).hexdigest()))
        for args in options:
            with self.subTest(args=args), patch("uninstall_files.inspect_pipx_launchers", return_value=()):
                self.env.write_text(env)
                self.trust.mkdir(exist_ok=True)
                self.cert.write_text(ssl.DER_cert_to_PEM_cert(self.der))
                self.cli(*args)
                self.untrust.assert_not_called()
                self.assertFalse(self.env.exists())
                self.assertFalse(self.cert.exists())

    def test_command_only_registration_is_reported_and_removed_after_confirmation(self):
        self.env.unlink()
        self.cert.unlink()
        with patch("uninstall._powershell_command", return_value=True) as command:
            self.cli("--dry-run")
            command.assert_called_once_with(self.root, "Inspect")
            command.reset_mock()
            with patch("builtins.input", return_value="n"):
                self.cli()
            command.assert_called_once_with(self.root, "Inspect")
            for option in ("-y", "--yes"):
                with self.subTest(option=option), patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
                    command.reset_mock()
                    self.cli(option)
                    self.assertEqual([c.args for c in command.call_args_list],
                                     [(self.root, "Inspect"), (self.root, "Remove")])

    @unittest.skipUnless(sys.platform == "linux", "Linux launcher ownership")
    def test_linux_command_only_registration_respects_preview_and_confirmation(self):
        self.env.unlink()
        self.cert.unlink()
        (self.root / "vardrsec.py").write_text("# fixture\n")
        home = self.root / "home"
        home.mkdir(mode=0o700)
        with patch.dict(os.environ, {"HOME": str(home), "PATH": str(Path(sys.executable).parent)}):
            import linux_command

            linux_command.register(self.root)
            owned = linux_command.inspect(self.root)
            self.assertEqual(len(owned), 2)
            self.cli("--dry-run")
            self.assertIn("Linux commands", self.out.getvalue())
            self.assertEqual(linux_command.inspect(self.root), owned)
            with patch("builtins.input", return_value="n"):
                self.cli()
            self.assertEqual(linux_command.inspect(self.root), owned)
            self.cli("--yes")
            self.assertEqual(linux_command.inspect(self.root), ())
            self.assertTrue((home / ".local/bin").is_dir())

    @unittest.skipUnless(sys.platform == "linux", "Linux launcher ownership")
    def test_unsafe_linux_command_directory_does_not_block_uninstall(self):
        self.env.unlink()
        self.cert.unlink()
        home = self.root / "home"
        outside = self.root / "outside"
        home.mkdir(mode=0o700)
        outside.mkdir()
        (outside / "vardrsec").write_text("keep")
        (home / ".local").symlink_to(outside, target_is_directory=True)
        with patch.dict(os.environ, {"HOME": str(home)}):
            self.cli("--dry-run")
            self.cli("--yes")
        self.assertIn("Linux command registration could not be safely inspected", self.out.getvalue())
        self.assertEqual((outside / "vardrsec").read_text(), "keep")
        self.assertTrue((home / ".local").is_symlink())

    def test_mismatched_ca_or_native_store_failure_preserves_proof_before_teardown(self):
        self.read_ca.return_value = b"other"
        for options in ((), ("--remove-ca-trust",)):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "differs"):
                self.cli("--yes", *options)
        self.untrust.assert_not_called()
        self.read_ca.return_value = self.der
        self.untrust.side_effect = ValueError("store refused")
        with self.assertRaisesRegex(ValueError, "store refused"):
            self.cli("--yes", "--remove-ca-trust")
        self.remove_docker.assert_not_called()
        self.assertTrue(self.env.exists())
        self.assertTrue(self.cert.exists())

    def test_retry_after_docker_failure_then_repeat_is_a_noop(self):
        self.remove_docker.side_effect = [ValueError("engine stopped"), None]
        (self.root / "user-notes.txt").write_text("keep")
        with self.assertRaisesRegex(ValueError, "engine stopped"):
            self.cli("--yes", "--remove-ca-trust")
        self.untrust.assert_called_once_with(self.der)
        self.assertTrue(self.env.exists())
        self.assertTrue(self.cert.exists())
        self.cli("--yes", "--remove-ca-trust")
        self.assertFalse(self.env.exists())
        self.assertFalse(self.trust.exists())
        self.cli("--yes", "--remove-ca-trust")
        self.assertEqual(self.remove_docker.call_count, 2)
        self.assertEqual((self.root / "user-notes.txt").read_text(), "keep")
        self.assertIn("No installed distribution state found", self.out.getvalue())

    def test_host_failure_retains_daemon_bound_proof_until_success(self):
        self.authorize.side_effect = check_ownership
        self.inventory.return_value = replace(self.docker, containers=("1" * 64,))
        (self.root / ".active-images.json").write_text('{"services":{}}')
        receipt = self.root / uninstall_docker.RETRY
        args = ("--include-pipx-runner", "--yes", "--remove-ca-trust",
                "--ca-sha256", hashlib.sha256(self.der).hexdigest())
        with patch("uninstall_files.inspect_pipx_packages", return_value=(("vardrrunner",),)), \
             patch("uninstall_files.remove_pipx_package", side_effect=[ValueError("pipx failed"), None]):
            with self.assertRaisesRegex(ValueError, "pipx failed"):
                self.cli(*args)
            self.read_ca.assert_called_once_with("proxy", "/data", self.socket)
            self.assertTrue(self.env.exists() and receipt.exists())
            self.assertFalse(self.cert.exists())
            self.inventory.return_value = replace(self.docker, daemon="other", proxy_id=None)
            with self.assertRaisesRegex(ValueError, "differ from the recorded"):
                self.cli(*args)
            self.inventory.return_value = replace(self.docker, proxy_id=None)
            self.cli(*args)
        self.untrust.assert_called_once_with(self.der)
        self.assertFalse(self.env.exists() or receipt.exists())

    def test_wrong_empty_daemon_preserves_frozen_install_and_trust_even_with_fingerprint(self):
        self.authorize.side_effect = check_ownership
        self.inventory.return_value = replace(self.docker, proxy_id=None)
        (self.root / ".active-images.json").write_text('{"services":{}}')
        with self.assertRaisesRegex(ValueError, "original local Docker engine"):
            self.cli("--yes", "--remove-ca-trust", "--ca-sha256", hashlib.sha256(self.der).hexdigest())
        self.assertTrue(self.cert.exists() and self.env.exists())
        self.assertFalse((self.root / uninstall_docker.RETRY).exists())
        self.untrust.assert_not_called()
        self.remove_docker.assert_not_called()

    def test_export_only_requires_recorded_fingerprint(self):
        self.env.unlink()
        with self.assertRaisesRegex(ValueError, "original install"):
            self.cli("--yes", "--remove-ca-trust")
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.cli("--yes", "--remove-ca-trust", "--ca-sha256", "0" * 64)
        self.untrust.assert_not_called()
        self.cli("--yes", "--remove-ca-trust", "--ca-sha256", hashlib.sha256(self.der).digest().hex(":"))
        self.untrust.assert_called_once_with(self.der)
        self.inventory.assert_not_called()

    def test_untrusted_windows_export_is_removed_without_touching_trust_stores(self):
        self.env.unlink()
        self.windows_root_absent.return_value = True
        self.cli("-y")
        self.windows_root_absent.assert_called_once_with(self.der)
        self.untrust.assert_not_called()
        self.assertFalse(self.cert.exists())

    def test_default_uninstall_does_not_inspect_shared_native_or_sibling_resources(self):
        with contextlib.ExitStack() as stack:
            for name in ("inspect_pipx_packages", "inspect_pipx_launchers",
                         "inspect_windows_gate", "runner_profile", "inspect_component_checkouts"):
                stack.enter_context(patch("uninstall_files." + name,
                                          side_effect=AssertionError("Unexpected global inventory: " + name)))
            self.cli("--dry-run")
            self.cli("-y")
        self.remove_docker.assert_called_once()
        self.assertFalse(self.env.exists())

    def test_mapless_pipx_removal_requires_native_opt_in(self):
        self.env.unlink()
        self.cert.unlink()
        from installation_mode import write_mode
        write_mode(self.root, "mapless")
        (self.root / ".active-images.mapless.json").write_text(
            '{"name":"ml","services":{"runner":{"image":"sha256:' + "a" * 64 + '"}}}')
        self.inventory.return_value = uninstall_docker.DockerPlan("daemon", (), (), (), (), (), None, None, ())
        with patch("uninstall_files.inspect_pipx_packages", return_value=(("vardrrunner", "mcp"),)), \
             patch("uninstall_files.remove_pipx_package") as remove:
            self.cli("--include-native", "--dry-run")
            remove.assert_not_called()
            self.cli("--include-native", "-y")
            remove.assert_called_once_with(("vardrrunner", "mcp"))
        self.untrust.assert_not_called()
        self.inventory.assert_called_with(self.root, "ml", run=ANY)

    def test_uninstall_helpers_round_trip_without_changing_old_snapshot_formats(self):
        for version in (5, 6):
            original = recovery.snapshot_files(version)
            names = recovery.UNINSTALL_FILES
            self.assertEqual(recovery.snapshot_files(version, metadata={"files": names}), original + names)
            with self.assertRaisesRegex(ValueError, "complete"):
                recovery.snapshot_files(version, metadata={"files": names[:-1]})
        self.assertEqual(recovery.uninstall_files(self.root), ())
        for name in names:
            (self.root / name).touch()
        self.assertEqual(recovery.uninstall_files(self.root), names)

    def test_targeting_an_older_install_resolves_its_own_project_and_rejects_a_backup(self):
        for name in ("vardrsec.py", "versions.json", "compose.yaml"):
            (self.root / name).touch()
        with tempfile.TemporaryDirectory() as source:
            uninstall.main(Path(source), ["--installation", str(self.root), "--dry-run"])
            self.inventory.assert_called_once_with(self.root.resolve(), "recorded", run=ANY)
            self.inventory.reset_mock()
            (self.root / "snapshot.json").touch()
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                uninstall.main(Path(source), ["--installation", str(self.root), "--yes"])
            self.inventory.assert_not_called()
            self.remove_docker.assert_not_called()
