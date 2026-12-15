import contextlib
import argparse
import io
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vardrsec


class LifecycleTests(unittest.TestCase):
    def _help(self, root, *argv):
        with (patch.object(vardrsec, "ROOT", root),
              patch.object(sys, "argv", ["vardrsec.py", *argv]),
              patch.object(vardrsec, "dispatch") as dispatch,
              patch.object(vardrsec, "run") as run,
              patch("updater.operation_guard") as guard,
              contextlib.redirect_stdout(io.StringIO()) as out,
              contextlib.redirect_stderr(io.StringIO()) as err):
            try:
                vardrsec.main()
            except SystemExit as exc:
                code = exc.code
            else:
                code = 0
            dispatch.assert_not_called()
            run.assert_not_called()
            guard.assert_not_called()
        return code, out.getvalue(), err.getvalue()

    def test_primary_help_lists_only_distribution_management(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code, output, _ = self._help(root, "--help")
            self.assertEqual(code, 0)
            self.assertEqual(list(root.iterdir()), [])
        self.assertIn("usage: vardrsec <command> [options]", output)
        self.assertIn("VardrSec - Distribution Manager", output)
        self.assertNotIn("vardrsec.py", output)
        self.assertIn("vardrsec install --full", output)
        self.assertIn("vardrsec install --mapless", output)
        self.assertIn("vardrsec uninstall --dry-run", output)
        self.assertIn("vardrsec advanced --help", output)
        for section in ("Setup", "Management", "Maintenance", "Advanced"):
            self.assertIn(section + ":", output)
        for _, group in vardrsec.CLI_PRIMARY_GROUPS:
            for name in group:
                self.assertRegex(output, rf"(?m)^  {name}\s+\S")
        for _, group in vardrsec.CLI_ADVANCED_GROUPS:
            for name in group:
                self.assertNotRegex(output, rf"(?m)^  {name}\s+\S")
        for connection in ("connect", "disconnect"):
            self.assertRegex(output, rf"(?m)^  {connection}\s+\S")
        self.assertNotIn("--network-grant", output)
        self.assertNotIn("--generate-password", output)

    def test_advanced_help_retains_discovery_and_is_not_an_execution_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code, output, _ = self._help(root, "advanced", "--help")
            self.assertEqual(code, 0)
            self.assertIn("usage: vardrsec advanced", output)
            self.assertIn("Call these commands directly", output)
            for _, group in vardrsec.CLI_ADVANCED_GROUPS:
                for name in group:
                    self.assertRegex(output, rf"(?m)^  {name}\s+\S")
            code, bare, _ = self._help(root, "advanced")
            self.assertEqual(code, 0)
            self.assertEqual(bare, output)
            code, _, err = self._help(root, "advanced", "build")
            self.assertEqual(code, 2)
            self.assertIn("unrecognized arguments: build", err)
            self.assertEqual(list(root.iterdir()), [])

    def test_help_reflects_recorded_installation_mode(self):
        for mode in ("full", "mapless"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                vardrsec.write_mode(root, mode)
                original = (root / vardrsec.MARKER).read_bytes()
                code, primary, _ = self._help(root, "--help")
                self.assertEqual(code, 0)
                code, advanced, _ = self._help(root, "advanced", "--help")
                self.assertEqual(code, 0)
                self.assertIn(f"Installation mode: {mode.title()}.", primary)
                self.assertIn(f"Installation mode: {mode.title()}.", advanced)
                self.assertNotIn("vardrsec install --mapless", primary)
                combined = primary + "\n" + advanced
                for name in vardrsec.CLI_FULL_ONLY:
                    if mode == "mapless":
                        self.assertNotRegex(combined, rf"(?m)^  {name}\s+\S")
                    else:
                        self.assertRegex(combined, rf"(?m)^  {name}\s+\S")
                if mode == "full":
                    self.assertIn("VardrMap dashboard", primary)
                else:
                    self.assertIn("runner.ps1 --help", primary)
                    self.assertIn("runner.sh --help", primary)
                self.assertEqual((root / vardrsec.MARKER).read_bytes(), original)

    def test_unmarked_full_and_invalid_marker_help(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".active-images.json").write_text("{}")
            code, output, _ = self._help(root, "--help")
            self.assertEqual(code, 0)
            self.assertIn("Installation mode: Full.", output)
            marker = root / vardrsec.MARKER
            marker.write_text("not JSON")
            code, output, _ = self._help(root, "--help")
            self.assertEqual(code, 0)
            self.assertNotIn("Installation mode:", output)
            self.assertIn("Choose one mode", output)
            self.assertEqual(marker.read_text(), "not JSON")
            code, output, _ = self._help(root, "advanced", "--help")
            self.assertEqual(code, 0)
            self.assertIn("source-notices", output)

    def test_help_groups_preserve_existing_execution_commands(self):
        expected = {
            "install", "start", "stop", "doctor", "status", "version", "uninstall", "finish-setup", "connect", "disconnect",
            "bootstrap", "export-ca", "runner", "worker", "mcp-config", "backup",
            "restore", "seal-backup", "unseal-backup", "update", "cancel-update",
            "configure", "sources", "build", "database-role", "source-notices",
        }
        names = [name for _, group in vardrsec.CLI_GROUPS for name in group]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(names), expected)
        self.assertEqual(set(vardrsec.CLI_COMMANDS), expected)

    def test_help_palette_preserves_text_and_alignment(self):
        for advanced in (False, True):
            with self.subTest(advanced=advanced):
                parser = vardrsec.CLIHelpParser(
                    prog="vardrsec",
                    description=vardrsec.cli_overview(advanced=advanced),
                    formatter_class=argparse.RawDescriptionHelpFormatter,
                )
                plain = parser.format_help()
                styled = vardrsec.colorize_cli_help(plain)
                self.assertEqual(re.sub(r"\x1b\[[0-9;]*m", "", styled), plain)
                self.assertIn("\x1b[36mCommands:\x1b[0m", styled)
                command = "runner" if advanced else "doctor"
                self.assertIn(f"\x1b[33m{command}\x1b[0m", styled)
                self.assertNotIn("\x1b[", plain)

    def test_help_color_respects_terminal_and_opt_out(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        parser = vardrsec.CLIHelpParser(prog="vardrsec")
        for output, environment in (
            (io.StringIO(), {"TERM": "xterm"}),
            (Terminal(), {"NO_COLOR": "1"}),
            (Terminal(), {"TERM": "dumb"}),
        ):
            with self.subTest(environment=environment), patch.dict(os.environ, environment, clear=True):
                parser.print_help(output)
                self.assertEqual(output.getvalue(), parser.format_help())

        # Exercise the rendered interactive path independent of host console
        # availability; actual Windows virtual-terminal support is host-specific.
        output = Terminal()
        with patch.object(vardrsec, "cli_help_colors", return_value=contextlib.nullcontext(True)):
            parser.print_help(output)
        self.assertIn("\x1b[36musage:\x1b[0m", output.getvalue())
        self.assertEqual(re.sub(r"\x1b\[[0-9;]*m", "", output.getvalue()), parser.format_help())

    def test_successful_install_prints_the_mode_specific_primary_help_once(self):
        for mode in ("full", "mapless"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with (
                    patch.object(vardrsec, "ROOT", root),
                    patch.object(sys, "argv", ["vardrsec.py", "install", "--" + mode]),
                    patch("updater.operation_guard", return_value=contextlib.nullcontext()),
                    patch.object(vardrsec, "dispatch", return_value=None) as dispatch,
                    contextlib.redirect_stdout(io.StringIO()) as output,
                ):
                    vardrsec.main()
                dispatch.assert_called_once()
                text = output.getvalue()
                self.assertEqual(text.count("VardrSec - Distribution Manager"), 1)
                self.assertIn(f"Installation mode: {mode.title()}.", text)
                self.assertIn("vardrsec advanced --help", text)
                self.assertNotIn("\x1b[", text)
                if mode == "full":
                    self.assertIn("VardrMap dashboard", text)
                    self.assertIn("Setup enrolls installation contact automatically", text)
                    self.assertNotIn("generate a Runner key", text)
                    self.assertRegex(text, r"(?m)^  finish-setup\s+")
                else:
                    self.assertIn("runner.ps1 --help", text)
                    self.assertNotRegex(text, r"(?m)^  finish-setup\s+")
                self.assertEqual(list(root.iterdir()), [])

    def test_failed_install_never_prints_completion_help(self):
        for error in (RuntimeError("build failed"), SystemExit(2)):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as directory:
                with (
                    patch.object(vardrsec, "ROOT", Path(directory)),
                    patch.object(sys, "argv", ["vardrsec.py", "install", "--full"]),
                    patch("updater.operation_guard", return_value=contextlib.nullcontext()),
                    patch.object(vardrsec, "dispatch", side_effect=error),
                    contextlib.redirect_stdout(io.StringIO()) as output,
                ):
                    with self.assertRaises(type(error)):
                        vardrsec.main()
                self.assertNotIn("VardrSec - Distribution Manager", output.getvalue())

    def test_non_install_commands_do_not_print_completion_help(self):
        with tempfile.TemporaryDirectory() as directory:
            with (
                patch.object(vardrsec, "ROOT", Path(directory)),
                patch.object(sys, "argv", ["vardrsec.py", "doctor"]),
                patch("updater.operation_guard", return_value=contextlib.nullcontext()),
                patch("distribution_health.main", side_effect=lambda *args, **kwargs: print('{"healthy": true}')),
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                vardrsec.main()
            self.assertEqual(output.getvalue(), '{"healthy": true}\n')

    def test_registered_runner_uses_existing_dispatch_and_preserves_arguments(self):
        for argv in ([], ["--help"], ["jobs", "run", "--yes"],
                     ["workspace", "create", "name with spaces", "--destination", "literal path"]):
            with self.subTest(argv=argv), tempfile.TemporaryDirectory() as directory:
                with (
                    patch.object(vardrsec, "ROOT", Path(directory)),
                    patch.object(sys, "argv", ["vardrsec.py", "--runner-cli", *argv]),
                    patch.object(vardrsec, "verify_component_installation") as verify,
                    patch("updater.operation_guard", return_value=contextlib.nullcontext()) as guard,
                    patch.object(vardrsec, "dispatch") as dispatch,
                ):
                    vardrsec.main()
                    verify.assert_called_once()
                    guard.assert_called_once_with(Path(directory), "runner")
                    args = dispatch.call_args.args[0]
                    self.assertEqual(args.action, "runner")
                    self.assertTrue(args.component_cli)
                    self.assertEqual(args.runner_args, argv)
                    self.assertIsNone(args.destination)

    def test_registered_runner_rejects_unpinned_checkout_before_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (patch.object(vardrsec, "ROOT", root),
                  patch.object(sys, "argv", ["vardrsec.py", "--runner-cli", "--help"]),
                  patch("updater.operation_guard", return_value=contextlib.nullcontext()),
                  patch.object(vardrsec, "dispatch") as dispatch):
                with self.assertRaisesRegex(ValueError, "frozen"):
                    vardrsec.main()
                dispatch.assert_not_called()

    def test_registered_runner_bare_uses_real_cli_not_compose_default_help(self):
        with patch.object(vardrsec, "compose", return_value=subprocess.CompletedProcess([], 0)) as compose:
            vardrsec.invoke_runner(argparse.Namespace(runner_args=[], component_cli=True))
        self.assertEqual(compose.call_args.args,
                         ("run", "--rm", "--no-deps", "--pull", "never", "runner", "--"))

    def test_registered_runner_queue_still_uses_egress_guard(self):
        with (patch.object(vardrsec, "read_mode", return_value="full"),
              patch.object(vardrsec, "guarded_queue_run",
                           return_value=subprocess.CompletedProcess([], 0)) as guarded,
              patch.object(vardrsec, "compose") as compose):
            vardrsec.invoke_runner(argparse.Namespace(runner_args=["jobs", "run"], component_cli=True))
        guarded.assert_called_once()
        self.assertEqual(guarded.call_args.args[3], ["jobs", "run"])
        compose.assert_not_called()

    def test_registered_runner_checks_frozen_mapless_project_and_image(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            vardrsec.write_mode(root, "mapless")
            image = "sha256:" + "a" * 64
            (root / ".active-images.mapless.json").write_text(json.dumps({
                "name": "test-mapless", "services": {"runner": {"image": image}},
            }))
            model = {"name": "test-mapless", "services": {"runner": {"image": image}},
                     "volumes": {"runner-state": {"name": "test-mapless_runner-state"}}}
            with (patch.object(vardrsec, "ROOT", root),
                  patch.dict(os.environ, {}, clear=True),
                  patch.object(vardrsec, "compose", return_value=subprocess.CompletedProcess(
                      [], 0, stdout=json.dumps(model))) as compose,
                  patch.object(vardrsec, "run") as run):
                vardrsec.verify_component_installation()
                run.assert_called_once_with("docker", "image", "inspect", image, capture_output=True)
                compose.reset_mock()
                run.reset_mock()
                os.environ["COMPOSE_PROJECT_NAME"] = "other-project"
                with self.assertRaisesRegex(ValueError, "different Compose project"):
                    vardrsec.verify_component_installation()
                compose.assert_not_called()
                run.assert_not_called()

    def test_registered_host_help_is_discovery_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for argv in (["--host"], ["--host", "--help"]):
                with self.subTest(argv=argv), patch.object(vardrsec, "verify_component_installation") as verify:
                    code, output, _ = self._help(root, "--runner-cli", *argv)
                    self.assertEqual(code, 0)
                    self.assertIn("usage: vardrrunner --host", output)
                    for flag in ("--input-directory", "--output-directory", "--authority-volume",
                                 "--network-grant", "--target-network", "--controlled"):
                        self.assertIn(flag, output)
                    self.assertNotIn("--candidate", output)
                    verify.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])

    def test_registered_host_rejects_unknown_options_and_missing_separator(self):
        invalid = (["--input-directory", "files"], ["--input", "files", "--"],
                   ["--project", "other", "--"], ["--build", "--"],
                   ["--env", "TOKEN", "--"], ["workspace", "--"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for argv in invalid:
                with self.subTest(argv=argv), patch.object(vardrsec, "verify_component_installation") as verify:
                    code, _, _ = self._help(root, "--runner-cli", "--host", *argv)
                    self.assertEqual(code, 2)
                    verify.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])

    def test_registered_host_options_and_runner_arguments_keep_separate_meanings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            argv = ["--host", "--input-directory", "reviewed files", "--output-directory", "results folder",
                    "--", "--env", "TOKEN", "workspace", "export", "--destination", "/exports/result",
                    "--host", "literal", "--help"]
            with (patch.object(vardrsec, "ROOT", root),
                  patch.object(sys, "argv", ["vardrsec.py", "--runner-cli", *argv]),
                  patch.object(vardrsec, "verify_component_installation") as verify,
                  patch("updater.operation_guard", return_value=contextlib.nullcontext()) as guard,
                  patch.object(vardrsec, "dispatch") as dispatch):
                vardrsec.main()
            verify.assert_called_once()
            guard.assert_called_once_with(root, "runner")
            args = dispatch.call_args.args[0]
            self.assertEqual(args.action, "runner")
            self.assertTrue(args.component_cli)
            self.assertEqual(args.input_directory, Path("reviewed files"))
            self.assertEqual(args.output_directory, Path("results folder"))
            self.assertIsNone(args.destination)
            self.assertEqual(vardrsec.runner_invocation(args.runner_args),
                             (["-e", "TOKEN"], argv[argv.index("--") + 3:]))
            self.assertEqual(vardrsec.registered_runner_arguments(["workspace", "--host", "literal"]),
                             ["runner", "--", "workspace", "--host", "literal"])

    def test_registered_host_controlled_path_stages_only_reviewed_public_documents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = root / "public documents"
            inputs.mkdir()
            filenames = {"approval.json", "contract.json", "plan.json", "case.json", "execution.json", "trust.json"}
            for name in filenames:
                (inputs / name).write_text("{}")

            def compose(*args, **kwargs):
                self.assertTrue(kwargs["controlled"])
                self.assertFalse(kwargs["check"])
                self.assertEqual(args[:5], ("run", "--rm", "--no-deps", "--pull", "never"))
                self.assertEqual(args[-2:], ("runner", "--local"))
                mount = args[args.index("--volume") + 1]
                staged = Path(mount.removesuffix(":/run/vardr-local:ro"))
                self.assertTrue(mount.endswith(":/run/vardr-local:ro"))
                self.assertNotEqual(staged, inputs)
                self.assertEqual({path.name for path in staged.iterdir()}, filenames)
                return subprocess.CompletedProcess([], 0)

            with (patch.object(vardrsec, "ROOT", root),
                  patch.object(sys, "argv", ["vardrsec.py", "--runner-cli", "--host", "--controlled",
                                             "--input-directory", str(inputs), "--"]),
                  patch.object(vardrsec, "verify_component_installation") as verify,
                  patch("updater.operation_guard", return_value=contextlib.nullcontext()),
                  patch.object(vardrsec, "dispatch", side_effect=lambda args, parser: vardrsec.invoke_runner(args)),
                  patch.object(vardrsec, "compose", side_effect=compose) as launch):
                vardrsec.main()
            verify.assert_called_once()
            launch.assert_called_once()
            self.assertEqual({path.name for path in inputs.iterdir()}, filenames)

    def test_registered_host_rejects_issuer_on_execution_and_preserves_queue_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (patch.object(vardrsec, "ROOT", root),
                  patch.object(vardrsec, "verify_component_installation"),
                  patch("updater.operation_guard", return_value=contextlib.nullcontext()),
                  patch.object(vardrsec, "dispatch", side_effect=lambda args, parser: vardrsec.invoke_runner(args)),
                  patch.object(vardrsec, "compose") as compose,
                  patch.object(vardrsec, "guarded_queue_run",
                               return_value=subprocess.CompletedProcess([], 0)) as guarded):
                with patch.object(sys, "argv", ["vardrsec.py", "--runner-cli", "--host",
                                                 "--authority-volume", "issuer", "--", "jobs", "run"]):
                    with self.assertRaisesRegex(ValueError, "Issuer volumes"):
                        vardrsec.main()
                compose.assert_not_called()
                guarded.assert_not_called()
                with patch.object(sys, "argv", ["vardrsec.py", "--runner-cli", "--host", "--",
                                                 "--env", "TOKEN", "jobs", "run"]):
                    vardrsec.main()
                guarded.assert_called_once()
                self.assertEqual(guarded.call_args.args[3:5], (["jobs", "run"], ["TOKEN"]))
                compose.assert_not_called()

    def test_command_help_is_branded_and_scoped(self):
        expected = {
            "install": ("--full", "--mapless", "--username", "--runner-subnet"),
            "start": ("--runner-subnet",),
            "stop": (),
            "doctor": ("--json", "--details"),
            "status": ("--json", "--details"),
            "version": ("--json",),
            "uninstall": ("--dry-run", "--include-native", "--include-component-checkouts"),
            "finish-setup": ("--username",),
            "bootstrap": ("--username", "--generate-password"),
            "export-ca": (),
            "runner": ("--input-directory", "--output-directory", "--authority-volume",
                       "--network-grant", "--target-network", "--controlled"),
            "mcp-config": (),
            "backup": ("--destination", "--recipient"),
            "restore": ("--backup", "--destination", "--project"),
            "seal-backup": ("--backup", "--destination", "--recipient"),
            "unseal-backup": ("--backup", "--destination", "--identity"),
            "update": ("--candidate", "--backup", "--destination", "--project"),
            "cancel-update": (),
            "configure": (),
            "sources": ("--mapless",),
            "build": (),
            "database-role": ("--backup",),
            "source-notices": ("--destination", "--include-sources"),
        }
        # Test the public command help without reading retained state or invoking Docker.
        options = {flag for flags in expected.values() for flag in flags}
        with tempfile.TemporaryDirectory() as directory, patch.object(vardrsec, "ROOT", Path(directory)):
            for command, flags in expected.items():
                with self.subTest(command=command), patch.object(sys, "argv", ["vardrsec.py", command, "--help"]), \
                        patch.object(vardrsec, "dispatch") as dispatch, contextlib.redirect_stdout(io.StringIO()) as out:
                    with self.assertRaises(SystemExit) as exit:
                        vardrsec.main()
                    self.assertEqual(exit.exception.code, 0)
                    dispatch.assert_not_called()
                    output = out.getvalue()
                    self.assertTrue(output.startswith("usage: vardrsec " + command))
                    self.assertNotIn("vardrsec.py", output)
                    self.assertIn("Example", output)
                    for flag in flags:
                        self.assertIn(flag, output)
                    # Other flags may be mentioned in guidance, so restrict absence
                    # checks to the usage and option definitions.
                    if command in vardrsec.CLI_EXAMPLES:
                        definitions = output.split("\n\n", 1)[0] + "\n" + "\n".join(
                            line for line in output.splitlines() if line.startswith("  --")
                        )
                        for flag in options.difference(flags):
                            self.assertNotIn(flag, definitions)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_worker_help_uses_the_registered_command_name(self):
        import worker_cli

        for argv, prefix in ((["--help"], "vardrsec worker"),
                             (["status", "--help"], "vardrsec worker status")):
            with self.subTest(argv=argv), contextlib.redirect_stdout(io.StringIO()) as out:
                with self.assertRaises(SystemExit) as exit:
                    worker_cli.parser().parse_args(argv)
                self.assertEqual(exit.exception.code, 0)
                self.assertTrue(out.getvalue().startswith("usage: " + prefix))
                self.assertNotIn("vardrsec.py", out.getvalue())

    def test_install_mode_without_command_has_actionable_error(self):
        for mode in ("--full", "--mapless"):
            with self.subTest(mode=mode):
                _, code, err = self._main(mode)
                self.assertEqual(code, 2)
                self.assertIn("vardrsec: error:", err)
                self.assertIn("vardrsec install " + mode, err)
                self.assertNotIn("vardrsec.py", err)

    def test_runner_help_after_separator_reaches_runner(self):
        args, code, _ = self._main("runner", "--", "--help")
        self.assertIsNone(code)
        self.assertEqual(args.runner_args, ["--help"])

    def test_configuration_never_overwrites_keys_or_prints_them(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(vardrsec, "ROOT", Path(directory)),
        ):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                vardrsec.configure()
            original = (Path(directory) / ".env").read_bytes()
            values = dict(line.split("=", 1) for line in original.decode().splitlines())
            keys = [
                values[name]
                for name in (
                    "POSTGRES_PASSWORD",
                    "POSTGRES_APP_PASSWORD",
                    "BACKEND_JWT_SECRET",
                    "AUTH_SECRET",
                )
            ]
            self.assertEqual(len(set(keys)), 4)
            for key in keys:
                self.assertEqual(len(key), 64)
                self.assertNotIn(key, output.getvalue())
            with self.assertRaises(FileExistsError):
                vardrsec.configure()
            self.assertEqual((Path(directory) / ".env").read_bytes(), original)

    def test_source_manifest_cannot_redirect_to_another_repository(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(vardrsec, "ROOT", Path(directory)),
            patch.object(vardrsec, "run") as run,
        ):
            manifest = {
                "components": {"map": {"repository": "other/repo", "commit": "a" * 40}}
            }
            (Path(directory) / "versions.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "Unexpected component"):
                vardrsec.sources()
            run.assert_not_called()

    def test_source_preparation_preserves_a_changed_checkout(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(vardrsec, "ROOT", Path(directory)),
            patch.object(vardrsec, "run") as run,
        ):
            manifest = {
                "components": {
                    "map": {"repository": "VardrSec/VardrMap", "commit": "a" * 40}
                }
            }
            (Path(directory) / "versions.json").write_text(json.dumps(manifest))
            (Path(directory) / ".sources" / "map").mkdir(parents=True)
            (Path(directory) / ".sources" / "map" / ".git").mkdir()
            path = Path(directory) / ".sources" / "map"
            run.side_effect = [
                subprocess.CompletedProcess(
                    [], 0, stdout=str(path.resolve()) + "\n" + str((path / ".git").resolve()) + "\n.git\n"
                ),
                subprocess.CompletedProcess([], 0, stdout="a" * 40),
                subprocess.CompletedProcess([], 0, stdout=" M work.py"),
            ]
            with self.assertRaisesRegex(ValueError, "preserve it"):
                vardrsec.sources()
            self.assertEqual(run.call_count, 3)

    def test_missing_git_fails_before_creating_an_incomplete_source_directory(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(vardrsec, "ROOT", Path(directory)),
            patch.object(vardrsec.shutil, "which", return_value=None),
        ):
            with self.assertRaisesRegex(ValueError, "Required command 'git'"):
                vardrsec.sources()
            self.assertFalse((Path(directory) / ".sources").exists())

    def test_interrupted_initial_fetch_can_resume_without_resetting_user_work(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(vardrsec, "ROOT", Path(directory)),
        ):
            root = Path(directory)
            entries = {
                name: {"repository": "VardrSec/" + repo, "commit": letter * 40}
                for name, repo, letter in (
                    ("map", "VardrMap", "a"),
                    ("runner", "VardrRunner", "b"),
                    ("gate", "VardrGate", "c"),
                )
            }
            (root / "versions.json").write_text(
                json.dumps({"components": entries}), encoding="utf-8"
            )
            failed, checked_out = False, []

            def command(*args, **kwargs):
                nonlocal failed
                path, action = Path(args[2]), args[3]
                if action == "init":
                    (path / ".git").mkdir()
                if action == "fetch" and not failed:
                    failed = True
                    raise subprocess.CalledProcessError(128, args)
                if action == "rev-parse":
                    if "--show-toplevel" in args:
                        return subprocess.CompletedProcess(
                            args, 0, stdout=str(path.resolve()) + "\n" + str((path / ".git").resolve()) + "\n.git\n"
                        )
                    return subprocess.CompletedProcess(args, 128, stdout="")
                if "checkout" in args[3:]:
                    checked_out.append(path.name)
                return subprocess.CompletedProcess(args, 0, stdout="")

            with patch.object(vardrsec, "run", side_effect=command):
                with self.assertRaises(subprocess.CalledProcessError):
                    vardrsec.sources()
                self.assertTrue((root / ".sources/map/.git").is_dir())
                vardrsec.sources()
            self.assertEqual(checked_out, ["map", "runner", "gate"])

    def test_windows_container_mode_fails_before_build(self):
        args = argparse.Namespace(action="build")
        with (
            patch.object(vardrsec.shutil, "which", return_value="docker"),
            patch.object(
                vardrsec,
                "run",
                side_effect=[
                    subprocess.CompletedProcess([], 0, stdout="5.6.1"),
                    subprocess.CompletedProcess([], 0, stdout="windows"),
                ],
            ),
            patch.object(vardrsec, "compose") as compose,
        ):
            with self.assertRaisesRegex(ValueError, "Linux containers"):
                vardrsec.dispatch(args, None)
            compose.assert_not_called()

    def test_generated_bootstrap_is_explicit_and_default_remains_interactive(self):
        for generated in (False, True):
            with (
                self.subTest(generated=generated),
                patch.object(vardrsec, "compose") as compose,
            ):
                vardrsec.dispatch(
                    argparse.Namespace(
                        action="bootstrap",
                        username="operator",
                        generate_password=generated,
                    ),
                    None,
                )
                command = compose.call_args.args
                self.assertEqual("-T" in command, generated)
                self.assertEqual("--generate-password" in command, generated)
                self.assertNotIn("--password", command)

    def _install(self, env_present, started, fail_at=None):
        calls = []
        real = vardrsec.dispatch

        def routed(args, parser):
            if args.action == "install":
                return real(args, parser)
            calls.append(args.action)
            if args.action == fail_at:
                raise RuntimeError("network dropped")

        class Parser:
            def error(self, message):
                raise SystemExit(message)

        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "compose.yaml").write_bytes((vardrsec.ROOT / "compose.yaml").read_bytes())
            if env_present:
                (Path(directory) / ".env").write_text("POSTGRES_PASSWORD=keep")
            with (
                patch.object(vardrsec, "ROOT", Path(directory)),
                patch.object(vardrsec, "dispatch", side_effect=routed),
                patch.object(vardrsec, "require_command"),
                patch.object(vardrsec, "build_prerequisites"),
                patch.object(vardrsec, "has_installation_data", return_value=started),
                patch.object(vardrsec, "select_full_installation"),
                contextlib.redirect_stdout(io.StringIO()) as out,
                contextlib.redirect_stderr(io.StringIO()) as err,
            ):
                try:
                    vardrsec.dispatch(argparse.Namespace(action="install"), Parser())
                    error = None
                except BaseException as exc:  # noqa: BLE001 - the test inspects it
                    error = exc
            kept = (
                (Path(directory) / ".env").read_text()
                if (Path(directory) / ".env").exists()
                else None
            )
        return calls, out.getvalue(), err.getvalue(), error, kept

    def test_install_chains_the_existing_steps_in_order(self):
        calls, out, _, error, _ = self._install(env_present=False, started=False)
        self.assertIsNone(error)
        self.assertEqual(list(vardrsec.INSTALL_STEPS), calls)
        trust_step = ("Import-Certificate" if vardrsec.os.name == "nt" else
                      "macOS CA enrollment" if sys.platform == "darwin" else "update-ca-certificates")
        self.assertIn(trust_step, out)
        self.assertIn("No scans were started", out)

    def test_install_resumes_without_regenerating_secrets(self):
        calls, out, _, error, kept = self._install(env_present=True, started=False)
        self.assertIsNone(error)
        self.assertNotIn("configure", calls)
        self.assertEqual(["sources", "build", "database-role", "start", "export-ca"], calls)
        self.assertIn("Resuming", out)
        self.assertEqual("POSTGRES_PASSWORD=keep", kept)

    def test_install_refuses_once_the_platform_has_been_started(self):
        calls, _, _, error, kept = self._install(env_present=True, started=True)
        self.assertIsInstance(error, SystemExit)
        self.assertEqual([], calls)
        self.assertEqual("POSTGRES_PASSWORD=keep", kept)

    def test_a_failed_step_explains_how_to_resume_and_keeps_credentials(self):
        calls, _, err, error, kept = self._install(env_present=True, started=False, fail_at="build")
        self.assertIsInstance(error, RuntimeError)
        self.assertEqual(["sources", "build"], calls)
        python = "python" if vardrsec.os.name == "nt" else "python3"
        self.assertIn(f"run `{python} vardrsec.py install` again", err)
        self.assertIn("Nothing was deleted", err)
        self.assertEqual("POSTGRES_PASSWORD=keep", kept)


    def test_runner_runs_the_installed_image_set_with_named_variables(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".active-images.json").write_text("{}")
            with (
                patch.object(vardrsec, "ROOT", root),
                patch.object(vardrsec, "run", return_value=subprocess.CompletedProcess([], 0)) as run,
            ):
                vardrsec.dispatch(
                    argparse.Namespace(
                        action="runner",
                        runner_args=["--env", "OWNER_TOKEN", "--env=PEER_TOKEN", "--", "jobs", "list"],
                    ),
                    None,
                )
        command = list(run.call_args.args)
        # The active image file is what a plain `docker compose run` would miss.
        self.assertEqual(
            [
                "docker", "compose",
                "-f", str(root / "compose.yaml"),
                "-f", str(root / ".active-images.json"),
                "run", "--rm", "--no-deps",
                "-e", "OWNER_TOKEN", "-e", "PEER_TOKEN",
                "runner", "jobs", "list",
            ],
            command,
        )

    def test_runner_arguments_after_the_separator_are_passed_unchanged(self):
        self.assertEqual((["-e", "OWNER_TOKEN"], []), vardrsec.runner_invocation(["--", "--env", "OWNER_TOKEN"]))
        flags, command = vardrsec.runner_invocation(
            ["credentials", "approve", "--env", "OWNER_TOKEN", "--destination", "x"]
        )
        self.assertEqual([], flags)
        self.assertEqual(
            ["credentials", "approve", "--env", "OWNER_TOKEN", "--destination", "x"], command
        )

    def test_runner_variable_names_are_checked(self):
        for arguments in (["--env"], ["--env", "A=B"], ["--env=1BAD"], ["--env", "$(id)"]):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                vardrsec.runner_invocation(arguments)

    def _main(self, *argv):
        captured = {}

        def dispatched(args, parser):
            captured["args"] = args

        with (
            patch.object(sys, "argv", ["vardrsec.py", *argv]),
            patch.object(vardrsec, "dispatch", side_effect=dispatched),
            patch("updater.operation_guard", return_value=contextlib.nullcontext()),
            contextlib.redirect_stderr(io.StringIO()) as err,
        ):
            try:
                vardrsec.main()
            except SystemExit as exc:
                return None, exc.code, err.getvalue()
        return captured.get("args"), None, err.getvalue()

    def test_runner_requires_the_separator_so_its_options_stay_its_own(self):
        args, code, err = self._main("runner", "jobs", "run")
        self.assertEqual(2, code)
        self.assertIn("vardrsec runner -- --help", err)
        args, code, _ = self._main("runner", "--", "test-cases", "save", "--destination", "x")
        self.assertIsNone(code)
        self.assertEqual(["test-cases", "save", "--destination", "x"], args.runner_args)
        self.assertIsNone(args.destination)

    def test_mcp_config_prints_a_portable_argument_list_without_opening_installation_state(self):
        with tempfile.TemporaryDirectory(prefix="MCP review ") as directory:
            root = Path(directory)
            with (patch.object(vardrsec, "ROOT", root),
                  patch.object(sys, "argv", ["vardrsec.py", "mcp-config"]),
                  contextlib.redirect_stdout(io.StringIO()) as output):
                vardrsec.main()
            server = json.loads(output.getvalue())["mcpServers"]["vardrrunner-local"]
            self.assertEqual(server, {
                "command": sys.executable,
                "args": [str(root / "vardrsec.py"), "runner", "--", "mcp", "--standalone"],
            })
            self.assertEqual(list(root.iterdir()), [])

    def test_other_actions_still_reject_unknown_arguments(self):
        _, code, err = self._main("start", "--bogus")
        self.assertEqual(2, code)
        self.assertIn("unrecognized arguments: --bogus", err)


if __name__ == "__main__":
    unittest.main()
