import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import uninstall


class PipxPromptTests(unittest.TestCase):
    packages = ("vardrrunner", "mcp")

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        # An installation-owned file lets us verify the final uninstall decision.
        self.file = self.root / ".last-update.json"
        self.file.write_text("{}")

    def invoke(self, args=(), replies=(), *, tty=True, packages=None, error=None):
        output = io.StringIO()
        with patch.object(uninstall.sys.stdin, "isatty", return_value=tty), \
             patch.object(output, "isatty", return_value=True), \
             patch.object(uninstall.sys, "stdout", output), \
             patch("builtins.input", side_effect=replies) as prompts, \
             patch.object(uninstall.uninstall_files, "inspect_pipx_runner",
                          return_value=packages, side_effect=error) as inspect, \
             patch.object(uninstall.uninstall_files, "remove_pipx_runner") as remove:
            uninstall.main(self.root, list(args))
        return prompts, inspect, remove, output.getvalue()

    def test_plain_uninstall_offers_named_packages_and_requires_both_confirmations(self):
        prompts, _, remove, _ = self.invoke(replies=["y", "n"], packages=self.packages)
        self.assertIn("vardrrunner, mcp", prompts.call_args_list[0].args[0])
        self.assertIn("Permanently uninstall", prompts.call_args_list[1].args[0])
        remove.assert_not_called()
        self.assertTrue(self.file.exists())

        _, _, remove, _ = self.invoke(replies=["yes", "yes"], packages=self.packages)
        remove.assert_called_once_with(self.packages)
        self.assertFalse(self.file.exists())

    def test_enter_keeps_separate_package(self):
        _, _, remove, _ = self.invoke(replies=["", "y"], packages=self.packages)
        remove.assert_not_called()
        self.assertFalse(self.file.exists())

    def test_absent_or_unavailable_pipx_does_not_block_distribution_removal(self):
        for error in (None, ValueError("invalid metadata"), subprocess.CalledProcessError(1, "pipx")):
            with self.subTest(error=error):
                self.file.touch()
                prompts, inspect, remove, output = self.invoke(replies=["y"], error=error)
                prompts.assert_called_once()
                inspect.assert_called_once()
                remove.assert_not_called()
                self.assertFalse(self.file.exists())
                if error:
                    self.assertIn("could not verify", output.lower())

    def test_unattended_and_preview_skip_optional_detection(self):
        for args, tty, replies in ((["--yes"], True, []), (["--dry-run"], True, []), ([], False, ["y"])):
            with self.subTest(args=args, tty=tty):
                self.file.touch()
                _, inspect, remove, _ = self.invoke(args, replies, tty=tty, packages=self.packages)
                inspect.assert_not_called()
                remove.assert_not_called()

    def test_explicit_preview_names_packages_without_optional_prompt(self):
        prompts, inspect, remove, output = self.invoke(
            ["--dry-run", "--include-pipx-runner"], packages=self.packages)
        inspect.assert_called_once()
        prompts.assert_not_called()
        remove.assert_not_called()
        self.assertIn("vardrrunner, mcp", output)
