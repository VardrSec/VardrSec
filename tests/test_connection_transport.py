"""Exercise real FIFO delivery separately from mocked Docker orchestration."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import connection_transport as transport


KEY = "vmap_" + "a" * 32
CA = "b" * 64
NAME = "vardrsec-invocation-" + "c" * 32
CONTAINER_ID = "d" * 64
IMAGE = "sha256:" + "e" * 64
BACKEND = "https://vardrsec.localhost:8443/backend"


@unittest.skipUnless(sys.platform == "linux", "Linux container FIFO semantics")
class FifoTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "private handoff"

    def source(self, source):
        return source.replace('"/dev/shm/vardrsec-connection"', repr(str(self.path)))

    def test_real_pipe_preserves_command_stdin_and_cleans_before_dispatch(self):
        suffix = "\nimport json, os, sys\nprint(json.dumps({'packet': _connection_packet.decode(), 'stdin': sys.stdin.read(), 'exists': os.path.exists(" + repr(str(self.path)) + ")}))\n"
        receiver = subprocess.Popen([sys.executable, "-I", "-B", "-c", self.source(transport.HANDOFF_SOURCE) + suffix],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(lambda: receiver.kill() if receiver.poll() is None else None)
        value = transport.packet(KEY, CA)
        sender = subprocess.run([sys.executable, "-I", "-B", "-c", self.source(transport.SENDER_SOURCE)],
                                input=value, text=True, capture_output=True, timeout=5)
        self.assertEqual(sender.returncode, 0, sender.stderr)
        self.assertEqual(sender.stdout, transport.DELIVERED)
        self.assertNotIn(KEY, sender.stdout + sender.stderr)
        output, error = receiver.communicate(b"operator's command stdin\n", timeout=5)
        self.assertEqual(receiver.returncode, 0, error)
        observed = json.loads(output)
        self.assertEqual(json.loads(observed["packet"]), {"key": KEY, "ca_sha256": CA})
        self.assertEqual(observed["stdin"], "operator's command stdin\n")
        self.assertFalse(observed["exists"])
        self.assertFalse(self.path.exists())

    def test_preexisting_handoff_directory_is_not_reused_or_removed(self):
        self.path.mkdir(mode=0o700)
        sentinel = self.path / "retained"
        sentinel.write_text("foreign data")
        result = subprocess.run([sys.executable, "-I", "-B", "-c", self.source(transport.HANDOFF_SOURCE)],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(sentinel.read_text(), "foreign data")

    def test_sender_refuses_regular_file_instead_of_fifo_without_writing(self):
        self.path.mkdir(mode=0o700)
        destination = self.path / "credential"
        destination.write_text("retained")
        destination.chmod(0o600)
        result = subprocess.run([sys.executable, "-I", "-B", "-c", self.source(transport.SENDER_SOURCE)],
                                input=transport.packet(KEY, CA), text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(destination.read_text(), "retained")
        self.assertNotIn(KEY, result.stdout + result.stderr)

    def test_missing_sender_expires_and_removes_fifo(self):
        source = self.source(transport.HANDOFF_SOURCE).replace(" + 20.0", " + 0.1")
        result = subprocess.run([sys.executable, "-I", "-B", "-c", source], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.path.exists())

    def test_sender_rejects_oversized_packet_without_creating_files(self):
        result = subprocess.run([sys.executable, "-I", "-B", "-c", self.source(transport.SENDER_SOURCE)],
                                input="x" * 1024 + "\n", text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.path.exists())


class Client:
    def __init__(self, code=17):
        self.code = code
        self.finished = self.terminated = self.killed = self.interrupt = False

    def poll(self):
        return self.code if self.finished else None

    def wait(self, timeout=None):
        if self.interrupt and timeout is None:
            raise KeyboardInterrupt
        self.finished = True
        return self.code

    def terminate(self):
        self.terminated = self.finished = True

    def kill(self):
        self.killed = self.finished = True


class HostTransportTests(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.calls = []
        self.inspect_count = 0
        self.preexisting = False
        self.startup_missing = False
        self.sender_code = 0
        self.sender_output = transport.DELIVERED
        self.metadata = {
            "id": CONTAINER_ID, "image": IMAGE, "name": "/" + NAME, "running": True, "label": NAME,
            "entrypoint": ["/usr/local/bin/python"],
            "command": ["-I", "-B", "-c", transport.RUNNER_SOURCE, "heartbeat"],
            "user": "10001:10001",
            "environment": ["VARDRMAP_URL=" + BACKEND, "REQUESTS_CA_BUNDLE=/trust/root.crt", "VARDRMAP_API_KEY="],
        }

    def docker_run(self, command, **kwargs):
        self.calls.append((command, kwargs))
        if "inspect" in command:
            self.inspect_count += 1
            if self.startup_missing or (self.inspect_count == 1 and not self.preexisting):
                return subprocess.CompletedProcess(command, 1, stdout="", stderr="not found")
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps(self.metadata), stderr="")
        if "exec" in command:
            return subprocess.CompletedProcess(command, self.sender_code, stdout=self.sender_output, stderr=KEY)
        if "kill" in command:
            return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")
        self.fail("Unexpected Docker command")

    def invoke(self, **options):
        values = dict(docker=["docker", "--context", "selected"], name=NAME, image=IMAGE, backend=BACKEND, key=KEY,
                      ca_sha256=CA, user="10001:10001", cwd="/checkout", env={"VARDRMAP_API_KEY": KEY, "KEEP": "yes"})
        values.update(options)
        return transport.run(["docker", "compose", "run", "--name", NAME, "--label",
                              transport.LABEL + "=" + NAME, "runner", "heartbeat"], **values)

    def test_terminal_inheritance_exact_container_and_exit_status(self):
        with patch.object(subprocess, "Popen", return_value=self.client) as popen, \
                patch.object(subprocess, "run", side_effect=self.docker_run):
            result = self.invoke()
        self.assertEqual(result.returncode, 17)
        kwargs = popen.call_args.kwargs
        for stream in ("stdin", "stdout", "stderr"):
            self.assertNotIn(stream, kwargs)
        self.assertEqual(kwargs["env"]["VARDRMAP_API_KEY"], "")
        self.assertEqual(kwargs["env"]["KEEP"], "yes")
        execution = next((command, options) for command, options in self.calls if "exec" in command)
        self.assertIn(CONTAINER_ID, execution[0])
        self.assertNotIn(NAME, execution[0])
        self.assertEqual(json.loads(execution[1]["input"]), {"key": KEY, "ca_sha256": CA})
        self.assertTrue(execution[1]["capture_output"])
        for command, options in self.calls:
            self.assertNotIn(KEY, " ".join(command))
            self.assertEqual(options["env"]["VARDRMAP_API_KEY"], "")
        self.assertFalse(self.client.terminated)

    def test_windows_watcher_hides_all_docker_children(self):
        with patch("dashboard_dispatcher_service.sys.platform", "win32"), \
                patch("dashboard_dispatcher_service.sys.argv", ["vardrsec.py", "dashboard-dispatch-watch"]), \
                patch.object(subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
                patch.object(subprocess, "Popen", return_value=self.client) as popen, \
                patch.object(subprocess, "run", side_effect=self.docker_run):
            self.invoke()
        self.assertEqual(popen.call_args.kwargs["creationflags"], 0x08000000)
        self.assertTrue(self.calls)
        self.assertTrue(all(options["creationflags"] == 0x08000000 for _, options in self.calls))

    def test_interactive_windows_runner_keeps_its_terminal(self):
        with patch("dashboard_dispatcher_service.sys.platform", "win32"), \
                patch("dashboard_dispatcher_service.sys.argv", ["vardrsec.py", "runner"]), \
                patch.object(subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
                patch.object(subprocess, "Popen", return_value=self.client) as popen, \
                patch.object(subprocess, "run", side_effect=self.docker_run):
            self.invoke()
        self.assertNotIn("creationflags", popen.call_args.kwargs)
        self.assertTrue(all("creationflags" not in options for _, options in self.calls))

    def test_preexisting_name_is_refused_before_launch(self):
        self.preexisting = True
        with patch.object(subprocess, "Popen") as popen, \
                patch.object(subprocess, "run", side_effect=self.docker_run):
            with self.assertRaisesRegex(transport.TransportError, "already exists"):
                self.invoke()
            popen.assert_not_called()
        self.assertFalse(any("exec" in command or "kill" in command for command, _ in self.calls))

    def test_changed_container_identity_or_management_binding_never_gets_key_or_cleanup(self):
        for field, value in (("label", "another owner"), ("user", "0:0"), ("command", ["unrelated"]),
                             ("image", "sha256:" + "f" * 64),
                             ("environment", ["VARDRMAP_URL=https://other.example/backend", "REQUESTS_CA_BUNDLE=/trust/root.crt"]),
                             ("environment", ["VARDRMAP_URL=" + BACKEND, "REQUESTS_CA_BUNDLE=/another/ca.crt"]),
                             ("environment", ["VARDRMAP_URL=" + BACKEND, "REQUESTS_CA_BUNDLE=/trust/root.crt", "VARDRMAP_API_KEY=" + KEY]),
                             ("environment", ["VARDRMAP_URL=" + BACKEND, "REQUESTS_CA_BUNDLE=/trust/root.crt", "VARDRMAP_API_KEY=", "VARDRMAP_API_KEY="]),
                             ("environment", ["VARDRMAP_URL=" + BACKEND, "VARDRMAP_URL=" + BACKEND, "REQUESTS_CA_BUNDLE=/trust/root.crt"]),
                             ("environment", ["VARDRMAP_URL=" + BACKEND, "REQUESTS_CA_BUNDLE=/trust/root.crt", "REQUESTS_CA_BUNDLE=/trust/root.crt"])):
            with self.subTest(field=field):
                self.setUp()
                self.metadata[field] = value
                with patch.object(subprocess, "Popen", return_value=self.client), \
                        patch.object(subprocess, "run", side_effect=self.docker_run):
                    with self.assertRaises(transport.TransportError):
                        self.invoke()
                self.assertTrue(self.client.terminated)
                self.assertFalse(any("exec" in command or "kill" in command for command, _ in self.calls))

    def test_failed_delivery_stops_only_verified_container_and_retains_state(self):
        self.sender_code, self.sender_output = 1, ""
        with patch.object(subprocess, "Popen", return_value=self.client), \
                patch.object(subprocess, "run", side_effect=self.docker_run):
            with self.assertRaises(transport.TransportError) as error:
                self.invoke()
        self.assertNotIn(KEY, str(error.exception))
        kills = [command for command, _ in self.calls if "kill" in command]
        self.assertEqual(kills, [["docker", "--context", "selected", "kill", CONTAINER_ID]])
        self.assertFalse(any("rm" in command or "volume" in command for command, _ in self.calls))
        self.assertTrue(self.client.terminated)

    def test_delivered_marker_handles_fast_container_exit(self):
        self.sender_code = 137
        with patch.object(subprocess, "Popen", return_value=self.client), \
                patch.object(subprocess, "run", side_effect=self.docker_run):
            self.assertEqual(self.invoke().returncode, 17)

    def test_bounded_startup_failure_does_not_guess_container_ownership(self):
        self.startup_missing = True
        with patch.object(transport, "STARTUP_TIMEOUT", 0.05), \
                patch.object(subprocess, "Popen", return_value=self.client), \
                patch.object(subprocess, "run", side_effect=self.docker_run):
            with self.assertRaises(transport.TransportError):
                self.invoke()
        self.assertTrue(self.client.terminated)
        self.assertFalse(any("exec" in command or "kill" in command for command, _ in self.calls))

    def test_interrupt_after_handoff_stops_owned_invocation(self):
        self.client.interrupt = True
        with patch.object(subprocess, "Popen", return_value=self.client), \
                patch.object(subprocess, "run", side_effect=self.docker_run):
            with self.assertRaises(KeyboardInterrupt):
                self.invoke()
        self.assertTrue(self.client.terminated)
        self.assertTrue(any(command[-2:] == ["kill", CONTAINER_ID] for command, _ in self.calls))

    def test_queue_preserves_fixed_privileged_bootstrap_dispatch(self):
        self.metadata["user"] = "0:0"
        self.metadata["entrypoint"] = ["/usr/local/bin/python", "-I", "-B", "-c", transport.QUEUE_SOURCE]
        self.metadata["command"] = ["jobs", "run"]
        self.metadata["environment"].remove("VARDRMAP_API_KEY=")
        with patch.object(subprocess, "Popen", return_value=self.client), \
                patch.object(subprocess, "run", side_effect=self.docker_run):
            self.assertEqual(self.invoke(user="0:0").returncode, 17)
        sender = next(command for command, _ in self.calls if "exec" in command)
        self.assertIn("0:0", sender)
        self.assertTrue(transport.QUEUE_SOURCE.endswith("from vardrrunner.egress_bootstrap import main\nmain()\n"))

    def test_invalid_or_secret_arguments_do_not_start_docker(self):
        with patch.object(subprocess, "Popen") as popen, patch.object(subprocess, "run") as run:
            for options in ({"name": "existing-service"}, {"user": "root"}, {"key": None}, {"ca_sha256": None},
                            {"image": "vardrrunner:development"}, {"image": None}, {"backend": None},
                            {"backend": "https://example.com/backend"}, {"backend": "https://vardrsec.localhost:65536/backend"}):
                with self.subTest(options=options), self.assertRaises(transport.TransportError):
                    self.invoke(**options)
            with self.assertRaises(transport.TransportError):
                transport.run(["docker", KEY], docker=["docker"], name=NAME, image=IMAGE, backend=BACKEND, key=KEY,
                              ca_sha256=CA, user="10001:10001", cwd="/checkout")
            popen.assert_not_called()
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
