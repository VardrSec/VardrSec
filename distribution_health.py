"""Observed distribution readiness, separate from assessment authorization.

Status and version inspect existing resources. Doctor additionally runs a fixed,
bounded diagnostic in the selected toolkit with retained state mounted read-only.
No report is cached, and no external release service is contacted.
"""

from collections import Counter
from datetime import datetime, timezone
import hashlib
import http.client
import json
import sys
from contextlib import nullcontext
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import uuid

from installation_mode import (
    FULL_RUNNER_SETUP_GUIDE, MAPLESS_RUNNER_SETUP_GUIDE, compose_files, read_mode, read_project,
)
from distribution_version import _object, _read, collect_versions


STATES = ("ok", "warn", "fail", "needs_setup", "unknown", "not_applicable")
IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
IDENTIFIER = re.compile(r"[0-9a-f]{12,64}")
PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
CORE = ("db", "api", "web", "proxy")
FRESH_SECONDS = 120
DASHBOARD_CHECK = "Dashboard jobs"
ACCOUNT_QUERY = (
    "BEGIN READ ONLY; SET LOCAL statement_timeout='3000ms'; "
    "SELECT EXISTS (SELECT 1 FROM public.local_credentials); ROLLBACK;"
)


def timestamp():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def fresh(value, *, now=None):
    if not isinstance(value, str) or len(value) > 64:
        return False
    try:
        # Docker emits nanoseconds; retain portable microseconds for Python 3.10.
        normalized = re.sub(r"(\.\d{6})\d+(?=Z|[+-]|$)", r"\1", value)
        observed = datetime.fromisoformat(normalized.replace("Z", "+00:00"))
        if observed.tzinfo is None:
            return False
        age = ((now or datetime.now(timezone.utc)) - observed).total_seconds()
        return -30 <= age <= FRESH_SECONDS
    except (TypeError, ValueError, OverflowError):
        return False


def readiness_response(code, value, *, now=None):
    """Accept only a fresh, internally coherent public Map readiness contract."""
    if (not isinstance(value, dict) or type(value.get("schema_version")) is not int
            or value["schema_version"] != 1 or value.get("component") != "vardrmap-api"
            or not fresh(value.get("checked_at"), now=now)):
        return "unknown", "The API readiness observation is missing, stale or unsupported."
    checks = value.get("checks")
    if (not isinstance(checks, dict) or set(checks) != {"database", "migrations"}
            or checks["database"] not in ("ok", "unavailable")
            or checks["migrations"] not in ("current", "not_current", "unavailable", "not_checked")
            or (checks["database"] == "unavailable") != (checks["migrations"] == "not_checked")):
        return "unknown", "The API readiness response is inconsistent."
    ready = checks == {"database": "ok", "migrations": "current"}
    if code != (200 if ready else 503) or value.get("status") != ("ready" if ready else "not_ready"):
        return "unknown", "The API status and readiness observation disagree."
    if ready:
        return "ok", "The API reached PostgreSQL and confirmed current migrations."
    return "fail", ("The API cannot reach PostgreSQL." if checks["database"] == "unavailable"
                    else "The API could not confirm current database migrations.")


class ObservationError(Exception):
    """An intentionally public message, never a subprocess or server exception."""


class Observer:
    def __init__(self, root):
        self.root = Path(root)
        self.checks = []
        self.mode = None
        self.project = None
        self.model = {}
        self.images = {}
        self.observed_images = {}
        self.containers = {}
        self.docker = ("docker",)
        self.state_volume = None
        self.port = None
        self.ca = None
        self.started_at = timestamp()
        self.selection_bytes = None

    def add(self, name, status, detail, *, category="installation", required=True, remediation=""):
        assert status in STATES
        self.checks.append({"name": name, "status": status, "category": category,
                            "required": required, "detail": detail, "remediation": remediation,
                            "observed_at": timestamp()})

    def call(self, *args, timeout=15, env=None, check=True, input=None):
        # Captured raw output can contain Compose environment values. It never
        # reaches the public report, including failed command diagnostics.
        try:
            result = subprocess.run(args, cwd=self.root, capture_output=True, text=True,
                                    encoding="utf-8", errors="replace", check=False,
                                    timeout=timeout, env=env, input=input)
        except (OSError, subprocess.SubprocessError):
            raise ObservationError("The local diagnostic command could not complete.") from None
        if check and result.returncode:
            raise ObservationError("The local diagnostic command did not succeed.")
        return result

    def json_call(self, *args, **kwargs):
        result = self.call(*args, **kwargs)
        if len(result.stdout) > 4 * 1024 * 1024:
            raise ObservationError("The diagnostic response exceeded its limit.")
        try:
            return json.loads(result.stdout, object_pairs_hook=_object)
        except (TypeError, ValueError):
            raise ObservationError("The diagnostic response was not valid JSON.") from None

    def installation(self):
        from uninstall import installed_project

        self.mode = read_mode(self.root)
        expected = {"runner"} if self.mode == "mapless" else {*CORE, "runner"}
        selected = compose_files(self.root)
        if len(selected) != 2:
            self.add("installation", "needs_setup", "No completed frozen installation was found.",
                     remediation="Use the installer in a separate clean checkout; preserve any existing data.")
            return False
        self.selection_bytes = _read(selected[1], limit=16384)
        record = json.loads(self.selection_bytes, object_pairs_hook=_object)
        definitions = record.get("services") if isinstance(record, dict) else None
        if (not isinstance(definitions, dict) or set(definitions) != expected
                or any(not isinstance(v, dict) or set(v) != {"image"}
                       or not isinstance(v["image"], str) or not IMAGE.fullmatch(v["image"])
                       for v in definitions.values())):
            raise ValueError("Invalid frozen image identities")
        self.images = {name: item["image"] for name, item in definitions.items()}
        self.project = installed_project(self.root)
        if (not isinstance(self.project, str) or not PROJECT.fullmatch(self.project)
                or self.mode == "mapless" and read_project(self.root) != self.project):
            raise ValueError("Ambiguous installation project")
        if (any(k.upper().startswith("COMPOSE_") and k.upper() != "COMPOSE_PROJECT_NAME"
                for k in os.environ)
                or os.environ.get("COMPOSE_PROJECT_NAME", self.project) != self.project):
            raise ValueError("Conflicting Compose environment")
        for path in selected:
            _read(path, limit=1024 * 1024)
        self.add("installation", "ok", "The installation mode, project and frozen image selection are recorded.")
        return True

    def engine_and_model(self):
        context, endpoint = os.environ.get("DOCKER_CONTEXT"), os.environ.get("DOCKER_HOST")
        if context or not endpoint:
            context = context or self.call("docker", "context", "show").stdout.strip()
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", context):
                raise ObservationError("The Docker context could not be identified.")
            endpoint = self.call("docker", "context", "inspect", context, "--format",
                                 "{{.Endpoints.docker.Host}}").stdout.strip()
            self.docker = ("docker", "--context", context)
        else:
            self.docker = ("docker", "--host", endpoint)
        if not endpoint.startswith(("unix:///", "npipe:////./pipe/")):
            raise ObservationError("Installation diagnostics require the local Docker Engine.")
        if self.call(*self.docker, "info", "--format", "{{.OSType}}").stdout.strip() != "linux":
            raise ObservationError("The selected Docker Engine must use Linux containers.")
        self.add("Docker Engine", "ok", "The selected local Docker Engine uses Linux containers.")
        flags = [arg for path in compose_files(self.root) for arg in ("-f", str(path))]
        self.model = self.json_call(*self.docker, "compose", *flags, "-p", self.project,
                                    "--profile", "tools", "config", "--format", "json")
        if (not isinstance(self.model, dict) or self.model.get("name") != self.project
                or set(self.model.get("services", {})) != set(self.images)
                or any(self.model["services"][name].get("image") != image
                       for name, image in self.images.items())
                or self.model.get("volumes", {}).get("runner-state", {}).get("name")
                != self.project + "_runner-state"):
            raise ValueError("Effective model does not match installed selection")
        self.add("effective configuration", "ok", "Compose selects the recorded project and exact component images.")
        self.runner_model()

    def dashboard_observation(self):
        """Describe configured behavior only. A Compose model cannot prove execution."""
        environment = self.model["services"]["api"].get("environment")
        single = "Single-job configuration unknown."
        if isinstance(environment, dict):
            settings = (environment.get("VARDRMAP_DASHBOARD_RUN_AUTHORITY"),
                        environment.get("VARDRMAP_AUTO_DISPATCH"))
            if all(value in ("0", "1") for value in settings):
                single = ("Automatic start configured for eligible single jobs."
                          if settings == ("1", "1") else "Single jobs queue only.")
        self.add(DASHBOARD_CHECK, "unknown",
                 f"{single} Pipelines queue only. Execution unverified.",
                 category="execution", required=False)

    def runner_model(self):
        """Observe the normal Runner boundary, not just the hardened probe."""
        runner = self.model["services"]["runner"]
        unsafe = ("privileged", "cap_add", "network_mode", "pid", "ipc", "userns_mode", "devices",
                  "device_cgroup_rules", "volumes_from", "use_api_socket", "sysctls", "entrypoint")
        environment = runner.get("environment") or {}
        expected_environment = {"VARDRMAP_URL", "VARDRMAP_API_KEY", "REQUESTS_CA_BUNDLE"} if self.mode == "full" else set()
        if (any(runner.get(name) for name in unsafe) or runner.get("cap_drop") != ["ALL"]
                or runner.get("security_opt") != ["no-new-privileges:true"]):
            raise ValueError("Runner privileges differ from the distribution boundary")
        if (runner.get("command") != ["--help"] or set(runner.get("networks", {})) != {"runner"}
                or set(environment) != expected_environment
                or runner.get("user") not in (None, "runner", "10001", "10001:10001")
                or runner.get("working_dir") not in (None, "/home/runner")):
            raise ValueError("Runner execution defaults differ from the distribution boundary")
        mounts = runner.get("volumes") or []
        expected = {"/home/runner/.vardrmap": ("volume", "runner-state", False)}
        if self.mode == "full":
            expected["/trust"] = ("bind", str(self.root / "trust"), True)
            if environment.get("REQUESTS_CA_BUNDLE") != "/trust/root.crt":
                raise ValueError("Runner CA selection differs")
        if len(mounts) != len(expected):
            raise ValueError("Unexpected Runner mounts")
        seen = set()
        for mount in mounts:
            target = mount.get("target")
            if (target in seen or target not in expected
                    or (mount.get("type"), mount.get("source"), mount.get("read_only", False)) != expected[target]
                    or mount.get("volume", {}).get("subpath")):
                raise ValueError("Unexpected Runner mount identity")
            seen.add(target)
        self.add("Runner configuration", "ok", "Normal Runner defaults retain the expected mounts, isolated network and reduced privileges.")

    def image_inventory(self):
        for service, selected in sorted(self.images.items()):
            result = self.call(*self.docker, "image", "inspect", selected, check=False)
            if result.returncode:
                status = "fail" if "no such image" in result.stderr.lower() else "unknown"
                self.add(service + " image", status, "The frozen image is not available for inspection.",
                         remediation="Preserve the frozen selection; recover the matching image from a verified backup.")
                continue
            try:
                values = json.loads(result.stdout, object_pairs_hook=_object)
                if not isinstance(values, list) or len(values) != 1 or values[0].get("Id") != selected:
                    raise ValueError
                self.observed_images[service] = values[0]
                self.add(service + " image", "ok", "The exact frozen image is present on the local Engine.")
                if service == "runner":
                    config = values[0].get("Config") or {}
                    if (config.get("User") not in ("runner", "10001", "10001:10001") or config.get("Volumes")):
                        self.add("Runner image defaults", "fail", "Runner's default user or implicit writable volumes differ from the supported toolkit.")
                        del self.observed_images[service]
            except (TypeError, ValueError, AttributeError):
                self.add(service + " image", "fail", "The observed image does not match the frozen selection.")

    def service_inventory(self):
        identifiers = self.call(*self.docker, "ps", "--all", "--filter",
                                "label=com.docker.compose.project=" + self.project,
                                "--format", "{{.ID}}").stdout.split()
        if any(not IDENTIFIER.fullmatch(value) for value in identifiers) or len(identifiers) > 256:
            raise ObservationError("The project container inventory could not be validated.")
        values = self.json_call(*self.docker, "inspect", *identifiers) if identifiers else []
        if not isinstance(values, list):
            raise ObservationError("The project container inventory is invalid.")
        candidates = {}
        for value in values:
            labels = value.get("Config", {}).get("Labels") or {}
            service = labels.get("com.docker.compose.service")
            if service not in self.images or labels.get("com.docker.compose.oneoff") == "True":
                continue  # Optional worker and retained one-off jobs are not core services.
            if (labels.get("com.docker.compose.project") != self.project
                    or labels.get("com.docker.compose.oneoff") != "False"
                    or not IDENTIFIER.fullmatch(str(value.get("Id", "")))):
                raise ObservationError("A core container has inconsistent installation labels.")
            candidates.setdefault(service, []).append(value)
        for service in (("runner",) if self.mode == "mapless" else CORE):
            observed = candidates.get(service, [])
            if len(observed) != 1:
                self.add(service + " service", "fail", "The canonical service is missing or ambiguous.",
                         remediation="Run vardrsec start if intentionally stopped; preserve existing state.")
                continue
            value = observed[0]
            state = value.get("State") or {}
            if value.get("Image") != self.images[service]:
                self.add(service + " service", "fail", "The container uses a different image from the frozen selection.")
                continue
            self.containers[service] = value
            if self.mode == "mapless" and state.get("Status") in ("created", "exited"):
                self.add("runner service", "ok", "The retained Mapless Runner is idle; a stopped container is expected.")
            elif state.get("Status") != "running":
                self.add(service + " service", "fail", "The core service is stopped or unavailable.",
                         remediation="Run vardrsec start to resume intentionally stopped services.")
            elif self.mode == "mapless":
                self.add("runner service", "warn", "The canonical Mapless Runner is currently running.")
            else:
                health = state.get("Health") or {}
                logs = health.get("Log") or []
                if health.get("Status") == "unhealthy":
                    self.add(service + " service", "fail", "The running service reports an unhealthy container check.")
                elif (health.get("Status") == "healthy" and logs
                      and fresh(logs[-1].get("End")) and logs[-1].get("ExitCode") == 0):
                    self.add(service + " service", "ok", "The selected container is running with a fresh successful health check.")
                else:
                    self.add(service + " service", "unknown", "A fresh successful service health check is not available.")
        self.runner_state_volume()

    def runner_state_volume(self):
        volume = self.project + "_runner-state"
        result = self.call(*self.docker, "volume", "inspect", volume, check=False)
        try:
            values = json.loads(result.stdout) if result.returncode == 0 else []
            info = values[0] if len(values) == 1 else {}
            labels = info.get("Labels") or {}
            if (info.get("Name") != volume or info.get("Driver") != "local" or info.get("Options")
                    or labels.get("com.docker.compose.project") != self.project
                    or labels.get("com.docker.compose.volume") != "runner-state"):
                raise ValueError
            self.state_volume = volume
            runner = self.containers.get("runner")
            if runner and not any(m.get("Type") == "volume" and m.get("Name") == volume
                                  and m.get("Destination") == "/home/runner/.vardrmap"
                                  for m in runner.get("Mounts", [])):
                raise ValueError
            self.add("Runner state", "ok", "The retained Runner state volume belongs to this installation.",
                     required=self.mode == "mapless")
        except (TypeError, ValueError, KeyError, IndexError, AttributeError):
            self.state_volume = None
            self.add("Runner state", "fail" if self.mode == "mapless" else "needs_setup",
                     "The installation's retained Runner state volume is absent or unverified.",
                     category="installation" if self.mode == "mapless" else "connection",
                     required=self.mode == "mapless", remediation=self.runner_setup_guide())

    def runner_setup_guide(self):
        return MAPLESS_RUNNER_SETUP_GUIDE if self.mode == "mapless" else FULL_RUNNER_SETUP_GUIDE

    def local_https(self):
        proxy = self.containers.get("proxy")
        ports = self.model["services"]["proxy"].get("ports", [])
        if (len(ports) != 1 or ports[0].get("host_ip") != "127.0.0.1"
                or ports[0].get("protocol", "tcp") != "tcp"
                or not re.fullmatch(r"[0-9]{1,5}", str(ports[0].get("published", "")))):
            raise ValueError("A unique loopback HTTPS port is required")
        port = int(ports[0]["published"])
        if not 1 <= port <= 65535 or not proxy:
            raise ValueError("The local HTTPS proxy is unavailable")
        binding = proxy.get("NetworkSettings", {}).get("Ports", {}).get(str(ports[0]["target"]) + "/tcp")
        if binding != [{"HostIp": "127.0.0.1", "HostPort": str(port)}]:
            raise ValueError("Observed proxy binding differs from configured HTTPS port")
        directory = self.root / "trust"
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or directory.is_symlink()
                or getattr(info, "st_file_attributes", 0) & 0x400):
            raise ValueError("Unsafe trust directory")
        pem = _read(directory / "root.crt", limit=65536).decode("ascii")
        der = ssl.PEM_cert_to_DER_cert(pem)
        with tempfile.TemporaryDirectory() as temporary:
            live = Path(temporary) / "root.crt"
            self.call(*self.docker, "cp", proxy["Id"] + ":/data/caddy/pki/authorities/local/root.crt", str(live))
            live_der = ssl.PEM_cert_to_DER_cert(_read(live, limit=65536).decode("ascii"))
        if live_der != der:
            raise ValueError("Exported CA does not match proxy CA")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=pem)
        connection = http.client.HTTPConnection("localhost", port, timeout=5)
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                connection.sock = context.wrap_socket(raw, server_hostname="localhost")
                self.port, self.ca = port, der
                self.add("local HTTPS", "ok", "The live localhost certificate validates against the installation's matching CA.",
                         category="configuration")
                connection.request("GET", "/backend/ready", headers={"Cache-Control": "no-cache"})
                response = connection.getresponse()
                data = response.read(16385)
                if len(data) > 16384 or "no-store" not in response.getheader("Cache-Control", "").lower():
                    raise ObservationError("The API readiness response cannot be trusted as a current observation.")
                try:
                    value = json.loads(data, object_pairs_hook=_object)
                except (ValueError, UnicodeError):
                    raise ObservationError("The API readiness response was not valid JSON.") from None
                status, detail = readiness_response(response.status, value)
                self.add("API and database", status, detail, category="configuration",
                         remediation="Check API and database service logs if readiness remains unavailable." if status != "ok" else "")
        finally:
            connection.close()

    def host_trust(self):
        if self.ca is None:
            self.add("host CA trust", "unknown", "Verify the installation CA before checking host trust.", category="configuration")
            return
        try:
            if sys.platform == "win32":
                trusted = any(cert == self.ca and encoding == "x509_asn"
                              and (trust is True or "1.3.6.1.5.5.7.3.1" in trust)
                              for cert, encoding, trust in ssl.enum_certificates("ROOT"))
            elif sys.platform == "linux":
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.load_verify_locations(cafile="/etc/ssl/certs/ca-certificates.crt")
                trusted = self.ca in context.get_ca_certs(binary_form=True)
            else:
                raise ObservationError("This host trust store is not supported by the observer.")
            self.add("host CA trust", "ok" if trusted else "needs_setup",
                     "The verified CA is enrolled in the host root store; separate browser stores are not inspected." if trusted
                     else "The verified CA is not enrolled in the inspected host root store.", category="configuration",
                     remediation="Run vardrsec finish-setup to review explicit trust enrollment." if not trusted else "")
        except (OSError, ValueError, ObservationError, AttributeError):
            self.add("host CA trust", "unknown", "The host root store could not be observed; browser trust is not inferred.", category="configuration")

    def account(self):
        db = self.containers.get("db")
        if not db or db.get("State", {}).get("Status") != "running":
            self.add("first account", "unknown", "The local account database could not be observed.", category="configuration")
            return
        result = self.call(*self.docker, "exec", db["Id"], "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1",
                           "-U", "vardrmap", "-d", "vardrmap", "-c", ACCOUNT_QUERY, timeout=8, check=False)
        value = result.stdout.strip()
        if result.returncode == 0 and value in ("t", "f"):
            self.add("first account", "ok" if value == "t" else "needs_setup",
                     "A local sign-in account exists." if value == "t" else "The first local account has not been created.",
                     category="configuration", remediation="Run vardrsec finish-setup." if value == "f" else "")
        else:
            self.add("first account", "unknown", "The account existence check did not complete.", category="configuration")

    def runtime_probe(self):
        from connection_runtime import INJECT_SOURCE, packet
        from distribution_probe import PROBE_SOURCE

        if "runner" not in self.observed_images:
            raise ObservationError("The selected toolkit image has not been verified.")
        network, expected_url = "none", None
        environment = {name: value for name, value in os.environ.items()
                       if name.upper() != "VARDRMAP_API_KEY"}
        key, connection_issue = None, None
        flags = []
        if self.mode == "full":
            if self.port is None or self.ca is None:
                raise ObservationError("Verify the local HTTPS identity before checking Runner authentication.")
            expected_url = f"https://vardrsec.localhost:{self.port}/backend"
            configured = self.model["services"]["runner"].get("environment") or {}
            if configured.get("VARDRMAP_URL") != expected_url:
                raise ObservationError("Runner's configured address differs from this local installation.")
            network = self.project + "_runner"
            selected_network = self.model.get("networks", {}).get("runner", {}).get("name")
            value = self.json_call(*self.docker, "network", "inspect", network)
            info = value[0] if isinstance(value, list) and len(value) == 1 else {}
            labels = info.get("Labels") or {}
            proxy = self.containers["proxy"]
            membership = proxy.get("NetworkSettings", {}).get("Networks", {}).get(network, {})
            if (selected_network != network or info.get("Name") != network or info.get("Driver") != "bridge"
                    or labels.get("com.docker.compose.project") != self.project
                    or labels.get("com.docker.compose.network") != "runner"
                    or membership.get("NetworkID") != info.get("Id")
                    or "vardrsec.localhost" not in (membership.get("Aliases") or [])):
                raise ObservationError("The local Runner network or proxy identity could not be verified.")
            # Retrieve host custody only after the installed endpoint, CA and
            # Runner network have been verified. A stale/unavailable saved
            # connection never silently falls back to environment or file keys.
            import runner_connection
            try:
                record = runner_connection.inspect_connection(self.root)
                if record and record["schema_version"] == 2:
                    if record["stage"] != "active":
                        raise runner_connection.ConnectionError("Contact setup is pending. Resume finish-setup.", reason="pending")
                    runner_connection.check_contact(self, record)
                    connection_issue = {"status": "ok"}
                    detail = ("Installation contact verified. A credential change is pending on this host."
                              if record.get("replacement") else "Installation contact verified. Execution requires separate authorization.")
                    self.add("Runner connection", "ok", detail, category="connection")
                    if os.path.lexists(self.root / ".managed-worker.json"):
                        self.add("Execution authorization", "unknown",
                                 "A managed setup record exists. Worker availability and per-job approval are unverified.",
                                 category="execution", required=False)
                    else:
                        self.add("Execution authorization", "needs_setup", "The contact credential has no job permissions.",
                                 category="execution", required=False)
                    network = "none"
                else:
                    key = runner_connection.key_for_observer(self) or configured.get("VARDRMAP_API_KEY") or None
            except runner_connection.ConnectionError as error:
                status = error.status if error.status in ("needs_setup", "fail", "unknown") else "unknown"
                connection_issue = {"status": status}
                detail = {"pending": "Installation contact setup is pending.",
                          "storage": "The protected credential is missing, locked or unavailable.",
                          "revoked": "Map has revoked this installation contact.",
                          "rejected": "Map rejected this installation credential. Check for revocation in Settings."}
                self.add("Runner connection", status,
                         detail.get(getattr(error, "reason", None), "The saved connection could not be verified."),
                         category="connection", remediation="Review the bound installation in Settings and resume setup explicitly.")
                network = "none"
            environment["VARDRMAP_URL"] = expected_url
            flags += ["--env", "VARDRMAP_URL", "--mount",
                      f"type=bind,source={self.root / 'trust'},target=/trust,readonly"]
        if self.state_volume:
            flags += ["--mount", f"type=volume,source={self.state_volume},target=/home/runner/.vardrmap,readonly,volume-nocopy"]
        # Docker's --mount grammar cannot represent comma-containing host paths.
        if self.mode == "full" and "," in str(self.root / "trust"):
            raise ObservationError("The diagnostic trust mount requires an installation path without commas.")
        name = "vardrsec-diagnostic-" + uuid.uuid4().hex
        payload = None
        if key is not None:
            try:
                payload = packet(key, hashlib.sha256(self.ca).hexdigest())
            except ValueError:
                key, network, connection_issue = None, "none", {"status": "fail"}
                self.add("Runner connection", "fail", "The configured Runner credential has an unsupported format.",
                         category="connection", remediation="Run vardrsec connect with a dedicated Runner key.")
        source = INJECT_SOURCE + "\n" + PROBE_SOURCE if key is not None else PROBE_SOURCE
        probe_mode = "mapless" if connection_issue else self.mode
        try:
            value = self.json_call(
                *self.docker, "run", "--rm", *(["-i"] if payload is not None else []),
                "--name", name, "--pull", "never", "--network", network,
                "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "--user", "10001:10001", "--pids-limit", "64", "--memory", "256m", "--cpus", "1",
                "--env", "PYTHONDONTWRITEBYTECODE=1", "--env", "PYTHONNOUSERSITE=1",
                "--log-driver", "none", *flags, "--entrypoint", "python", self.images["runner"], "-I", "-B", "-c", source,
                probe_mode, *([expected_url] if expected_url else []), timeout=45, env=environment, input=payload,
            )
        finally:
            # A timed-out docker client can leave its container running. This
            # unpredictable, invocation-owned name never selects a service/job.
            try:
                self.call(*self.docker, "rm", "-f", name, timeout=5, check=False)
            except ObservationError:
                self.add("diagnostic cleanup", "warn", "Could not confirm diagnostic-container cleanup.",
                         category="execution", required=False)
        if (not isinstance(value, dict) or type(value.get("schema_version")) is not int or value["schema_version"] != 1
                or value.get("component") != "vardrsec-runtime-probe" or not fresh(value.get("observed_at"))):
            raise ObservationError("The toolkit diagnostic observation is missing, stale or unsupported.")
        groups = [("containment", value.get("containment"))]
        tools = value.get("tools")
        expected_tools = {"httpx", "subfinder", "dnsx", "naabu", "katana", "gau", "ffuf", "dalfox", "vardrgate"}
        state = value.get("state")
        if (not isinstance(tools, dict) or set(tools) != expected_tools or not isinstance(state, dict)
                or set(state) != {"directory", "journal", "workspace"}):
            raise ObservationError("The toolkit diagnostic inventory is incomplete.")
        groups.extend(("tool " + name, tools[name]) for name in sorted(tools))
        groups.extend(("state " + name, state[name]) for name in sorted(state))
        if not connection_issue:
            groups.append(("Runner connection", value.get("connection")))
        # Project only whitelisted status values and our own messages. Even a
        # malformed diagnostic result cannot inject raw credentials into output.
        for name, entry in groups:
            if not isinstance(entry, dict) or entry.get("status") not in STATES:
                raise ObservationError("The toolkit diagnostic returned an invalid status.")
        for name, entry in groups:
            status = entry["status"]
            connection = name == "Runner connection"
            if name.startswith("state ") and not self.state_volume:
                self.add(name, "needs_setup" if name == "state directory" else "not_applicable",
                         "No verified retained Runner state was mounted for this observation.", category="execution",
                         remediation=self.runner_setup_guide() if name == "state directory" else "")
                continue
            detail = ("Runner authentication and Runner-only scope were verified." if connection and status == "ok"
                      else "Runner credentials need setup or replacement." if connection and status == "needs_setup"
                      else "Map authentication is not applicable." if connection and status == "not_applicable"
                      else "The prerequisite was observed successfully." if status == "ok"
                      else "This prerequisite is initialized only by an explicit workspace or assessment command." if status == "not_applicable"
                      else "The diagnostic could not establish this prerequisite." if status == "unknown"
                      else "The observed prerequisite needs attention.")
            self.add(name, status, detail, category="connection" if connection else "execution",
                     remediation=("Run vardrsec connect to verify or replace the saved connection." if connection
                                  else "Use vardrrunner doctor for component troubleshooting.") if status not in ("ok", "not_applicable") else "")

    def collect(self, *, diagnostic=False, versions_only=False):
        selected = False
        try:
            selected = self.installation()
        except (OSError, ValueError, TypeError, KeyError):
            self.add("installation", "fail", "The installation selection is unsafe, malformed or conflicts with the current environment.",
                     remediation="Preserve state; clear Compose overrides and inspect the recorded mode/project/image selection.")
        available = False
        if selected:
            try:
                self.engine_and_model()
                available = True
            except ObservationError as error:
                self.add("Docker observation", "unknown", str(error), remediation="Check the local Docker Engine and context.")
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                self.add("effective configuration", "fail", "The effective configuration differs from the installed project or image selection.")
        if available:
            try:
                self.image_inventory()
            except ObservationError:
                self.add("images", "unknown", "The local component image inventory could not complete.")
        versions = collect_versions(self.root, self.mode, self.images, self.observed_images, project=self.project)
        self.add("source requirements", versions["manifest"]["status"], versions["manifest"]["detail"], category="versions")
        if versions["distribution"]["status"] == "fail":
            self.add("distribution version", "fail", versions["distribution"]["detail"], category="versions")
        if versions_only:
            versions.update(observed_at=timestamp(), project=self.project, checks=self.checks)
            return versions
        if available:
            try:
                self.service_inventory()
            except (ObservationError, OSError, ValueError, TypeError, KeyError, AttributeError):
                self.add("services", "unknown", "The current service and retained-state inventory could not be established.")
            if self.mode == "full":
                self.dashboard_observation()
                try:
                    self.local_https()
                except (OSError, ValueError, KeyError, TypeError, ObservationError, http.client.HTTPException):
                    self.add("local HTTPS and API", "fail" if self.ca is None else "unknown",
                             "The local CA, HTTPS endpoint or current API readiness could not be verified.",
                             category="configuration", remediation="Check the proxy and exported CA; use vardrsec finish-setup when needed.")
                try:
                    self.account()
                except ObservationError:
                    self.add("first account", "unknown", "The local account could not be observed.", category="configuration")
                self.host_trust()
            else:
                for name in ("local HTTPS", "host CA trust", "API and database", "first account"):
                    self.add(name, "not_applicable", "Full-only setup is not required in Mapless.", category="configuration")
            if diagnostic:
                try:
                    self.runtime_probe()
                except (ObservationError, OSError, ValueError, TypeError, KeyError, AttributeError, ImportError):
                    self.add("toolkit diagnostics", "unknown", "The bounded toolkit diagnostic could not complete.",
                             category="execution", remediation="Check the installation and run vardrsec doctor again.")
            else:
                configured_key = (self.model["services"]["runner"].get("environment") or {}).get("VARDRMAP_API_KEY")
                status = ("not_applicable" if self.mode == "mapless" else
                          "needs_setup" if not configured_key and not self.state_volume
                          and not os.path.lexists(self.root / ".runner-connection.json") else "unknown")
                detail = ("Map authentication is not required." if self.mode == "mapless" else
                          "Runner authentication has not been verified by this status observation.")
                if self.mode == "full" and os.path.lexists(self.root / ".runner-connection.json"):
                    import runner_connection
                    try:
                        record = runner_connection.inspect_connection(self.root)
                        if record and record["schema_version"] == 2:
                            if record["stage"] == "pending" or record.get("replacement"):
                                detail = "Installation contact change is pending locally. Check Settings for its server status."
                            else:
                                detail = "Installation contact is configured locally. Current access is unverified."
                    except runner_connection.ConnectionError:
                        detail = "The local connection record could not be verified."
                self.add("Runner connection", status, detail, category="connection",
                         remediation="Run vardrsec doctor for connection verification." if self.mode == "full" else "")
                self.add("toolkit diagnostics", "unknown", "Status does not start the toolkit diagnostic container.",
                         category="execution", remediation="Run vardrsec doctor to inspect required tools and retained state.")
        else:
            self.add("readiness", "unknown", "Required runtime observations were not run.", category="execution")
        if os.path.lexists(self.root / ".update-state.json"):
            self.add("pending update", "needs_setup", "An installation update has not completed.", category="configuration",
                     remediation="Review the pending update before resuming; follow docs/updates.md.")
        self.add("component source attribution", "unknown", "Selected image IDs and required source pins are reported separately; installed source provenance is not attested.",
                 category="versions", required=False)
        self.add("compatible update availability", "unknown", "No trusted newer distribution candidate was checked (offline).",
                 category="updates", required=False)
        try:
            if selected and _read(compose_files(self.root)[1], limit=16384) != self.selection_bytes:
                raise ValueError
        except (OSError, ValueError, IndexError):
            self.add("observation consistency", "unknown", "The frozen installation selection changed during observation.")
        for entry in self.checks:
            if entry["required"] and entry["status"] == "ok" and not fresh(entry["observed_at"]):
                entry.update(status="unknown", detail="This observation became stale before collection completed.")
        required = [entry for entry in self.checks if entry["required"]]
        failed = any(entry["status"] == "fail" for entry in required)
        setup = any(entry["status"] == "needs_setup" for entry in required)
        unknown = any(entry["status"] == "unknown" for entry in required)
        state = "failed" if failed else "setup_incomplete" if setup else "unknown" if unknown else "ready"
        installation = [entry for entry in required if entry["category"] == "installation"]
        healthy = bool(installation) and all(entry["status"] in ("ok", "warn", "not_applicable") for entry in installation)
        counts = Counter(entry["status"] for entry in self.checks)
        return {"schema_version": 1, "component": "vardrsec", "profile": "distribution",
                "mode": self.mode, "project": self.project, "healthy": healthy, "ready": state == "ready",
                "status": state, "observed_at": timestamp(), "started_at": self.started_at,
                "fresh_for_seconds": FRESH_SECONDS, "summary": {name: counts[name] for name in STATES},
                "checks": self.checks, "versions": versions}


def collect(root, *, diagnostic=False, versions_only=False):
    return Observer(root).collect(diagnostic=diagnostic, versions_only=versions_only)


def render(report, *, details=False):
    lines = ["VardrSec - System Health", "Mode: " + (report["mode"] or "unknown").title(),
             "Observed: " + report["observed_at"], ""]
    for entry in report["checks"]:
        if entry["name"] == DASHBOARD_CHECK and not details:
            lines.append("  " + entry["detail"])
            continue
        if details or entry["status"] not in ("ok", "not_applicable"):
            lines.append("  [" + entry["status"].replace("_", " ").upper() + "] " + entry["name"])
            if details:
                lines.append("    " + entry["detail"])
            if entry["remediation"]:
                lines.append("    " + entry["remediation"])
    lines += ["", "Installation: " + ("HEALTHY" if report["healthy"] else "NOT CONFIRMED HEALTHY"),
              "Readiness: " + report["status"].replace("_", " ").upper(),
              "Readiness covers installation prerequisites; each assessment still requires authorization."]
    return "\n".join(lines)


def render_doctor(report, *, color=False):
    def paint(text, code):
        return f"\033[{code}m{text}\033[0m" if color else text

    def status(text, mark, code):
        return paint(f"{mark} {text}", code) if color else text

    mode = (report["mode"] or "unknown").title()
    lines = [paint(f"VardrSec Doctor - {mode}", 36)]
    if report["healthy"]:
        lines.append(status("Installation healthy", "\u2713", 92))
    elif any(entry["category"] == "installation" and entry["required"] and entry["status"] == "fail"
             for entry in report["checks"]):
        lines.append(status("Installation checks failed", "\u2717", 91))
    else:
        lines.append(status("Installation health unconfirmed", "!", 33))
    readiness = {
        "ready": ("Ready", "\u2713", 92),
        "setup_incomplete": ("Setup incomplete", "!", 33),
        "failed": ("Readiness checks failed", "\u2717", 91),
        "unknown": ("Readiness unconfirmed", "!", 33),
    }
    lines.append(status(*readiness[report["status"]]))
    seen_guidance = set()
    for entry in report["checks"]:
        state = entry["status"]
        if entry["name"] == DASHBOARD_CHECK:
            lines.append("  " + entry["detail"])
            continue
        if state not in ("fail", "warn", "needs_setup") and not (state == "unknown" and entry["required"]):
            continue
        label = state.replace("_", " ").capitalize()
        mark, code = ("\u2717", 91) if state == "fail" else ("!", 33)
        lines.append("  " + status(f"{entry['name']}: {label}", mark, code))
        guidance = entry["remediation"] or entry["detail"]
        if guidance and guidance not in seen_guidance:
            lines.append(f"    {guidance}")
            seen_guidance.add(guidance)
    counts = report["summary"]
    lines.append(f"{counts['ok']} passed, {counts['fail']} failed, {counts['needs_setup']} need setup")
    return "\n".join(lines)


def render_versions(report):
    distribution = report["distribution"]
    lines = ["VardrSec - Installed Versions", "Distribution: " + (distribution["version"] or "unknown"),
             "Checkout revision: " + (distribution["revision"] or "unknown"),
             "Checkout state: " + distribution["checkout_state"],
             "Version metadata: " + distribution["status"].upper() + " - " + distribution["detail"],
             "Source manifest: " + report["manifest"]["status"].upper() + " - " + report["manifest"]["detail"],
             "Update record: " + report["update_record"]["status"].upper() + " - " + report["update_record"]["detail"]]
    for name, component in report["components"].items():
        if component["status"] == "not_applicable":
            lines.append(name.title() + ": NOT APPLICABLE")
            continue
        lines += [name.title() + " required source: " + (component.get("required_commit") or "unknown"),
                  "  Requirement source: " + (component.get("requirement_source") or "unknown"),
                  "  Installed source: " + (component.get("installed_commit") or "unknown (not attested)")]
        for service, item in component["images"].items():
            lines.append("  " + service + " selected image: " + (item["selected"] or "unknown"))
            lines.append("  " + service + " observed image: " + (item["observed"] or "unknown"))
    for name, item in report["infrastructure"].items():
        lines.append(name + ": " + ("NOT APPLICABLE" if item["status"] == "not_applicable"
                                   else item.get("observed") or "unknown"))
    lines.append("Compatible update availability: UNKNOWN (offline)")
    return "\n".join(lines)


def main(root, action, *, json_output=False, details=False, terminal_colors=None):
    report = collect(root, diagnostic=action == "doctor", versions_only=action == "version")
    if json_output:
        print(json.dumps(report, indent=2))
    elif action == "version":
        print(render_versions(report))
    elif action == "doctor" and not details:
        with terminal_colors(sys.stdout) if terminal_colors else nullcontext(False) as color:
            if color:
                try:
                    "\u2713\u2717".encode(sys.stdout.encoding or "utf-8")
                except (UnicodeEncodeError, LookupError):
                    color = False
            print(render_doctor(report, color=color))
    else:
        print(render(report, details=details))
    if action == "version":
        return 1 if any(item["status"] == "fail" for item in report["checks"]) else 0
    return {"ready": 0, "failed": 1, "setup_incomplete": 2, "unknown": 3}[report["status"]]
