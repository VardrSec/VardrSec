"""Inventory and remove resources belonging to one installed Compose project."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess

from installation_mode import read_mode, _read
from updater import save


PROJECT = "com.docker.compose.project"
AUTHORITY = "io.vardrsec.managed-authority"
IMAGES = {"db": "vardrsec-db", "api": "vardrmap-api", "web": "vardrmap-web",
          "proxy": "vardrsec-proxy", "runner": "vardrrunner"}
VOLUMES = {"database", "runner-state", "proxy-data", "proxy-config"}
NETWORKS = {"application", "database", "runner"}
ID = re.compile(r"[a-f0-9]{64}")
RETRY = ".uninstall-docker.json"


@dataclass(frozen=True)
class DockerPlan:
    daemon: str
    containers: tuple
    volumes: tuple
    networks: tuple
    images: tuple
    shared_images: tuple
    proxy_id: str | None
    proxy_volume: str | None
    # Bind mutable names to the same resources at preview and execution.
    bindings: tuple
    container_names: tuple = ()


def local_command(root):
    """Resolve the active Docker context once and pin its local socket for this operation."""
    endpoint = os.environ.get("DOCKER_HOST")
    context = os.environ.get("DOCKER_CONTEXT")
    if context or not endpoint:
        context = context or _docker(root, "context", "show")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", context):
            raise ValueError("Cannot identify the Docker context for uninstall.")
        endpoint = _docker(root, "context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}")
    if not endpoint.startswith(("unix:///", "npipe:////./pipe/")):
        raise ValueError("Uninstall requires a local Docker engine. Select the installation's local context.")
    command = ("docker", "--host", endpoint)
    if _docker(root, "info", "--format", "{{.OSType}}", command=command) != "linux":
        raise ValueError("Uninstall requires the installation's local Linux Docker engine.")
    return command


def _docker(root, *args, command=("docker",)):
    reply = subprocess.run([*command, *args], cwd=root, text=True, capture_output=True)
    if reply.returncode:
        raise ValueError("Docker uninstall command failed: " + (reply.stderr.strip() or " ".join(args[:2])))
    return reply.stdout.strip()


def _resources(root, run, kind, project, owner=PROJECT):
    return run(root, kind, "ls", *(("--all", "--no-trunc") if kind == "container" else ()),
               "--filter", f"label={owner}={project}", "--format",
               "{{.ID}}" if kind == "container" else "{{.Name}}").splitlines()


def _inspect(root, run, kind, name, fields):
    template = "[" + ",".join("{{json " + field + "}}" for field in fields) + "]"
    return json.loads(run(root, kind, "inspect", "--format", template, name))


def _containers(root, project, run):
    containers = _resources(root, run, "container", project)
    names = []
    proxy = None
    for identifier in containers:
        if not ID.fullmatch(identifier):
            raise ValueError("Invalid Docker container ID")
        labels, mounts, name = _inspect(root, run, "container", identifier,
                                      [".Config.Labels", '(index . "Mounts")', ".Name"])
        names.append(name.lstrip("/"))
        service = labels.get("com.docker.compose.service")
        directory = labels.get("com.docker.compose.project.working_dir")
        if (labels.get(PROJECT) != project or not directory or not Path(directory).is_absolute()
                or Path(directory).resolve() != root or service not in {*IMAGES, "managed-worker"}):
            raise ValueError(f"Container {identifier[:12]} is not bound to this VardrSec checkout")
        if service == "managed-worker" and labels.get("io.vardrsec.managed-worker") != "1":
            raise ValueError("Unexpected managed-worker container in the installation project")
        if service == "proxy" and labels.get("com.docker.compose.oneoff", "").lower() == "false":
            if proxy or not any(m.get("Type") == "volume" and m.get("Name") == f"{project}_proxy-data"
                                and m.get("Destination") == "/data" for m in (mounts or ())):
                raise ValueError("Cannot identify a single installation proxy and its data volume")
            proxy = identifier
    return sorted(containers), proxy, sorted(names)


def _storage(root, project, run):
    volumes = set(_resources(root, run, "volume", project))
    authorities = set(_resources(root, run, "volume", project, AUTHORITY + "-project"))
    networks = _resources(root, run, "network", project)
    bindings = []
    proxy_volume = None
    for name in sorted(volumes | authorities):
        labels, driver, options, created = _inspect(root, run, "volume", name,
                                                   [".Labels", ".Driver", '(index . "Options")', ".CreatedAt"])
        if name in authorities:
            owned = (labels.get(AUTHORITY + "-project") == project
                     and labels.get(AUTHORITY) in ("operator", "contract")
                     and bool(labels.get(AUTHORITY + "-owner")))
        else:
            logical = labels.get("com.docker.compose.volume")
            owned = labels.get(PROJECT) == project and (
                (logical in VOLUMES and name == f"{project}_{logical}")
                or (logical == "worker-ready" and name.startswith(f"{project}_worker-ready-")
                    and labels.get("io.vardrsec.managed-worker-ready") == "1")
            )
            if owned and logical == "proxy-data":
                proxy_volume = name
        if not owned or driver != "local" or options or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name):
            raise ValueError(f"Volume {name} does not match an installation-owned volume")
        bindings.append(("volume", name, created))
    for name in sorted(networks):
        labels, identifier = _inspect(root, run, "network", name, [".Labels", ".Id"])
        logical = labels.get("com.docker.compose.network")
        if (labels.get(PROJECT) != project or logical not in NETWORKS
                or name != f"{project}_{logical}" or not ID.fullmatch(identifier)):
            raise ValueError(f"Network {name} does not match an installation-owned network")
        bindings.append(("network", name, identifier))
    return sorted(volumes | authorities), sorted(networks), proxy_volume, bindings


def _aliases(root, project):
    if (root / "restore-receipt.json").exists():
        return {}
    if read_mode(root) == "mapless":
        return {"runner": f"vardrrunner:{project}-mapless-development"}
    env = root / ".env"
    if not env.exists():
        return {}
    if env.is_symlink() or getattr(env.lstat(), "st_file_attributes", 0) & 0x400:
        raise ValueError("Refusing to read linked installation configuration")
    configuration = env.read_text(encoding="utf-8")
    # Interrupted restores can have two different project assignments even
    # before the final restore receipt is written.
    projects = set(re.findall(r"(?m)^COMPOSE_PROJECT_NAME=([^\r\n]+)\r?$", configuration))
    tags = re.findall(r"(?m)^VARDRSEC_IMAGE_TAG=(local-[a-f0-9]{32})\r?$", configuration)
    if not tags or len(set(tags)) != 1 or projects - {project}:
        return {}
    return {service: f"{repo}:{tags[0]}" for service, repo in IMAGES.items()}


def _images(root, project, containers, run):
    images, shared, bindings = [], [], []
    path = root / (".active-images.mapless.json" if read_mode(root) == "mapless" else ".active-images.json")
    frozen = _read(path)["services"] if os.path.lexists(path) else {}
    for service, alias in _aliases(root, project).items():
        candidate = run(root, "image", "ls", "--no-trunc", "--quiet", alias)
        if not candidate:
            continue
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", candidate):
            raise ValueError(f"Ambiguous installed image alias {alias}")
        identifier, labels = _inspect(root, run, "image", alias, [".Id", '(index .Config "Labels")'])
        labels = labels or {}
        built = labels.get(PROJECT) == project and labels.get("com.docker.compose.service") == service
        if identifier != candidate or not (built or frozen.get(service, {}).get("image") == identifier):
            raise ValueError(f"Image alias {alias} no longer matches this installation")
        users = set(run(root, "container", "ls", "--all", "--no-trunc", "--filter",
                        "ancestor=" + identifier, "--format", "{{.ID}}").splitlines())
        (shared if users.difference(containers) else images).append(alias)
        bindings.append(("image", alias, identifier))
    return sorted(images), sorted(shared), sorted(bindings)


def _exclusive_storage(root, run, containers, volumes, networks):
    for resource, values in (("volume", volumes), ("network", networks)):
        for value in values:
            users = run(root, "container", "ls", "--all", "--no-trunc", "--filter",
                        f"{resource}={value}", "--format", "{{.ID}}").splitlines()
            if set(users).difference(containers):
                raise ValueError(f"The installation {resource} {value} is attached to an outside container")


def plan(root, project, *, run=_docker):
    root = Path(root).resolve(strict=True)
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project):
        raise ValueError("Invalid installation project")
    daemon = run(root, "info", "--format", "{{.ID}}")
    if not daemon:
        raise ValueError("Could not determine the Docker daemon identity")
    containers, proxy, names = _containers(root, project, run)
    volumes, networks, proxy_volume, bindings = _storage(root, project, run)
    if proxy and proxy_volume is None:
        raise ValueError("Installation proxy volume is missing its ownership labels")
    _exclusive_storage(root, run, containers, volumes, networks)
    images, shared, image_bindings = _images(root, project, containers, run)
    return DockerPlan(daemon, tuple(containers), tuple(volumes), tuple(networks), tuple(images),
                      tuple(shared), proxy, proxy_volume, tuple(bindings + image_bindings), tuple(names))


def authorize(root, project, expected, *, verified_orphan_ca=False, run=_docker):
    """Bind the confirmed teardown to this checkout before it loses its containers or CA."""
    root = Path(root).resolve(strict=True)
    if plan(root, project, run=run) != expected:
        raise ValueError("Docker installation resources changed. Review uninstall again.")
    path = root / RETRY
    scope = {"root": str(root), "project": project, "daemon": expected.daemon}
    bindings = [list(row) for row in expected.bindings]
    proven_orphan = verified_orphan_ca and expected.proxy_volume and not (root / "restore-receipt.json").exists()
    orphan_error = ("No container binds these Docker resources to this checkout. "
                    "Select the installation's original local Docker engine before uninstalling.")
    if not expected.containers and (expected.volumes or expected.networks or expected.images) and not proven_orphan:
        raise ValueError(orphan_error)
    if os.path.lexists(path):
        receipt = _receipt(root)
        if (not isinstance(receipt, dict) or any(receipt.get(k) != v for k, v in scope.items())
                or not isinstance(receipt.get("bindings"), list)
                or not isinstance(receipt.get("containers"), list)
                or any(identifier not in receipt["containers"] for identifier in expected.containers)
                or any(row not in receipt["bindings"] for row in bindings)):
            raise ValueError("The remaining Docker resources differ from the recorded uninstall.")
        return
    frozen = any(os.path.lexists(root / name) for name in (".active-images.json", ".active-images.mapless.json"))
    orphaned = not expected.containers and (
        frozen or expected.volumes or expected.networks or (read_mode(root) == "mapless" and expected.images))
    if orphaned and not proven_orphan:
        raise ValueError(orphan_error)
    if bindings or expected.containers:
        save(path, {**scope, "bindings": bindings, "containers": list(expected.containers)})


def _receipt(root):
    from recovery import open_regular

    maximum = 128 * 1024
    with open_regular(root / RETRY) as source:
        data = source.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("The uninstall retry receipt is too large.")
    return json.loads(data)


def retry_project(root):
    if not os.path.lexists(root / RETRY):
        return None
    record = _receipt(root)
    if (not isinstance(record, dict) or record.get("root") != str(root.resolve())
            or not isinstance(record.get("project"), str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", record["project"])):
        raise ValueError("The uninstall retry receipt does not identify this installation.")
    return record["project"]


def remove(root, project, *, expected, verified_orphan_ca=False, run=_docker):
    """Recheck ownership after confirmation. On failure re-plan from remaining resources."""
    root = Path(root).resolve(strict=True)
    authorize(root, project, expected, verified_orphan_ca=verified_orphan_ca, run=run)
    if expected.containers:
        run(root, "container", "rm", "--force", "--volumes", *expected.containers)
    # Keep the proxy CA available as independent retry proof until teardown ends.
    bindings = sorted(expected.bindings, key=lambda row: row[0] == "volume" and row[1] == expected.proxy_volume)
    for kind, name, identifier in bindings:
        if kind == "volume":
            if _inspect(root, run, kind, name, [".CreatedAt"])[0] != identifier:
                raise ValueError(f"Volume {name} changed during uninstall.")
            run(root, "volume", "rm", name)
        elif kind == "network":
            run(root, "network", "rm", identifier)
        elif name in expected.images:
            if _inspect(root, run, kind, name, [".Id"])[0] != identifier:
                raise ValueError(f"Image alias {name} changed during uninstall.")
            # Remove only the installation alias. Other tags for the same ID survive.
            run(root, "image", "rm", "--no-prune", name)
