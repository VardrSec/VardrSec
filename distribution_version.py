"""Read-only distribution identities; requirements are not source attestations."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess


IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
REPOSITORIES = {"map": "VardrSec/VardrMap", "runner": "VardrSec/VardrRunner",
                "gate": "VardrSec/VardrGate"}
COMPONENT_SERVICES = {"map": ("api", "web"), "runner": ("runner",), "gate": ("runner",)}
FULL_SERVICES = {"db", "api", "web", "proxy", "runner"}


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate reporting metadata key")
        result[key] = value
    return result


def _read(path, *, limit=131072):
    """Bound the input and refuse observed filesystem indirection."""
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or path.is_symlink() or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & 0x400 or info.st_size > limit):
        raise ValueError("Reporting metadata must be a bounded regular file")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as source:
        opened = os.fstat(source.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)):
            raise ValueError("Reporting metadata changed while opening")
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Reporting metadata exceeds its size limit")
    return data


def _git(root, *arguments):
    # Inherited Git routing must not turn another checkout into this one's
    # revision. Status disables fsmonitor execution and optional index writes.
    environment = {key: value for key, value in os.environ.items()
                   if not key.upper().startswith("GIT_")}
    environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    result = subprocess.run(
        ["git", "--no-optional-locks", "-c", "core.fsmonitor=false",
         "-c", "core.untrackedCache=false", "-C", str(root), *arguments],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        check=False, timeout=5, env=environment,
    )
    if result.returncode:
        raise ValueError("Git identity unavailable")
    return result.stdout.strip()


def _distribution(root):
    result = {"version": None, "revision": None, "checkout_state": "unknown",
              "status": "unknown", "detail": "Distribution version or Git revision is unavailable."}
    try:
        version = _read(root / "VERSION", limit=128).decode("ascii").strip()
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)*", version):
            raise ValueError("Invalid distribution version")
        result["version"] = version
    except FileNotFoundError:
        pass  # Older portable snapshots did not include VERSION or Git data.
    except (OSError, ValueError, UnicodeError):
        result.update(status="fail", detail="Distribution VERSION is invalid or cannot be read safely.")
    try:
        git_entry = (root / ".git").lstat()
        if (stat.S_ISLNK(git_entry.st_mode)
                or getattr(git_entry, "st_file_attributes", 0) & 0x400):
            raise ValueError("Linked Git directory")
        if Path(_git(root, "rev-parse", "--show-toplevel")).resolve() != root.resolve():
            raise ValueError("Git root differs from installation")
        revision = _git(root, "rev-parse", "--verify", "HEAD")
        if not COMMIT.fullmatch(revision):
            raise ValueError("Invalid Git revision")
        result["revision"] = revision
        changed = _git(root, "status", "--porcelain", "--untracked-files=no", "--ignore-submodules=all")
        result["checkout_state"] = "modified" if changed else "clean"
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    if result["status"] != "fail" and result["version"] and result["revision"]:
        result.update(status="warn" if result["checkout_state"] != "clean" else "ok",
                      detail=("Distribution version and checkout revision observed. "
                              "The revision identifies Git HEAD, not container source provenance."))
    return result


def _manifest(root):
    report = {"status": "unknown", "sha256": None,
              "detail": "Distribution source requirements are unavailable."}
    try:
        data = _read(root / "versions.json")
        value = json.loads(data, object_pairs_hook=_object)
        if (not isinstance(value, dict) or type(value.get("schema_version")) is not int
                or value["schema_version"] != 1 or not isinstance(value.get("components"), dict)
                or set(value["components"]) != set(REPOSITORIES)
                or not isinstance(value.get("images", {}), dict)):
            raise ValueError("Invalid distribution manifest")
        for name, repository in REPOSITORIES.items():
            item = value["components"][name]
            if (not isinstance(item, dict) or item.get("repository") != repository
                    or not isinstance(item.get("commit"), str) or not COMMIT.fullmatch(item["commit"])):
                raise ValueError("Invalid component requirement")
        pins = value.get("images", {})
        if set(pins) - {"db"}:
            raise ValueError("Unsupported infrastructure image requirement")
        if "db" in pins:
            pin = pins["db"]
            if (not isinstance(pin, dict) or set(pin) != {"reference", "config_id", "platform", "inputs"}
                    or pin["platform"] != "linux/amd64" or not isinstance(pin["inputs"], dict)
                    or not isinstance(pin["reference"], str)
                    or not re.fullmatch(r"ghcr\.io/vardrsec/vardrsec-db@sha256:[0-9a-f]{64}", pin["reference"])
                    or not isinstance(pin["config_id"], str) or not IMAGE_ID.fullmatch(pin["config_id"])):
                raise ValueError("Invalid infrastructure image requirement")
        report.update(status="ok", sha256=hashlib.sha256(data).hexdigest(),
                      detail="Source requirements read from this checkout's versions.json; no installed source attestation.")
        return report, value
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        report.update(status="fail", detail="Distribution source manifest is invalid or cannot be read safely.")
    return report, None


def _date(value):
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("Invalid observation date")
    date = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if date.tzinfo is None:
        raise ValueError("Observation date needs timezone")
    return date


def _update_declaration(root, mode, project, selected_images):
    report = {"status": "not_applicable", "finished_at": None,
              "detail": "No completed update declaration is recorded."}
    if os.path.lexists(root / ".update-state.json"):
        report.update(status="unknown", detail="An update is pending; previous source declarations are not used.")
        return report, None
    try:
        value = json.loads(_read(root / ".last-update.json"), object_pairs_hook=_object)
        services = {"runner"} if mode == "mapless" else FULL_SERVICES
        components = {"runner", "gate"} if mode == "mapless" else set(REPOSITORIES)
        if (not isinstance(value, dict) or type(value.get("schema_version")) is not int
                or value["schema_version"] != 1 or value.get("status") != "success"
                or value.get("phase") != "complete" or value.get("mode", "full") != mode
                or not isinstance(project, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project)
                or value.get("project") != project):
            raise ValueError("Update record does not identify this installation")
        candidate = value.get("candidate")
        fields = ({"schema_version", "mode", "images", "components"} if mode == "mapless"
                  else {"schema_version", "public_origin", "images", "components"})
        if (not isinstance(candidate, dict) or set(candidate) != fields
                or type(candidate.get("schema_version")) is not int
                or candidate["schema_version"] != (2 if mode == "mapless" else 1)
                or candidate.get("mode", "full") != mode
                or not isinstance(candidate.get("images"), dict) or set(candidate["images"]) != services
                or candidate["images"] != selected_images
                or not all(isinstance(image, str) and IMAGE_ID.fullmatch(image) for image in selected_images.values())
                or not isinstance(candidate.get("components"), dict) or set(candidate["components"]) != components
                or not all(isinstance(commit, str) and COMMIT.fullmatch(commit)
                           for commit in candidate["components"].values())):
            raise ValueError("Update declaration differs from selected images")
        if mode == "full" and (not isinstance(candidate["public_origin"], str)
                or not re.fullmatch(r"https://localhost:[0-9]{1,5}", candidate["public_origin"])
                or not 1 <= int(candidate["public_origin"].rsplit(":", 1)[1]) <= 65535):
            raise ValueError("Invalid update origin")
        baseline = value.get("baseline_images")
        if (not isinstance(baseline, dict) or set(baseline) != services
                or not all(isinstance(image, str) and IMAGE_ID.fullmatch(image) for image in baseline.values())
                or (mode == "full" and baseline["db"] != selected_images["db"])):
            raise ValueError("Invalid update baseline")
        started, finished = _date(value.get("started_at")), _date(value.get("finished_at"))
        if finished < started or finished > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise ValueError("Invalid update completion time")
        report.update(status="ok", finished_at=finished.isoformat(),
                      detail="Completed update declaration matches this project and frozen images; it is not a source attestation.")
        return report, candidate["components"]
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        report.update(status="unknown", detail="Last update declaration is invalid, unavailable or does not match this installation.")
    return report, None


def _image(service, selected_images, observed_images):
    selected = selected_images.get(service)
    selected = selected if isinstance(selected, str) and IMAGE_ID.fullmatch(selected) else None
    info = observed_images.get(service)
    observed = info.get("Id") if isinstance(info, dict) else None
    observed = observed if isinstance(observed, str) and IMAGE_ID.fullmatch(observed) else None
    status = "unknown" if selected is None or observed is None else ("ok" if selected == observed else "fail")
    return {"selected": selected, "observed": observed, "status": status}


def collect_versions(root, mode, selected_images, observed_images, *, project=None):
    """Project only public identities from validated installation observations.

    ``observed_images`` contains Docker image-inspect objects keyed by service.
    Labels, environment values, raw errors and update paths are never emitted.
    Source declarations never become ``installed_commit`` without independently
    observed, supported provenance; current images do not expose that contract.
    """
    root = Path(root)
    observed_mode = mode
    if mode is None:
        # Full remains the legacy requirements view for an unselected checkout,
        # but an invalid/missing installation observation identifies no installed
        # mode, project or images. Never promote caller-supplied observations.
        mode, project, selected_images, observed_images = "full", None, {}, {}
    if mode not in ("full", "mapless"):
        raise ValueError("Version reporting requires Full or Mapless mode")
    manifest_report, manifest = _manifest(root)
    update_report, declarations = _update_declaration(root, mode, project, selected_images)
    components = {}
    for name, services in COMPONENT_SERVICES.items():
        requirement = manifest["components"][name]["commit"] if manifest else None
        applicable = not (mode == "mapless" and name == "map")
        images = {service: _image(service, selected_images, observed_images) for service in services} if applicable else {}
        declared = declarations.get(name) if declarations and applicable else None
        components[name] = {
            "status": ("not_applicable" if not applicable else
                       "fail" if any(image["status"] == "fail" for image in images.values()) else "unknown"),
            "checkout_manifest_commit": requirement if applicable else None,
            "required_commit": (declared or requirement) if applicable else None,
            "requirement_source": ("completed_update" if declared else "checkout_manifest") if applicable else None,
            "installed_commit": None,
            "declared_commit": declared,
            "declaration_source": "completed_update" if declared else None,
            "images": images,
            "detail": ("Not included in Mapless." if not applicable else
                       "Frozen and observed image IDs are shown separately. Installed source commit was not observed."),
        }
    infrastructure = {}
    for service in ("db", "proxy"):
        infrastructure[service] = (_image(service, selected_images, observed_images) if mode == "full"
                                   else {"selected": None, "observed": None, "status": "not_applicable"})
    if mode == "full" and manifest and "db" in manifest.get("images", {}):
        pin = manifest["images"]["db"]
        infrastructure["db"].update(required_reference=pin["reference"], required_config_id=pin["config_id"])
        # Docker may return an immutable manifest/index ID instead of the
        # configuration ID. Report that distinction rather than inventing a
        # mismatch or exporting an image archive from a status command.
        infrastructure["db"]["required_config_status"] = (
            "ok" if infrastructure["db"]["observed"] == pin["config_id"] else "unknown")
    return {
        "schema_version": 1,
        "mode": observed_mode,
        "distribution": _distribution(root),
        "manifest": manifest_report,
        "components": components,
        "infrastructure": infrastructure,
        "update_record": update_report,
        "updates": {"status": "unknown", "detail": "Compatible update availability is unknown offline. No trusted newer distribution metadata was checked; individual upstream releases are not compatible update candidates."},
    }
