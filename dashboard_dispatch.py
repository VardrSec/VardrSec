"""Installation-bound dispatcher using the guarded Runner launcher."""
import re
from datetime import datetime, timezone
from uuid import UUID

import runner_connection as connection
from credential_store import get_store
from updater import operation_guard

PROFILE = "dashboard-tools/2"


def _launch(reply, binding):
    if not isinstance(reply, dict) or set(reply) != {"launch"}:
        raise ValueError("Dashboard handoff response is invalid.")
    launch = reply["launch"]
    if launch is None:
        return None
    try:
        if (type(launch) is not dict
                or set(launch) != {"job_id", "engagement_id", "binding", "requested_at", "profile", "key", "target"}
                or launch["profile"] != PROFILE or launch["binding"] != binding
                or any(str(UUID(launch[name])) != launch[name] for name in ("job_id", "engagement_id"))
                or not re.fullmatch(r"vmap_dashboard_[A-Za-z0-9_-]{43}", launch["key"])
                or len(launch["requested_at"]) > 32
                or not (isinstance(launch["target"], str) and 0 < len(launch["target"]) <= 2048
                        or isinstance(launch["target"], list) and 0 < len(launch["target"]) <= 500
                        and all(isinstance(value, str) and 0 < len(value) <= 2048
                                for value in launch["target"]))
                or datetime.fromisoformat(launch["requested_at"]).astimezone(timezone.utc).isoformat()
                != launch["requested_at"]):
            raise ValueError
    except (ValueError, TypeError, KeyError, AttributeError):
        raise ValueError("Dashboard handoff does not match this installation.") from None
    return launch


def dispatch_once(root):
    """Redeem at most one grant; a failed or unknown response is never replayed."""
    from vardrsec import open_ordinary_request

    with operation_guard(root, "start"):
        record = connection.inspect_connection(root)
        if not connection.active_desktop_contact(record):
            raise ValueError("An active protected Full installation contact is required.")
        # A completely separate managed enrollment remains outside this pilot.
        if (root / ".managed-worker.json").exists():
            raise ValueError("This dispatcher pilot does not change Managed Full.")
        observer = connection.observe(root, expected_contact=record)
        if connection.binding_for_observer(observer) != record["binding"]:
            raise ValueError("The installation binding changed.")
        label = observer.call(
            *observer.docker, "image", "inspect", observer.images["runner"],
            "--format", '{{index .Config.Labels "io.vardrsec.dashboard-run-authority"}}',
        ).stdout.strip()
        if label != PROFILE:
            raise ValueError("Installed Runner does not support this dashboard authority profile.")
        identity = connection._identity(record)
        client = connection.contact_client(observer)
        key = connection._stored_key(record, get_store(record["provider"]))
        reply = client.dashboard_run_next(key, identity)
        launch = _launch(reply, identity["binding"])
        if launch is None:
            return False
        if connection.inspect_connection(root) != record:
            raise ValueError("The installation changed after redemption; inspect the original request.")
        open_ordinary_request(observer, launch, launch["key"])
        return True
