"""Finite, interactive handoff for the single networkless Full diagnostic."""

import json
from pathlib import Path
import time
from types import SimpleNamespace

import runner_connection as connection
import worker_cli
import worker_job
import worker_prepare


# This runs in the original, networkless provisioning helper. Only that helper
# mounts the operator signing volume. The diagnostic workload gets public data.
_SIGN = """
import json,pathlib,sys,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vardrrunner.authorization import codec
expected=json.load(sys.stdin)
authority=json.loads(pathlib.Path('/issuer/authority.json').read_bytes())
key=Ed25519PrivateKey.from_private_bytes(pathlib.Path('/issuer/signing.key').read_bytes())
codec.require(authority['role']=='operator' and authority['owner_id']==expected['owner']
              and authority['issuer_id']==expected['issuer_id'] and expected['key_id']=='operator'
              and authority['public_key']==expected['public_key']==codec.b64(key.public_key().public_bytes_raw()),
              'diagnostic_operator_mismatch')
request={name:expected[name] for name in ('request_id','engagement_id','binding','owner')}
now=int(time.time())
payload=codec.encoded({'issuer':{'id':expected['issuer_id'],'key_id':expected['key_id']},
                       'request':request,'approved_at':now,'expires_at':now+120})
signature=key.sign(b'VardrSec.LocalDiagnosticApproval.v1\\0local-diagnostic\\0'+payload)
print(json.dumps({'format':'vardr.local-diagnostic-envelope/1','purpose':'local-diagnostic',
                  'payload':codec.b64(payload),'signature':codec.b64(signature)}))
"""

_ACTIVE = {"starting", "running", "stopping", "uncertain"}
_TERMINAL = {"completed", "stopped", "failed"}


def preparation(root, record, api):
    path = worker_cli.setup_path(root, SimpleNamespace(setup=None))
    setup, config, docker = worker_job.setup(path, root)
    private = Path(setup["private_root"])
    from diagnostic_runtime import _private_root
    _private_root(private)
    worker_job.require(path == private / "preparation.json"
                       and setup["owner_id"] == record["owner"] and setup["api"] == api.pin()
                       and setup["origin"] == record["binding"]["backend"]
                       and setup["project"] == record["binding"]["project"]
                       and setup["public_trust"] == str(private / "runner-trust.json")
                       and setup["worker_image"] == config["source"]["runner_image"])
    info = worker_prepare._docker(docker, root, "image", "inspect", setup["worker_image"],
                                  "--format", '{{json (index .Config.Labels "io.vardrsec.local-diagnostic")}}')
    worker_job.require(json.loads(info) == "1")
    anchors = json.loads(worker_cli.public_trust(setup["public_trust"]))
    operators = [row for row in anchors if row["issuer_id"] == setup["issuer_id"]
                 and row["key_id"] == setup["operator_key_id"] == "operator" and not row["revoked"]
                 and row["purposes"] == ["approval"] and "map" in row["origins"]]
    worker_job.require(len(operators) == 1)
    return setup, docker, operators[0]["public_key"]


def available(root, record, api):
    try:
        preparation(root, record, api)
        return True
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _matches(row, request):
    if not isinstance(row, dict) or any(row.get(k) != v for k, v in request.items()):
        raise connection.ConnectionError("The diagnostic request belongs to a different job or installation.")
    if row.get("state") not in {"pending"} | _ACTIVE | _TERMINAL or type(row.get("stop_requested")) is not bool:
        raise connection.ConnectionError("The diagnostic receipt is unavailable.")
    return row


def handoff(root, api, record, session, engagement, selection, *, recover):
    from diagnostic_runtime import ensure_run, observe_run

    identity = connection._identity(record)
    request = {"request_id": selection, "engagement_id": engagement,
               "binding": identity["binding"], "owner": identity["owner"]}
    if not connection.active_desktop_contact(record):
        raise connection.ConnectionError("Finish contact renewal before opening the diagnostic.")
    row = _matches(session.diagnostic_request(engagement, selection), request)
    print(f"Local diagnostic {selection} on installation {identity['binding']} for {identity['owner']}.")
    print(f"Engagement {engagement}. One local process check, one child, zero HTTP requests.")
    if not recover and (row["state"] != "pending" or row["stop_requested"]):
        print("This request is closed to new starts. Use its original result in Jobs.")
        return
    prompt = "Read and report this original diagnostic's result? [y/N] " if recover else (
        "Approve this exact request and start the local diagnostic? Type APPROVE: "
    )
    answer = input(prompt).strip()
    if (recover and answer.lower() not in ("yes", "y")) or (not recover and answer != "APPROVE"):
        print("Declined.")
        return
    connection.require_active_owned_contact(session, record)
    if connection.inspect_connection(root) != record:
        raise connection.ConnectionError("Installation contact changed. Reopen Jobs.")
    setup, docker, public_key = preparation(root, record, api)
    key = connection._stored_key(record, connection.get_store(record["provider"]))

    def contact(observation=None):
        return _matches(api.diagnostic_contact(key, identity, engagement, selection, observation), request)

    current = contact()
    if current["state"] in _TERMINAL:
        print("Original result:", current["state"], current["result"])
        return
    if recover:
        if current["state"] == "pending":
            print("No acknowledged run is available for this request.")
            return
    else:
        if current != row or current["state"] != "pending" or current["stop_requested"]:
            raise connection.ConnectionError("Diagnostic request changed. Open its current receipt in Jobs.")
        expected = {**request, "issuer_id": setup["issuer_id"], "key_id": setup["operator_key_id"],
                    "public_key": public_key}
        approval = worker_job.helper(root, setup, docker, _SIGN, expected, operator=True)
        connection.require_active_owned_contact(session, record)
        if (connection.inspect_connection(root) != record or contact() != current):
            raise connection.ConnectionError("The installation or diagnostic request changed before start.")
        # A lost or conflicting start acknowledgement ends this invocation. Only
        # the caller that wins this one transition may ask Docker to start.
        accepted = contact({"state": "starting"})
        if accepted["state"] != "starting" or accepted["stop_requested"]:
            raise connection.ConnectionError("Diagnostic start was not acknowledged. Recover from Jobs.")
        latest = contact()
        if latest["stop_requested"]:
            contact({"state": "stopped", "result": {"checks_completed": 0,
                    "child_processes_started": 0, "child_processes_reaped": 0}})
            print("Stopped before a process started.")
            return
        if latest["state"] != "starting":
            raise connection.ConnectionError("Diagnostic start is uncertain. Recover from Jobs.")
        observation = ensure_run(root, setup, docker, request, expected, approval)
        if observation["state"] != "starting":
            current = contact(_wire(observation))
            if current["state"] in _TERMINAL:
                print("Original result:", current["state"], current["result"])
                return
    until = time.monotonic() + 60
    while time.monotonic() < until:
        current = contact()
        if current["state"] in _TERMINAL:
            print("Original result:", current["state"], current["result"])
            return
        observation = observe_run(root, setup, docker, request, stop=current["stop_requested"])
        if observation["state"] == "starting" or (
            current["state"] == "uncertain" and observation["state"] in ("running", "stopping")
        ):
            time.sleep(1)
            continue
        current = contact(_wire(observation))
        if current["state"] in _TERMINAL or observation["state"] == "uncertain":
            print("Original diagnostic:", current["state"], current["result"])
            return
        time.sleep(1)
    print("Confirmation is pending. Reopen the original diagnostic in Jobs to recover it.")


def _wire(observation):
    if observation["state"] in _TERMINAL:
        return {"state": observation["state"], "result": observation["result"]}
    return {"state": observation["state"]}
