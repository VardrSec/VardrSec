# Local Full managed setup

Use this explicit source-built Full workflow to prepare signing custody,
review and authorize one job, execute it, export its evidence and stop safely.
Mapless has its independent [signed local workflow](mapless.md).
Read the [support and safety limits](limitations.md) before use.

Normal installation and `start` run the Full core services only. The commands
below separately prepare custody, configure an enrolled Runner, approve a finite
job and explicitly start a worker. None is called automatically by installation.
Use a clean source-built Full installation, its trusted local CA and local account.
The selected local Docker context must satisfy the existing managed launch
baseline, including Compose 5.6.1; these commands never install or downgrade Docker.

## Prepare and connect

Keep the protected contact created during Full setup. Sign in as its owner for
managed preparation and configuration. Both steps verify the same installation
and its active contact. The managed Runner receives its own execution credential.
If you previously saved a legacy execution credential with `vardrsec connect`,
disconnect that legacy connection before managed enrollment. Clear any legacy
`VARDRMAP_API_KEY` value from the shell and the installation's `.env` before
preparing or configuring managed enrollment alongside a protected contact.

From the Full checkout, authenticate interactively:

```powershell
python vardrsec.py worker prepare --credential-name OWNER_TOKEN --credential-name PEER_TOKEN
python vardrsec.py worker configure --allow-plaintext-key
```

Preparation builds the existing persistent-worker recipe from the exact pinned
Runner source and frozen toolkit. It discovers the selected Docker client and
records its executable hashes, context, installation, network and state binding.
It creates separate operator and contract signing volumes. The private keys
never enter command arguments, host metadata or worker mounts. An optional
`--worker-image sha256:...` selects an already built image explicitly.

Preparation prints the metadata location in a dedicated sibling operator
directory. Its `worker.env` contains empty placeholders for the named target
credentials. Fill those values privately before starting a worker; do not paste
them into chat or shell history. Omit credential-name options only for cases
that genuinely require no credentials. Credential values and local credential
grants are separate; neither the file nor worker availability authorizes a job.
For the authorized private-network fixture, explicitly add
`VARDRRUNNER_ALLOW_PRIVATE_TARGETS=1` to this private file and pass
`--allow-private-targets` to job-review. Keep that runtime setting aligned with
the signed plan; do not list it as a target credential name.

Configure explicitly enables the existing managed API configuration and enrolls
the original Runner identity. `--allow-plaintext-key` accepts storage of its
restricted Runner API key in the existing protected Docker state. It cannot
approve jobs. An unbound preexisting connection is refused rather than replaced.
Subsequent configuration reuses the exact binding; revoked or uncertain state
is held for inspection rather than silently renewed.

## Run the built-in local diagnostic from Jobs

On a prepared Full installation with diagnostic support, open the engagement's
**Jobs** tab. Under **Local diagnostic**, select the installation. If its last
availability check has expired, choose **Check installation availability** and
sign in on that desktop. Choose **Request local diagnostic**, then **Approve on
installation**. The private terminal shows the request ID, engagement, and
installation. Enter `APPROVE` there to start one run. Press Enter to decline.

The diagnostic starts one child to check a fixed SHA-256 result. It accepts
no target or command and runs with networking disabled. Jobs displays the last
observed state. **Stop diagnostic** requests termination. A confirmed result
shows how many children started and how many were reaped. If contact is lost,
the outcome remains uncertain until the installation can verify it. Reconnect,
return to the original request, and choose **Recover original result**. This
reads the retained attempt and leaves its approval spent.

## Review one job and explicitly start

Jobs displays unsigned review, local signing, registration, and deliberate
worker action as separate stages. The registration stage reports Map's last
check of the signed approval. Signing and deliberate worker action stay on the
installation under their existing controls.

In Map, create the engagement scope, written authorization and reviewed Gate
case. Select the Gate-only managed authorization option when queueing the case.
In Full Jobs, select the pending job and choose **Open unsigned review** on your
installation. Sign in locally, select the written authorization and confirm the
private review destination. Use the resulting review file for the separate
local approval step. For a terminal-only review, copy the job ID and use the
first command below.

```powershell
python vardrsec.py worker job-review JOB_ID --output review-one
python vardrsec.py worker job-approve --review review-one/review.json --output approval-one
python vardrsec.py worker job-register --review review-one/review.json --approval approval-one/approval.json
```

After registration, use **Check local job status on installation** in Full Jobs when
this option is available. Confirm the selected job in the private terminal and
sign in as the installation owner. The helper displays Map's current approval
status for that exact job. Local authorization and worker launch are separate
operator actions. If the link is unavailable, use the selected job ID with the
existing local workflow. On Map versions that support desktop capability
reports, this link is shown only for five minutes after the installation verifies
its current desktop handler. Run `vardrsec runner -- heartbeat` from that
installation's desktop session to verify the existing handler and refresh the
link. Use `vardrsec start` or `vardrsec finish-setup` to register a missing
handler.

If you remove the handler locally without notifying Map, the link can remain
visible for the rest of the five-minute lease. Map clears it immediately when
the installation contact is revoked or replaced there.

Review interactively selects the engagement and authorization, compiles the
fixed plan with the actual worker's Gate binary and requests current backend
context. If the case needs environment references absent from the prepared
worker's declared names, review holds before requesting approval context and
lists only those names. Correct the case's references or select a correctly
prepared worker; no credential values or grants are inferred.
Signing displays that context and requires typing `APPROVE` in a
terminal. Registration binds the signed envelope to the exact review. Each
default approval permits one execution, 30 seconds and 1 MiB of artifacts,
expires after five minutes, and remains subject to target, credential,
concurrency, cancellation and evidence checks. Expiration is not a retry grant.

Before starting the worker, establish each required local credential grant.
Use the reviewed engagement ID, the Map API URL as the grant issuer, and the
case's target origin (not the Map URL) as the grant origin. For example:

```powershell
.\runner.ps1 credentials approve --issuer https://vardrsec.localhost:8443/backend --engagement ENGAGEMENT_ID --origin http://gate-fixture.test:8000 --env OWNER_TOKEN --expires-in 600
.\runner.ps1 credentials approve --issuer https://vardrsec.localhost:8443/backend --engagement ENGAGEMENT_ID --origin http://gate-fixture.test:8000 --env PEER_TOKEN --expires-in 600
python vardrsec.py worker start
```

Use the actual target origin from the supplied case; these example URLs grant
nothing to other targets. Replacing a local grant changes its identity, so do not
renew it while a job relies on the original grant. Private-network targets also require both the signed
review opt-in and the existing explicit runtime opt-in; neither is implied by
being local. Use only the supplied authorized synthetic target during acceptance.

Worker start uses the existing persistent-v3 launch and custody gates. It never
downgrades to a finite or legacy protocol. Availability continues until explicit
stop; `--max-attempts` and `--idle-timeout-seconds` are optional finite-session
controls. Subsequent start requires physical predecessor exit, Map retirement
and original Runner reconciliation. A held result preserves state for inspection.
Use the returned runtime ID with the existing [status/stop/report controls](managed-worker-operator.md).

On compatible component versions, the local owner can restrict worker start to
the job ID from the signed review with `worker start --job-id JOB_ID`. The
restriction is part of the worker admission and permits at most one attempt.
The host verifies support in the installed Map and exact worker image before
creating a worker. An unavailable selection ends the invocation without
claiming another job. Use the original worker's stop and report controls to
retire the admission before starting a replacement.
The Jobs run-request receipt is audit history. The selected job still needs
its own signed approval and all existing local grants and worker checks.

Inspect the completed job and evidence in Map, confirm findings yourself, then
export the report through the existing research workflow.

## Retain evidence and stop

Use the original Runner journal to identify the completed run for this job.
`ENGAGEMENT_ID` is the engagement selected during job review; select `RUN_ID`
from the returned records by the exact job ID, rather than assuming the latest
run belongs to this job:

```powershell
python vardrsec.py runner -- audit list --engagement ENGAGEMENT_ID --json
python vardrsec.py runner -- audit show RUN_ID
python vardrsec.py runner --output-directory full-export -- audit export-run RUN_ID --output /exports/result
```

Choose a new host output directory. The portable export is in
`full-export/result/`: `artifact.json`, `audit.json` and `manifest.json`.
This journal export is separate from Map's research report. An export failure
does not undo execution or restore a spent approval; recover files from the
original run instead of queueing or executing the job again.

Stop the exact worker using the runtime ID returned by `worker start` and the
`private_root` recorded in the preparation metadata. Keep that metadata and
its custody directory; do not substitute a newly prepared worker:

```powershell
python vardrsec.py worker stop --runtime-id RUNTIME_ID --private-root PRIVATE_ROOT --report
python vardrsec.py worker reconcile --runtime-id RUNTIME_ID --private-root PRIVATE_ROOT
python vardrsec.py runner -- audit reconcile-managed RUN_ID
python vardrsec.py stop
```

Host `reconcile` reads the server receipt; it does not retire the original
Runner's local metadata. `audit reconcile-managed` uses that original Runner
state and still-active enrolled key to reconcile the exact run. Keep Map running
until this step completes; neither command refunds spent authorization.

Confirm physical exit and `terminal_observed`. A held or uncertain result needs
the existing [recovery controls](managed-worker-operator.md); do not clear its state
or repeat an uncertain report. Platform stop preserves volumes and evidence.
Stopping core services alone is not a substitute for stopping the separately
enabled managed worker.

## Recovery boundary

### Inspect before choosing a recovery action

Use the runtime ID returned by `worker start` and the original preparation's
`private_root`:

```powershell
python vardrsec.py worker status --runtime-id RUNTIME_ID --private-root PRIVATE_ROOT
```

Status observes the selected worker; it does not approve a job, renew permission
or send an exit report. Inspect the exact job in Map and its original Runner
record with `audit show RUN_ID` as well. Worker availability and job outcome are
separate observations.

| Observation | Meaning and next existing action |
| --- | --- |
| `prepared` or `configured` | This setup command did not start a worker or authorize a job. For a new assessment, continue with job review, explicit approval and registration above. |
| `held_missing_credential_references` | The case names credentials the prepared worker does not declare. Correct the case references or select a correctly prepared worker, then review again before requesting approval. |
| `idle-ready` | The worker is available. Check the selected job's authorization and local credential grants; availability alone grants no execution. |
| `active` | Work is in progress. Inspect that job in Map; use the exact worker's `stop --report` flow above when stopping is required. |
| `held` | An observation or operation could not be confirmed. Inspect `reason` when present: `physical_unconfirmed` means physical state is unconfirmed; `availability_unconfirmed` or `availability_stale` means current server availability is unconfirmed. Preserve the original state and inspect any failure fields. Do not infer exit, launch a replacement or replay the job. Use the [worker controls](managed-worker-operator.md) for the recorded phase. |
| `stopped_observed` or `stopped` | Physical exit has been observed. Exit alone does not establish server retirement; use the original stop/report and read-only reconciliation flow above. |
| `held_no_retirement_receipt` or `held_no_terminal_receipt` | Read-only reconciliation found no terminal receipt. Keep Map and the original custody available; do not resend an uncertain report or start a replacement worker. |
| `terminal_observed` | A terminal server receipt was observed. Reconcile the exact run with the original Runner's `audit reconcile-managed RUN_ID` before stopping core services. |

`failure_code` describes the kind of refusal, not whether an earlier write took
effect. `failure_phase` identifies where inspection should begin. In particular,
a connection failure or interruption after registration/reporting can leave an
unknown outcome; use read-only reconciliation rather than repeating that write.

When `worker reconcile` finds no terminal receipt, its held reply includes fixed
`next_action` guidance and a `help` link to this recovery boundary. These fields
do not authorize a retry, replacement, or retirement; reconciliation remains
read-only and these held replies retain a nonzero exit status.

Held setup commands include a fixed failure category and a link to this guide.
Expected configuration refusals use `validation_refused`; local I/O failures
retain `local_io_failed`, and unexpected failures remain `operation_failed`.
Raw exceptions and credentials are never included. Preserve held state before
inspecting the requirements; a diagnostic is not permission to repeat an
uncertain enrollment or replace existing authority.

The setup pointer and private operator directory are installation-specific.
Platform backups preserve the executable helpers but do not export these external
signing volumes or make their private keys portable. Retain their custody
separately. Restoring a platform backup does not enable managed API operation or
a worker. Ordinary core recreation can remove the explicit managed override;
reapply it only with `worker configure` and the original retained setup. Pending
updates and active execution retain the existing refusal safeguards. Partial
preparation or uncertain enrollment is never adopted automatically.
