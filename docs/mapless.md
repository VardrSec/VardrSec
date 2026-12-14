# Mapless installation and first assessment

This is the canonical CLI-only source-built path using the **same Runner and
Gate** as Full, without Map, PostgreSQL, an account or an API key. For the web
workspace, use the separate [Full installation](installation.md). No automatic
history or identity migration connects the modes; keep their checkouts and state
separate. This is a source-built installation, not a published Community release.

Follow steps 1–3 for a signed Gate assessment, then keep the state and issuer
backups in step 4. Finite Recon and the local assistant are optional workflows
after that path. Read the [support limits](limitations.md) first.

## 1. Install and create a workspace

Windows 11 with Docker Desktop and Ubuntu 24.04 amd64 are tested Mapless deployment
platforms. Both use Linux/amd64 containers; on Windows use Docker Desktop's WSL2
backend with Linux containers selected. Install Python 3.10+, Git, Docker and
Compose 2.17+ first, then check that Docker is running and accessible. Use a
private directory outside synchronized folders. See [platforms](platforms.md)
for test coverage and other environments.

Create a separate clean checkout:

```sh
git clone https://github.com/VardrSec/VardrSec.git vardrsec-mapless
cd vardrsec-mapless
```

To coexist with another installation, choose a distinct `COMPOSE_PROJECT_NAME`
before installing (`export COMPOSE_PROJECT_NAME=assessment-local` on Linux,
`$env:COMPOSE_PROJECT_NAME='assessment-local'` in PowerShell). Keep it set until
installation completes. The installed image record then preserves the selected
project across shells; a restored installation preserves its separate project.

Windows PowerShell:

```powershell
.\install.ps1 --mapless
vardrsec doctor
.\runner.ps1 workspace create "Local assessment"
```

Ubuntu:

```sh
./install.sh --mapless
# If requested by the installer, add ~/.local/bin to this shell's PATH first.
vardrsec doctor
vardrrunner workspace create "Local assessment"
```

Both installers delegate to `vardrsec.py install --mapless`. The remaining
examples use `python3 vardrsec.py`; in PowerShell use `vardrsec` and use one line
instead of Bash's `\` continuations. Type a standalone `--` separator as `'--'`
so PowerShell passes it through. Keep the returned workspace ID.
After successful installation, the installer displays the Mapless command
help automatically. Use `vardrsec --help` to show it again and
`vardrsec advanced --help` for additional operations, or use the equivalent
`python3 vardrsec.py` commands if registration is not available. For ordinary
CLI work after registration, use `vardrrunner --help`, `vardrrunner` or
`vardrrunner doctor --standalone --offline`. The existing shell wrappers remain
available from the checkout. For signing-volume access, controlled execution
and host file transfers, use `vardrrunner --host --help` to discover the host
options. In the examples below, registered users can replace `python3 vardrsec.py runner`
with `vardrrunner --host`, keeping the options, separator and reviewed inputs unchanged.
In PowerShell quote the separator as `'--'`. No independent Runner installation is needed.
The mode marker selects the Mapless model on subsequent commands. Installation
builds the pinned Runner/Gate toolkit and creates a stopped Runner container.
Nuclei is not bundled; its [optional native Runner path](../README.md#optional-nuclei)
is separate from this guarded Mapless installation.
Its project-scoped build tag does not replace Full's development tag. Installation
then selects the exact local image ID for subsequent commands and recovery.
It creates no Map account, database, proxy, trusted certificate or background
worker. `start` prepares the stopped CLI; `stop` preserves volumes. Installation
refuses existing Full or Mapless state rather than migrating or resetting it.

Docker chooses the Runner bridge subnet automatically by default. If its automatic
address pools are exhausted, select an unused IPv4 `/24` with
`python3 vardrsec.py install --mapless --runner-subnet SUBNET_CIDR`. For a prepared
installation whose network creation was interrupted, use
`python3 vardrsec.py start --runner-subnet SUBNET_CIDR`. The explicit selection is
checked for overlap with existing Docker networks and retained with the installed
project/image selection. Existing networks, including retained fixture networks,
are left untouched; this option does not add a service or change Runner privileges.

### Check Mapless readiness

Use `vardrsec status` for current installation observations, `--details` to show
all checks, or `--json` for the structured report. A stopped idle Runner is
expected. Map authentication, accounts, PostgreSQL, the HTTPS proxy and CA
enrollment are not applicable in Mapless. The report separates installation
`healthy` from overall `ready`.

`vardrsec doctor` returns distribution JSON and checks toolkit prerequisites in
a temporary diagnostic container using the frozen image, with image pulling
disabled and existing Runner state mounted read-only. It starts no assessment,
creates no workspace or journal, and performs no repair or migration. Missing
workspace/journal metadata is normal before the first explicit Runner workflow;
existing metadata must still be readable and compatible. Required tools and
state that cannot be verified remain unknown or failed.

`status` does not launch that diagnostic container, so its unperformed toolkit
checks remain **UNKNOWN**, including after an earlier successful `doctor`.
Use `doctor` for a fresh prerequisite result, then continue through `vardrrunner`.
For tool troubleshooting or the original component JSON contract, use
`vardrrunner doctor --standalone --offline --json`; that component command may
initialize its normal local diagnostic state.

`vardrsec version` separates required source pins from selected and observed
image identities; `--json` exposes the version metadata. Installed source
attestation and compatible update availability remain **UNKNOWN** when they
have not been established. See the shared [health states and JSON/exit-code contract](installation.md#installation-health-and-readiness)
and the [controlled Mapless update procedure](updates.md#mapless-updates).

## 2. Authorize one Gate assessment

Use an operator-chosen private Docker volume for the signing key. It is separate
from Runner execution state and is mounted only for these two issuer commands:

```sh
python3 vardrsec.py runner --authority-volume assessment-issuer -- \
  workspace authority-init WORKSPACE_ID --output /issuer/assessment
```

Put the reviewed unresolved `case.json` and optional `execution.json` in a flat
private host directory named `assessment-inputs`. Use the existing Gate case
format and credential reference names; keep secret values in the operator's
environment. The authorization command shows the exact plan and requires typing
`APPROVE` in the terminal:

```sh
python3 vardrsec.py runner --authority-volume assessment-issuer \
  --input-directory assessment-inputs --output-directory authorization -- \
  workspace authorize WORKSPACE_ID --authority /issuer/assessment \
  --case /inputs/case.json --execution /inputs/execution.json \
  --output /exports/bundle --expires-in 900
```

Omit `--execution` to use existing bounded defaults. In PowerShell put the command
on one line instead of using the shell continuation above. Output destinations
must be new. The wrapper stages private input copies under a protected host
directory, mounts only those copies read-only, and transfers output from the
stopped container with host-user ownership. Original file permissions stay intact.

The bundle contains exactly six public authorization documents. It contains no
signing key, but unresolved case data remains private engagement data. Keep the
issuer volume; recreating a volume or issuer is not authority recovery.

## 3. Execute, inspect and export

Run one explicitly selected signed job. For example, if the case references
`OWNER_TOKEN`, provide its value privately in the caller's environment, set
`VARDRRUNNER_WORKER_CREDENTIAL_ENV` to `OWNER_TOKEN`, then run:

```sh
python3 vardrsec.py runner --controlled --input-directory authorization/bundle \
  --output-directory assessment-result -- --env OWNER_TOKEN
```

For multiple references the declaration is a comma-separated list, and each
reference needs its own `--env NAME`. No secret value appears in the command.
Private targets additionally require the existing explicit private-target policy;
an approved hostname does not authorize other destinations.

This foreground one-shot mode reuses the native containment owner, existing
signed authorization ledger, credential grants, finite leases and job journal.
Its temporary root bootstrap drops to the established owner/SDK identities;
ordinary Runner remains UID 10001 with no capabilities. The signing volume is
never mounted into execution. There is no queue polling or automatic retry.

Successful execution retains original evidence in Runner state and copies the
existing redacted export to `assessment-result/result/` (`artifact.json`,
`audit.json`, `manifest.json`). Inspection uses the same journal:

```sh
python3 vardrsec.py runner -- audit list --engagement WORKSPACE_ID --json
python3 vardrsec.py runner -- audit show RUN_ID
python3 vardrsec.py runner --output-directory recovered-export -- \
  audit export-run RUN_ID --output /exports/result
```

A failed export does not undo execution or restore a spent permission. The
wrapper uses a fresh export volume and retains it with its named stopped container
if transfer fails; recover its export
or use the journal commands. Never rerun a consumed bundle to recover files.

### Read operation coverage from saved Gate results

From the Mapless checkout on Linux, place the OpenAPI spec, original case JSON
and saved Gate result JSON in a directory named `coverage-inputs`. Use the
image ID recorded by the installer to read them offline.

```sh
image=$(python3 -c 'import json; print(json.load(open(".active-images.mapless.json"))["services"]["runner"]["image"])')
docker run --rm --pull never --network none --read-only --cap-drop ALL \
  --user "$(id -u):$(id -g)" --security-opt no-new-privileges \
  --mount "type=bind,src=$PWD/coverage-inputs,dst=/inputs,readonly" \
  --entrypoint /usr/local/bin/vardrgate "$image" coverage \
  --spec /inputs/spec.json --cases /inputs/cases.json --results /inputs/results.json
```

For each method and path, `defined_cases` counts matching definitions,
`executed_cases` counts cases with evidence that the operation ran, and
`conclusive_cases` counts cases where one run settled every required access
expectation. A confirmed policy violation also counts as conclusive. Omit
`--results` for an inventory of definitions with zero observed executions.

## 4. Back up and maintain the installation

Use [encrypted backup and restore](encrypted-backups.md) for the whole Runner
state and exact toolkit image. The separate issuer volume is deliberately outside
execution backup: retain it and keep a separately protected operator backup before
moving hosts. Restoring execution state does not issue new permission or replay a
job. State-compatible Mapless image updates use the existing
[controlled updater](updates.md#mapless-updates), leaving Runner stopped.
Runner storage migrations and automatic Full/Mapless migration are not supported by this updater;
separate installations and explicit evidence export preserve data.

This path supports the fixed HTTP Gate assessment and explicit finite Recon
profile described below. The older Recon projection remains dormant; execution
requires the separately compiled profile and verified managed tool bytes.
Controlled execution across suspend/resume has not been verified. Broader Recon
and independent benchmark validation are outside this workflow’s guarantees.

## Optional workflows

### Finite Recon

The compatible Runner source also provides explicit `workspace authorize
--profile recon`. Prepare exact DNS seeds, numeric resolvers, destination CIDRs
and original HTTPS/443 GET-root candidates, then use the same private issuer,
six-document bundle, controlled execution and export commands below. The complete
input format and review procedure are in Runner's
[finite Recon walkthrough](https://github.com/VardrSec/VardrRunner/blob/cc15dec86574d595c84f323aec813c241b4e56f8/docs/finite-recon.md).

Recon binds both managed tool hashes and consumes one finite permission across
DNS and HTTP. It preserves the original Host/TLS name while connecting to a
validated numeric address. Discovered URLs require a new review and a separate
Gate authorization. No background execution is enabled.

### Review a local Recon candidate

Derive review-only Gate cases from an existing
successful finite Recon run through the same Docker Runner and export transfer:

```sh
python3 vardrsec.py runner --output-directory gate-drafts -- \
  workspace draft-gate WORKSPACE_ID --run RECON_RUN_ID --output /exports/drafts
```

Inspect `gate-drafts/drafts/artifact.json`. Its `cases` contain only observed
candidates, with empty identities and access decisions. Copy the selected `spec`
into your private `case.json`, review the actual request, supply credential
references and decide expected access yourself. Then issue a new Gate
authorization through the existing issuer workflow. Discovery and a draft grant
no execution permission; neither the previous Recon bundle nor its export can
authorize the new case.

### Optional local assistant metadata

From your installation directory, print the local server settings for a client
that supports the `mcpServers` JSON format:

```sh
python3 vardrsec.py mcp-config
```

Copy the `vardrrunner-local` entry into the client's `mcpServers` object. The
command prints the absolute paths for this installation, including paths with
spaces. Generating the settings does not start a session. For clients with
separate command and argument fields, use the printed values with stdio transport.
To launch the same server directly, use raw stdio.

```sh
python3 vardrsec.py runner -- mcp --standalone
```

Use `python` on Windows. This explicit session reads only local workspace and
workspace-bound run metadata from the installed Runner volume. It needs no Map
account, endpoint or API token and exposes no execution, approval or export tool.
Any client that can open the session can list workspace IDs in that volume.
Reading a run requires its matching workspace ID.
Keep transfer, issuer and controlled-execution options out of this command.

The existing exclusive installation lock remains held for the session. Close the
MCP client before canonical issuer, execution or maintenance commands. Concurrent
MCP/canonical CLI operation is not claimed by this cohort; no new lock service or
background execution authority is introduced. The ordinary CLI workflow does not
require MCP.
