# Controlled updates

Updates are operator-invoked and use a reviewed set of locally loaded image IDs.
There is no periodic updater, registry discovery, implicit pull or image publication.
Use Docker Compose 2.24.4 or later for maintenance port reset support. Full
rehearsals also require Docker Engine 28 or later for isolated bridges. Keep the
installation in a private directory and finish Runner work before maintenance.

## Candidate manifest

Record a complete compatible set in a JSON file with exactly these fields:

```json
{
  "schema_version": 1,
  "public_origin": "https://localhost:8443",
  "images": {
    "db": "sha256:<64 hex characters>",
    "api": "sha256:<64 hex characters>",
    "web": "sha256:<64 hex characters>",
    "proxy": "sha256:<64 hex characters>",
    "runner": "sha256:<64 hex characters>"
  },
  "components": {
    "map": "<40-character source commit>",
    "runner": "<40-character source commit>",
    "gate": "<40-character source commit>"
  }
}
```

Replace every placeholder. Inspect trusted locally built/loaded images with
`docker image inspect IMAGE --format '{{.Id}}'`. Build candidates under separate
tags; do not overwrite the installed development aliases. The manifest is an
operator compatibility/provenance declaration, not a signature or attestation.
The public origin must match the installed frontend build and authentication
configuration. The database image must remain identical; PostgreSQL image/major
upgrades and Compose configuration changes require separate procedures.

For a Full installation enrolled during setup, finish any pending contact change
and run the update as the host account that enrolled it. The updater verifies
the active installation contact before backup. After applying the candidate it
authenticates the same owner, installation binding and credential against the
private proxy using the original CA. It then runs standalone diagnostics on the
selected Runner image with networking disabled and fresh disposable state. The contact credential is read from the host keyring and sent only to the
original installation. This procedure requires no job authorization.

For a legacy Full installation, use a verified connection created with `vardrsec connect` for the original
installation's post-adoption authentication check. The updater retrieves it before
maintenance, retains it only in process memory, and uses it only against the
original project/backend/CA after image adoption. Rehearsal remains standalone
and receives no saved key or connection reference. The explicit session-only
`VARDRMAP_API_KEY` route remains available for automation. The example uses
Ubuntu's `python3`; registered Windows users can invoke `vardrsec update`.

```sh
python3 vardrsec.py update --candidate /private/candidate.json \
  --backup /private/backups/before-update \
  --destination /private/rehearsal --project vardrsec-restore-update-drill
```

Both destinations and the rehearsal project must be new. An exclusive installation
lock prevents competing VardrSec operations. The updater creates the portable
[backup](recovery.md) and restores the database to a separate project for the
candidate migration. This copy still contains application data. The updater
generates fresh database and session secrets and starts Caddy and Runner with
empty state volumes. All three rehearsal bridges are internal and use isolated
gateway mode. The proxy verifies HTTPS and API readiness without a published
port. Runner runs standalone offline diagnostics without a Map key.

Before original mutation, the updater verifies that the source database, state
and installation files still match the snapshot. It then applies the same image
IDs to the original installation, still with the HTTPS port unpublished, and
requires health checks plus the contact or legacy Runner verification described above. Finally it recreates the
normal loopback proxy and waits for its HTTPS health check. Session/ownership
behavior remains in Map's existing authorization implementation.

The backup and stopped rehearsal installation are retained for inspection.
Protect both as sensitive data; backups are unencrypted. Plan enough disk for
the image archive and restored state. Do not run Docker/Runner operations outside
VardrSec or edit files during maintenance; detected source drift aborts the update.

## Mapless updates

Mapless uses the same command, backup, restored rehearsal and durable phases.
Its candidate has exactly this format:

```json
{
  "schema_version": 2,
  "mode": "mapless",
  "images": {"runner": "sha256:<64 lowercase hex characters>"},
  "components": {
    "runner": "<40-character source commit>",
    "gate": "<40-character source commit>"
  }
}
```

Build and review the candidate separately. Use new backup/rehearsal paths and a
new `vardrsec-restore-NAME` project as above. No Map API key or issuer mount is
needed. Runner's `doctor --standalone --offline --json` checks local state and
tools without Map authentication or release discovery. Before maintenance,
initialize a new installation's local diagnostic state with
`vardrrunner doctor --standalone --offline --json` (or
`python3 vardrsec.py runner -- doctor --standalone --offline --json` from the checkout).
The distribution's `vardrsec doctor` observes retained state without creating it.

This route requires exact Runner-state fingerprints before and after candidate
diagnostics. SQLite inspection can change WAL/SHM housekeeping, so diagnostics
run against an offline disposable copy with the preserved state mounted read-only.
Runner's existing noncreating current-schema check runs before diagnostics;
storage migration or missing diagnostic initialization refuses before application.
The source files, image,
state and network selection must still match the snapshot before application.
The original Runner is recreated with the candidate image and left stopped.
Updates never authorize jobs or mount the signing volume.

Pre-application cancellation restores the baseline image and leaves Runner
stopped. After application begins, restore the recorded backup into a separate
installation. Retain the backup and stopped rehearsal; storage migrations require
a separately reviewed procedure. Verify the candidate with the documented
rehearsal before applying it to retained state.

## Failure and interruption

`.update-state.json` records durable phases before mutation. Failed/interrupted
updates block ordinary `start`, `build` and `bootstrap`. An OS file lock releases
when the process exits, while the pending record remains. Preserve it and the
backup rather than deleting the record to force startup.

If original mutation has not begun (`preparing` or `rehearsal`), explicitly run
`python3 vardrsec.py cancel-update`. Where a complete snapshot exists, cancellation
revalidates it and verifies source state before resuming the pinned baseline.
After original application/publication begins, cancellation refuses an image
rollback: restore the recorded backup into a fresh installation using the
[credential-review procedure](recovery.md#restore-drill-before-an-upgrade).
No automatic data-deleting restore or migration downgrade occurs.

Successful updates clear the pending record and retain `.last-update.json` with
the exact images, declared component commits and recovery locations. Later
snapshots retain that audit record. `versions.json` remains the distribution's
source-build recipe; `.active-images.json` controls the running installation.
New Full backups use format version 5 and Mapless backups use version 6. The
current reader also accepts versions 1–4. See the
[backup format details](recovery.md#portable-helper-completeness).
Cancellation compares exactly the installation files covered by the validated
snapshot version. It still refuses
changed covered scripts, database/volume drift, or a changed recorded manifest;
it does not rewrite old snapshots or infer hashes for files they never covered.

There is no pending-update continuation command: another update and ordinary
startup remain blocked. Pre-mutation cancellation resumes the pinned baseline;
post-mutation failure requires restoration. Support for reading older backup
formats does not establish safe tooling replacement during a pending update or
seamless cross-version rollback. Retain matching recovery tooling and the
original installation.

To exercise the rehearsal network boundary, set `VARDRSEC_TEST_REHEARSAL_IMAGE`
to a locally available image with Python and run
`python -m unittest discover -s tests -p test_rehearsal.py`. The test starts
temporary listeners and checks connectivity from each candidate service.
This connectivity check does not establish compatibility with every browser
trust store, long-term certificate behavior or every cross-version restore. Follow the
[platform coverage](platforms.md) and [encrypted backup requirements](encrypted-backups.md)
for the selected installation.

## Component pin refresh

The **Refresh component pins** workflow checks Map, Runner, and Gate on their `main`
branches twice an hour. It proposes one draft `versions.json` PR when a newer merged
revision is available. It waits if another open PR already changes the manifest.
A reviewer independently verifies the proposed revisions and updates
`tests/reviewed_manifest.py` with the reviewed manifest hash. The workflow does
not update that hash. The regular PR checks and review apply before merging.
A manually triggered run can check for updates sooner.

The private database-cache workflow currently excludes bot-authored PRs. When a
new component revision requires the remote Compose acceptance path, that
restriction can prevent the draft from satisfying the required gate. Keep this
restriction in place until a qualification path for automated candidates has
been approved.

To enable it, install a GitHub App on the VardrSec distribution repository with
repository **Contents** and **Pull requests** write access. Set the distribution
repository Actions variable `VARDRSEC_PIN_APP_CLIENT_ID` and secret
`VARDRSEC_PIN_APP_PRIVATE_KEY`. Scope the installation to the distribution
repository. Keep the existing branch rules in place. The workflow can be checked
without writes using `python -B scripts/ci/refresh_component_pins.py --check` with
the GitHub CLI authenticated.
