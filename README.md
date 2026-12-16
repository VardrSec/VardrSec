# VardrSec

A local-first platform for testing API authorization. VardrGate compares actual
access with reviewed expectations for each identity. VardrMap organizes the
assessment, evidence and retest; VardrRunner executes explicitly authorized work.
This repository installs and maintains the selected components with Docker Compose.

> **Source-built preview, not an official release.** Build locally
> from the component revisions in `versions.json`. This checkout builds the
> component images locally and has no automatic updates. Review the [support and safety limits](docs/limitations.md)
> before using it.

Source snapshot: **0.1.0-dev.1**. See the [changelog](CHANGELOG.md). This label does
not change the development status or component pins in `versions.json`.

## Choose an installation

For an existing installation, follow the [controlled update procedure](docs/updates.md)
with Docker Compose 2.24.4 or later.
Windows 11 with Docker Desktop and Ubuntu 24.04 amd64 are tested hosts for
source-built Full and Mapless installations. Both use Linux/amd64 containers;
fresh installation requires Docker Compose 2.17 or later. See the
[platform guide](docs/platforms.md) for the tested configurations and limits.

**Full** includes Map, Runner, Gate, PostgreSQL and the HTTPS proxy. **Mapless**
provides the Runner/Gate CLI without a Map account, API key or PostgreSQL service.
Use a separate checkout and installation state for each mode; existing Mapless
history is preserved rather than automatically imported into Full.

Choose **one** guide and follow it from prerequisites through the first result:

- **[Full: install → trust → account → assessment](docs/installation.md).** Use this for the Map web workspace and connected Runner.
  Fresh setup saves a contact-only credential for your host account and installation.
  Settings shows the last verified contact. Use `vardrsec finish-setup` to resume.
  The guide covers optional **Finish setup** prompts for certificate trust and first sign-in.
  Allow at least 4 GiB for the database build guest plus Docker overhead.
  The first uncached database build can take tens of minutes.
- **[Mapless: install → workspace → authorize → execute → export](docs/mapless.md).** Use this for standalone CLI work with no Map connection.

Both guides use the exact component pins. Normal startup does not execute
assessments. Managed workers are a separate opt-in after Full setup.

After a successful installation, the installer displays the primary command
help automatically. This does not certify component readiness or completed Full
onboarding. Type `vardrsec --help` to show the same installation,
management and maintenance commands again. Use `vardrsec advanced --help` for
additional setup, component access and recovery commands. All existing commands
remain callable directly (for example, `vardrsec runner '--' --help`).
Use `vardrsec <command> --help` for its options and examples. Help uses subtle
terminal colors when supported; set `NO_COLOR=1` in the environment to disable
colors. Redirected output remains plain text. The Windows and Ubuntu installers
register `vardrsec` and `vardrrunner` for the current user; on Ubuntu follow any
PATH guidance printed at the end of installation. Full runs selected jobs and
pipelines from the Map dashboard after setup. Mapless uses `vardrrunner` for CLI
work (`vardrrunner doctor --standalone --offline` for local diagnostics).
For staged host input/output, authority volumes and network grants, use
`vardrrunner --host --help` after registration, or the existing
`vardrsec runner` wrapper. Both use the same guarded execution path. From outside the checkout, use
`vardrsec uninstall` to remove the installation and its local data. If the
commands are not registered, pass the path to the checkout's `vardrsec.py`
to Python followed by `uninstall`.
The command lists what it will remove and asks for confirmation. See
[uninstalling VardrSec](docs/installation.md#uninstall-vardrsec).

### Check installation health and versions

| Command | What it reports |
|---|---|
| `vardrsec status` | Current installation observations and remaining setup, without starting a container. Add `--details` for every check or `--json` for the distribution report. |
| `vardrsec doctor` | Distribution and toolkit prerequisites as JSON, using a bounded diagnostic container. No assessment is run. |
| `vardrsec version` | Checkout version, required source pins and selected/observed image identities. Add `--json` for structured output. |

Installation health covers the installed services and resources. Full setup also
enrolls the host for installation contact with Map. `status` can report local contact
configuration and leaves unverified contact and toolkit checks **UNKNOWN**. Use
`doctor` to verify current contact and toolkit prerequisites. Execution requires
separate authorization. A stopped idle Runner is normal in Mapless.

Compatible update availability remains **UNKNOWN** offline. Required source pins
and matching frozen image IDs do not attest the source inside an image. Continue
to use the [controlled update procedure](docs/updates.md) for reviewed candidates.
See the [health states, JSON contract and diagnostic boundaries](docs/installation.md#installation-health-and-readiness)
before using these results in automation. Runner's own `vardrrunner doctor`
remains available for component troubleshooting.

### Optional Nuclei

This revision stops bundling Nuclei in the Full/Mapless toolkit. Gate and the other
eight bundled tools remain available. Runner's Nuclei integration and native pinned
installer are preserved. Native installations can still use `vardrrunner tools install nuclei`.
The Full queue requires the installed container Runner, whose image omits Nuclei.
Queued Nuclei jobs therefore have no supported execution path in this distribution.
Runner diagnostics report missing tools. Full and Mapless wrappers support only their
shipped images and mounts.
No native binary, template, credential, journal or retained installation is deleted.
Existing installations change only through their explicit controlled update path.

## Start using the platform

After signing in to Full, [create your first engagement and import HackerOne scope](docs/installation.md#4-organize-your-first-engagement).
When you want to run an assessment, follow the [first-assessment walkthrough](docs/installation.md#first-assessment-walkthrough).
See a [sanitized assessment from policy through evidence and retest](docs/assessment-example.md).
Create an engagement, record written authorization and scope, review expected
access for each identity, and explicitly execute the approved work. Queueing a
case or starting core services does not grant execution authority.

For standalone work, follow the [Mapless walkthrough](docs/mapless.md).
For separately enabled managed execution, use [local managed setup](docs/local-managed-setup.md).
Use the [Full Runner launcher](docs/installation.md#first-assessment-walkthrough)
for ordinary manual `jobs run` on a local Linux Docker Engine. It installs the
job's network policy before Runner polls Map.

## Preserve results and stop safely

Use the [recovery guide](docs/recovery.md), [encrypted backup instructions](docs/encrypted-backups.md)
and [controlled update procedure](docs/updates.md) before changing installation
state or images. Interrupted operations can refuse unsafe retries; do not remove
retained state to force them through.

```sh
python3 vardrsec.py stop
```

This stops the core services and preserves their data. A separately enabled
managed worker must be stopped and reconciled through its own operator controls
first. An uncertain execution is not permission to replay a job or reuse a spent
approval.

## Documentation

- [Installation and first assessment](docs/installation.md)
- [Standalone Mapless operation](docs/mapless.md)
- [Managed setup](docs/local-managed-setup.md)
- [Recovery](docs/recovery.md), [encrypted backups](docs/encrypted-backups.md) and [updates](docs/updates.md)
- [Platforms](docs/platforms.md), [networking](docs/networking.md) and [support limits](docs/limitations.md)
- [Component notices and source delivery](docs/source-notices.md)
- [Changelog](CHANGELOG.md)

## Component responsibilities

| Component | Role |
|---|---|
| VardrSec | Installation, component pins, Compose lifecycle, trust, backup and recovery |
| VardrMap | Engagements, reviewed cases, queue proposals, evidence, findings and reports |
| VardrRunner | Shared execution engine, local credentials, workspaces, diagnostics and exports |
| VardrGate | Independent multi-identity API authorization testing |
| VardrLab | Isolated synthetic targets and independent research validation |

## License

This repository's original code and documentation use [Apache-2.0](LICENSE);
see [NOTICE](NOTICE). Each independently licensed component, third-party tool and
dependency retains its own terms. This license does not relicense VardrMap,
VardrRunner, VardrGate or bundled software. The [source-notice guide](docs/source-notices.md)
explains the separate delivery boundaries. Source-built compatibility is not a claim of completed release or
license-compliance review.
