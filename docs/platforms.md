# Platforms and deployment methods

Windows 11 with Docker Desktop and Ubuntu 24.04 amd64 are tested deployment
platforms for source-built **Full and Mapless** installations. The distribution
uses the component revisions in [`versions.json`](../versions.json), which can
differ from each component's latest `main`. These installation paths do not imply
a published Community distribution or verification of every workflow.

## Containerized distribution

Full and Mapless use Linux/amd64 images and Docker Compose. Windows installation
uses Docker Desktop with Linux containers and its WSL2 backend. VardrSec does not
install WSL2, Docker, Git or Python. Other Docker Desktop backends are outside
the documented tested configuration.

| Environment | Tested use and limits |
| --- | --- |
| Windows 11, Docker Desktop with WSL2, Linux/amd64 containers | Full and Mapless source installation and recovery have been tested with prerequisites already installed. Use the PowerShell installer. |
| Ubuntu 24.04 amd64, Docker Engine and Compose | Full and Mapless source installation, installed workflows and recovery are covered by automated installation checks. Use the shell installer. |
| Ubuntu 22.04 and other Linux distributions | Selected networking checks cover Ubuntu 22.04; that does not establish the complete installation and recovery path on these systems. |
| macOS Docker Desktop; arm64 hosts/images | Integrated Full/Mapless installation and recovery coverage is not established. Native component support is separate. |

Public [Full/Mapless installation and recovery results](https://github.com/VardrSec/VardrSec/pull/70)
include Windows 11 Docker Desktop. The
[Compose test run](https://github.com/VardrSec/VardrSec/actions/runs/49226997386)
passed Ubuntu Full and Mapless installed workflows and Windows/Ubuntu Python
compatibility checks with its recorded component pins. Hosted Windows Python
checks are distinct from Docker Desktop installation tests; results apply to the
operations and revisions tested.

Full's saved host credentials use Windows Credential Manager or, on Ubuntu,
Secret Service with an unlocked desktop keyring. A missing or locked provider
leaves protected connection setup incomplete. Mapless does not require a Map
account or saved Map credential. See the [installation prerequisites](installation.md#1-check-prerequisites-and-clone)
and [saved connection requirements](installation.md#saved-connection-and-key-rotation).

## Native components

Map, Runner and Gate can run with their own tooling on the platforms documented
by each component. Component tests, native binaries and source builds do not
establish an integrated native Full installation; this distribution's lifecycle
uses Compose containers.

Native execution may be appropriate for host-only routes, VPN access or OS
keychain custody, but those capabilities must be verified in the actual environment.
Native Windows redacted export requires Runner's documented Windows 11 24H2+ and
fixed local NTFS boundary. That requirement applies to native Runner export;
the distribution's Runner redacted export runs inside its Linux container,
including on Windows hosts. See [Runner's platform and storage limits](https://github.com/VardrSec/VardrRunner/blob/main/docs/limitations.md).
Native Linux controlled execution requires its lifecycle-owner context; an
environment flag cannot replace that boundary.

Native Gau installation is excluded. The container toolkit has a separately
maintained Gau build. Raw-packet scan modes are unsupported in the container.
VPN, split-DNS and reconnect behavior depend on the actual host/network setup;
controlled execution across host suspend/resume has not been verified.

See [installation](installation.md), [networking](networking.md) and
[support and safety limits](limitations.md) before choosing a deployment method.
