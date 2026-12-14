# Support and safety limits

This is source-built preview software, not a published Community release.
Use the pinned component set and documented commands. A successful build or
completed scan does not certify security or unrestricted platform support.

## Execution

Normal startup is inert. Managed workers require explicit enablement, and each
job still requires valid authorization and local credential grants. Availability
is not execution authority. In the [manual Full walkthrough](installation.md#first-assessment-walkthrough),
Map queue and claim enforce stop-work, recorded testing windows and configured
target scope. Scope checks apply when scope rules exist; legacy engagement and
authorization status remains advisory. These checks do not govern tools invoked
directly outside Map or terminate an already running legacy process.
The [managed Full workflow](local-managed-setup.md) enforces its signed Gate plan,
credential grants, targets and finite budgets. It does not provide unrestricted
unattended execution of all recon/scanner pipelines. The [Mapless workflow](mapless.md)
uses its own signed local authorization and ledger, not Map’s queue or account.

In ordinary Full jobs, engagement members with write access can edit scope and
queue work. Only the operator starts the queue. The Full launcher inventories
host interface addresses, Docker bridge gateways and the three installation
bridge subnets. A fixed Linux bootstrap installs a packet filter for that
invocation and drops its capabilities before Runner processes any jobs. The
filter checks the actual destination of outbound traffic, including connections
following DNS changes or redirects. Target tools cannot connect to host,
metadata or installation control-plane addresses. The controller retains its
authenticated HTTPS connection to Map.

The address inventory is captured at startup. Finish or stop the invocation
before changing host interfaces, VPN routes or Docker networks, then start a
new invocation to refresh the protected addresses.

Operators can add comma-separated IP ranges to `VARDRRUNNER_PROTECTED_NETWORKS`
on the launcher host. A local job-specific grant can open an exact service
address, protocol and port within those added ranges. Host, metadata and
installation infrastructure remain blocked to tools. Other routed private
networks still require the existing scope and tool-specific permissions. The
launcher requires a local Linux Engine on Windows or Linux, access to its
bridge inventory and a Runner image containing the matching firewall bootstrap.

Pass a service grant file using the launcher's `--network-grant FILE` option
before the Runner argument separator. The JSON object has a `job_id` string
and a `destinations` array. Each entry contains a literal IP `address`, a
`protocol` of `tcp` or `udp`, and an integer `port`. A grant selects only its
named pending job for that invocation. An invalid grant stops the invocation
before the queue is read.

For a target on a separate local internal Docker bridge, pair the grant with
`--target-network NAME`. Label that bridge `com.vardrsec.target-project` with
the Full Compose project name and `com.vardrsec.target-network=isolated`. The
launcher pins its network ID and protects every address on that bridge by
default; the job grant opens only its listed endpoints. The installation
bridges remain inaccessible to target tools.

Do not rely on controlled execution across host suspend/resume: that behavior is
not verified. A server-side stop cannot be assumed to reach a disconnected
worker immediately. Preserve uncertain execution records and use the supported
reconciliation procedure; never replay or refund unknown work automatically.
Stop separately enabled workers before stopping their control-plane services.

Host STOP reporting trusts the operator's host. A false exit report from a
compromised trusted host can release accounting prematurely. Reporting credentials
are not execution credentials and must remain outside the worker.

## Platforms and networking

Windows 11 with Docker Desktop and Ubuntu 24.04 amd64 are tested for the
source-built Full and Mapless Compose paths. See the [platform matrix](platforms.md)
for configuration and test coverage. Integrated macOS and arm64 installation
coverage is not established. The installer does not provision operating-system
prerequisites. Split DNS, VPN routes, reconnect behavior and native fallback must
be verified for the actual environment. Do
not add a Docker socket, privileged container or disabled TLS verification as a
workaround.

Standalone controlled Recon is limited to its documented finite DNS-A and
original-host HTTPS/443 GET-root profile. This is not support for every scanner
pipeline. Automatic history import or synchronization between Full and Mapless
is not provided; preserve and export the original installation's records.

## Evidence and distribution

Retain partial results and original journals. Hashes establish correlation and
integrity checks, not independent authenticity or detection accuracy. AI-generated
suggestions cannot approve their own execution or replace human policy review.

Evaluate the actual built images before deployment; successful evidence collection
does not establish a clean vulnerability scan. Image reports apply to the exact
image identities and checks recorded. Building the sources or collecting
component notices alone does not establish complete transitive source delivery,
license compliance or independent research validation. See the
[source-notice guide](source-notices.md) for the delivered material and its scope.
