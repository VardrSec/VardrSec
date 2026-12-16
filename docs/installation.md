# Full installation and first assessment

This is the canonical **Full** source-built installation path: Map, Runner, Gate,
PostgreSQL and a local HTTPS proxy. For the CLI-only alternative, follow the
[Mapless walkthrough](mapless.md) instead. Do not run both installers in the same
checkout. Neither mode is a published Community release.

Install Full once. The local queue and the optional worker for signed Gate assessments share the same VardrMap Jobs page. The worker uses a separate execution credential and requires approval for each job.

The database source build uses a disposable QEMU/TCG guest inside the Docker
build stage to run the unchanged Debian Kerberos tests under ordinary guest
kernel policy. No host VM configuration, devices or security-policy changes are
needed. Allow 4 GiB for the guest plus memory for Docker and the other build
stages. The first uncached database build can take tens of minutes. The
offline Kerberos build uses four virtual CPUs when it can verify that Docker
has at least eight available, and two otherwise. For the two-CPU guest, Docker
first compiles Kerberos objects on the same machine. The guest can reuse matching
objects, compile any misses, and run the full Debian tests. The standard Full installer builds PostgreSQL
first, then builds the four application images. See the
[database build recipe](../db/Dockerfile).

## 1. Check prerequisites and clone

Windows 11 with Docker Desktop and Ubuntu 24.04 amd64 are tested Full deployment
platforms. Both run Linux/amd64 containers; on Windows use Docker Desktop's WSL2
backend with Linux containers selected. See [platforms](platforms.md) for test
coverage and other environments, and read the [support limits](limitations.md).

Install Git, Python 3.10+ and Docker with Compose 2.17+ first. Docker must be
running and accessible to your account. Use a private local directory outside
shared/synchronized folders. The installer does not install system packages,
change Docker access, host routes or firewall/VPN settings. Docker administrators
can read container environments and persistent volumes.

Check your Python version (`py -3 --version` on Windows or `python3 --version`
on Ubuntu), `git --version`, `docker info` and `docker compose version`.
The separately enabled [managed-worker path](local-managed-setup.md) has additional
Docker/Compose requirements; check those prerequisites before enabling it.

```sh
git clone https://github.com/VardrSec/VardrSec.git vardrsec-full
cd vardrsec-full
```

For coexisting installations choose a distinct `COMPOSE_PROJECT_NAME` before
installation, plus non-overlapping ports/networks as described under
[configuration reference](#configuration-reference). Do not reuse retained state
with fresh credentials.

## 2. Install Full

Windows PowerShell:

```powershell
.\install.ps1 --full
```

After a successful installation, the installer displays the primary command
help automatically. Certificate trust, first account setup or installation contact
may still be pending. Follow the remaining setup instructions or resume with
`vardrsec finish-setup`. Type
`vardrsec --help` to see the distribution's installation,
management and maintenance commands again. For additional setup,
component access and recovery commands, use `vardrsec advanced --help`.
These commands retain their direct syntax (for example, `vardrsec export-ca`).
The registered commands `vardrsec` and `vardrrunner` work from any directory and
in new shells once registered. `vardrrunner --help` displays the pinned Runner's
own help; `vardrrunner jobs run` takes the same guarded Full queue path as
`vardrsec runner '--' jobs run`. A bare `vardrrunner` opens Runner's own console
when a terminal is attached; start Full queue jobs from the host shell instead, since
the console has no host egress bootstrap. For reviewed host files, credential
environment references and explicit network grants, use `vardrrunner --host --help`
to discover the distribution options. Put those options before `--` and Runner
arguments (including optional `--env NAME` references) after it. For example,
`vardrrunner --host '--' --help` reaches Runner's own help in PowerShell.
The existing `vardrsec runner` wrapper examples below remain valid; replace
`vardrsec runner` with `vardrrunner --host` after registration. Do not pass secret
values in command arguments. Quote the separator as `'--'` in Windows PowerShell.
Registration refuses existing independent commands rather than overwriting them.
Do not update the bundled Runner independently of the distribution.
For an existing checkout, pull the update and run `.\install.ps1 --register-command`
once from its folder. This also selects which checkout to use if you have several.

Ubuntu:

```sh
./install.sh --full
```

The Linux installer registers both commands in the current user's
`~/.local/bin` after a successful installation. If that directory is not on PATH,
follow the printed instruction to add it for the current shell. No shell profile
is edited and no `sudo` is needed for command registration. For an existing or
restored checkout, run `./install.sh --register-command` from its folder; this
explicitly switches both commands together without reinstalling. An independent
command on PATH or an occupied registration path is preserved and must be
resolved before registration succeeds.

Both launchers call the same Python installer. The direct equivalents are
`py -3 vardrsec.py install --full` and `python3 vardrsec.py install --full`.
Installation configures fresh secrets, prepares exact component sources, builds
and freezes images, prepares the database role, starts core services and exports
the public CA. It never starts a scan or managed worker. A plain
`docker compose up -d --build` is not a fresh-install substitute.

If interrupted before installation state exists, fix the cause and retry the
same installer. It preserves existing configuration and source checkouts. Once
state volumes exist, installation refuses: use the failed step or `start` rather
than deleting state. If services started before CA export failed, run
`python3 vardrsec.py export-ca` and continue below. In PowerShell you can run
`py -3 .\vardrsec.py export-ca` even if setup stopped before command registration.
See [installation safeguards](#installation-safeguards) for the exact boundaries.

<a id="reuse-a-qualified-postgresql-image"></a>

### Reuse a verified PostgreSQL image

When `versions.json` pins a database registry manifest and its scanned
configuration, `./install.sh --full` on a supported Ubuntu/amd64 host downloads
that exact image before creating credentials or fetching the application sources.
It reuses a matching local copy and checks the platform, image identity and
database recipe. A failed
download or verification stops the install and can be retried. The current
manifest has no published database pin and builds from source.

On Ubuntu/amd64 you can pay the database build cost once for several fresh Full
installations. From a clean checkout, prepare the image on your Docker host. The
command runs the database recipe, checks the installed packages and source, runs
a PostgreSQL read/write smoke test, then records the image ID in a receipt. Keep
the receipt and its evidence in a directory only your account can write.

```sh
install -d -m 700 "$HOME/.local/share/vardrsec/database"
receipt="$HOME/.local/share/vardrsec/database/receipt.json"
python3 database_image.py prepare --receipt "$receipt"
VARDRSEC_DATABASE_RECEIPT="$receipt" ./install.sh --full
```

On subsequent fresh installations using the same Docker engine, run just the
last command with the absolute path to that receipt. The installer checks the
database and verifier revisions, selects the exact local image and builds the
other four services. It runs the pinned frontend's tests before native package
compilation to avoid CPU contention. A changed database recipe or verifier
requires preparing a new receipt at a different path. Keep existing receipts for the installations
that use them. Each install still creates its own credentials and data volumes.

For another host you control, save the verified image by its receipt's `image_id`
using `docker image save` and transfer the archive and receipt over a trusted
private channel. Use `docker image load` on the receiving host before running
the installer. Both engines must resolve the same immutable image ID. The
receipt records the image verification results and must come from a builder
you trust.
A published database image must also satisfy the image security policy and
applicable notice and corresponding-source obligations.
See the [image evidence policy](image-evidence.md) and [source-notice guide](source-notices.md).

## 3. Trust the local CA and create an account

An interactive Full install can offer **Finish setup**. It compares the exported
public CA with the running proxy and verifies that the local HTTPS sign-in page
presents a certificate issued by that CA. Review the trust scope shown before
approving enrollment. You can skip this step and return later.

Once the CA is trusted, create the first account or choose to use an existing
one. Enter and confirm a 15–128-character passphrase privately in the terminal.
If the passphrase is invalid or the entries differ, setup asks again.
Finish setup prints the sign-in URL and opens it in a desktop browser when available.
See the [platform instructions](#explicit-certificate-trust) for availability and
the command to resume from the installed folder with services running.

### Manual setup

For unattended installs, or if you prefer to finish manually, compare the
fingerprint printed by `export-ca` against your local certificate and follow
the [trust instructions for your platform](#explicit-certificate-trust).
If you need a first account, run the command for your platform:

```powershell
# Windows
vardrsec bootstrap --username operator
```

```sh
# Ubuntu
python3 vardrsec.py bootstrap --username operator
```

Enter a passphrase privately, restart your browser and sign in at the HTTPS address
printed by the installer. Firefox or another browser with a separate trust store
may need the same public CA imported explicitly.

## 4. Organize your first engagement

You can organize a program's scope in the dashboard as soon as you sign in.
These steps save records in Map. Execution requires separate authorization.

1. Under **Create your first engagement**, enter the HackerOne program name,
   change **Engagement type** from **Pentest** to **Bug Bounty**, and select
   **Create Engagement**. You can also record the program URL in **Engagement URL**.
2. **Scope** opens after you create the first Bug Bounty engagement. Under
   **Import from a scope CSV**, paste the contents of
   the program's HackerOne scope CSV into **Scope CSV** and select **Preview**.
3. Review the in-scope, out-of-scope, duplicate and skipped counts. Select
   **Import** to save the new items. If you have no CSV, use **Add In-Scope Asset**
   or **Add Out-of-Scope Asset** to record assets individually.

<a id="5-connect-runner-and-perform-the-first-assessment"></a>

## 5. Verify installation contact and prepare for the first assessment

Fresh Full setup establishes installation contact, prepares bundled Runner state,
and verifies its first report in Map using the same owner sign-in. In Settings,
**Platform and Runner Status** shows the report as recent for five minutes.
Setup leaves the Runner stopped and keeps job execution separately authorized.
If setup was interrupted or the installation previously completed contact enrollment
only, rerun `vardrsec finish-setup` and sign in once as the same owner. Existing
verified Runner state is reused. See
[bootstrap and diagnostics](#bootstrap-and-diagnostics) to check the connection, then follow the
[first-assessment walkthrough](#first-assessment-walkthrough) for the explicit
manual Gate workflow. Queueing alone does not execute work.

For controlled managed execution, finish Full setup first, then follow
[local managed setup](local-managed-setup.md). It is a separate opt-in Gate-only
workflow with signed job approvals and local credential grants, not a prerequisite
for the manual walkthrough or permission to run arbitrary queued scanners.

For day-to-day use, `start` reuses core state and `stop` retains volumes. Stop and
reconcile a separately enabled worker **before** stopping core services. Use
[recovery](recovery.md) and [controlled updates](updates.md) for retained installs,
not a fresh installer or `down --volumes`.

## Configuration reference

The rest of this guide documents configuration, trust, diagnostics and safety
boundaries for that same installation. In PowerShell, replace
`python3 vardrsec.py` in the examples with `vardrsec`. When an example contains
a standalone `--` separator, type `'--'` with the quotes so PowerShell passes it through.

Configuration creates random database/signing secrets and refuses to overwrite
`.env`. Protect it with user-only permissions/ACLs. Never commit it or print
`docker compose config` output in shared logs. Source preparation and image
builds check the selected managed checkouts against the manifest pins. A
changed checkout, including untracked or Git-ignored files, stops the build.
Preserve the affected checkout and prepare a fresh source directory. Advanced
builds can select external source contexts.

For separate Full installations, choose a distinct `COMPOSE_PROJECT_NAME` before
`install` or `configure` (`export COMPOSE_PROJECT_NAME=assessment-local` on Linux,
`$env:COMPOSE_PROJECT_NAME='assessment-local'` in PowerShell). New configuration
retains this explicit name across shells and assigns installation-specific build
tags for all five images. Existing configuration keeps its previous tags. Keep
the checkout and `.env` together; changing the project name selects different
volumes rather than moving data. Separate Full installations also need distinct
HTTPS ports and non-overlapping application networks as described below.

The one-command Full installer freezes all five built image IDs before starting
the database. It retains the project and selects distinct unused database/Runner
bridges. It keeps the shipped application subnet when free; if that default
overlaps retained Docker networks, it selects an unused subnet from the existing
recovery range. Explicit application subnet/range/proxy settings are preserved
and must be non-overlapping. Existing Docker resources are never deleted to make
room. These checks concern Docker subnets; they do not verify host/VPN routes.
An interruption before the first state volume can reuse the validated frozen
selection without rebuilding. Once state exists, use the failed step or `start`
as described above. A frozen installation's `build` refuses; use a separate build
workspace and the controlled updater for image changes.

For an existing installation, skip `configure`; it preserves and refuses to
replace `.env`. An installation made before the least-privilege database role needs the
one-time upgrade in [database-roles.md](database-roles.md) (back up first, then
`database-role --backup DIR`) before `start`. Lost credentials require the documented recovery process, not
fresh signing/database secrets. If the first source download is interrupted,
rerun `sources`: an empty initial Git repository can resume. A checked-out revision
or user files are never reset to force a retry. Preserve differing checkouts.
Build replacement images in a separate source workspace, then use the
[controlled updater](updates.md) from the retained installation. Do not start a
newly configured workspace against retained volumes with different credentials.

The proxy binds to `127.0.0.1` on `HTTPS_PORT` (default `8443`). Open the UI at
the HTTPS address printed by the installer. The API uses that address with `/backend`
appended. Backend/database ports are not published. The
isolated database bridge explicitly uses plaintext PostgreSQL; browser and Runner
traffic validates HTTPS. This is a single-host deployment boundary, not encrypted
cross-host database transport. Application-network subnet 172.30.248.0/24 reserves
172.30.248.2 for the proxy; if this overlaps a host/VPN network, change
APPLICATION_SUBNET, APPLICATION_IP_RANGE and PROXY_IP in `.env` before first startup. If HTTPS_PORT changes,
rebuild the frontend. Bindings remain loopback-only.

### Ordinary run request review

In Full Jobs, **Request run** records the selected pending request. If the
installation's desktop reader is current, **Review run request on installation**
opens a private terminal for the exact request, engagement, and installation.
Sign in as the installation owner and supply an existing Runner-scoped API key
at the hidden prompt. Runner shows the targets and asks for its usual local
confirmation. Opening, declining, or closing the prompt creates no approvals,
claims, or runs. Runner checks that the request is still current after
confirmation and Map checks it again when claiming. This route uses the default
Full network restrictions.

### Optional local Jobs status

Full installations can set `VARDRMAP_LOCAL_JOB_STATUS=1` in their checkout's
`.env` and run `vardrsec start` to apply it. The setting defaults to off. It lets
the owner read the registered approval status of a pending job through the
verified installation helper. The link appears only for a currently verified
installation. The copied job ID remains available. This setting grants no
execution or approval authority.

## Explicit certificate trust

The local HTTPS proxy (Caddy) generates an installation-specific CA in its
persistent proxy-data volume and renews leaf certificates. Newly generated roots
use the name **VardrSec Local Root CA**, with a VardrSec Local Intermediate CA.
Existing stored roots retain their certificate identity, including the older
Caddy Local Authority name; the branding change does not rotate them. The name
alone is not proof of authenticity. Compose does not enroll the host browser's
trust store.
The documented checks do not cover every certificate lifecycle scenario; see
[support limits](limitations.md).
Only `trust/root.crt`, the public root, is exported; its private key stays in the
proxy volume, which must never be mounted in Runner. Verify the certificate and its
fingerprint against the local proxy before trusting it. Enroll only your own CA.
`export-ca` prints the public certificate's SHA256 fingerprint for comparison
with your certificate viewer or `openssl x509 -in trust/root.crt -noout -fingerprint -sha256`.

Choose the trust scope before importing. A root CA certificate grants no
administrator access, but Windows CurrentUser enrollment lets applications using
that store trust other certificates issued by this CA, beyond this one URL.
If you do not want that scope, stop before importing. An existing isolated
browser profile can use its own certificate store; per-client `--cacert` below
affects only that client invocation and does not configure a browser. Keep
certificate validation enabled in either case.

**Windows (current user).** After an interactive Full install, select **Yes** in
the Finish setup dialog only if you wish to trust the verified CA for your
Windows account. Setup explains why local HTTPS needs a CA, the trust scope,
and the upcoming Windows warning. Compare the SHA-1 thumbprint in that warning
with the one displayed by VardrSec (SHA-1 is the Windows identifier, not the
integrity check; setup also displays the SHA-256 fingerprint). Approve the
native prompt only if they match. The default is **No**; you may decline and
configure trust later. The installer prints the enrolled certificate's
thumbprint for removal. With services running,
you can return to these prompts from the installed folder:

```powershell
vardrsec finish-setup
```

For manual enrollment in PowerShell:

```powershell
$cert = Import-Certificate -FilePath .\trust\root.crt -CertStoreLocation Cert:\CurrentUser\Root
$cert.Thumbprint  # record this for removal
```

Complete the Windows consent prompt. For unattended administrative provisioning,
an explicitly elevated PowerShell can use `Cert:\LocalMachine\Root` instead;
that trusts the CA machine-wide and requires removal from the same store. The
unattended machine-wide path does not verify the interactive CurrentUser
consent path.

macOS (explicit privileged trust enrollment):

```sh
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain trust/root.crt
```

**Ubuntu 24.04 (system trust).** An interactive Full install shows the public CA's
SHA-256 fingerprint. Choose **Yes** to add this CA for all users and applications
that use the system CA store. The default is **No**. Ubuntu may ask for your
`sudo` password. Finish setup prints the local CA filename for removal and the
sign-in URL. On a headless host, open the URL in your configured browser.
To resume from the installed folder with services running:

```sh
python3 vardrsec.py finish-setup
```

For manual Debian or Ubuntu enrollment:

```sh
sudo install -m 0644 trust/root.crt /usr/local/share/ca-certificates/vardrsec-local.crt
sudo update-ca-certificates
```

Restart the browser. Browser-specific stores (including some Firefox/Linux setups)
may require importing that same public CA through their certificate settings. Stop
if the ordinary URL shows a certificate warning; do not bypass it. To verify API
readiness, append `/backend/ready` to the installer's HTTPS address. With the default
port, run `curl --cacert trust/root.crt https://localhost:8443/backend/ready`. Windows curl
using Schannel may additionally reject a local CA without revocation metadata;
use the CA-validating Runner check after enrollment rather than disabling checks.

If Firefox keeps a separate store, use Settings → Privacy & Security →
Certificates → View Certificates → Authorities → Import, select `trust/root.crt`
and trust this CA to identify websites after verifying its fingerprint. Other
browser profiles must enroll that same public certificate through their own CA
settings. A new browser process must open the ordinary URL without a warning.

Trust enrollment applies to the certificate store changed. Verify the ordinary
URL in each browser profile you use. Successful certificate enrollment does
not establish complete application compatibility; see the
[distribution platform coverage](platforms.md).

Remove trust when retiring the installation: Windows `Remove-Item` on the exact
recorded `Cert:\CurrentUser\Root\THUMBPRINT` (or `LocalMachine` when enrolled there);
macOS `sudo security delete-certificate -Z THUMBPRINT /Library/Keychains/System.keychain`
with the exact recorded fingerprint. This removes the certificate. The `-t` option
also requests trust-settings removal, but can hang in non-interactive hosted macOS
sessions; complete and verify that cleanup interactively with Keychain Access.
Verify browser rejection after certificate deletion and inspect any residual
trust settings separately. On Linux remove the exact public CA
source you enrolled. Finish setup uses a `vardrsec-<sha256>.crt` filename in
`/usr/local/share/ca-certificates/`; the manual example above uses
`/usr/local/share/ca-certificates/vardrsec-local.crt`. Then run
`sudo update-ca-certificates --fresh`. Remove browser-specific imports separately.
Do not delete a CA still used by another retained installation.

## Bootstrap and diagnostics

In a fresh Full installation, consent to the verified certificate and create your
local account. Setup uses that sign-in once, saves an installation-specific
contact credential in your host keyring, and registers its SHA-256 verifier with
Map. After Map confirms the key ID, owner and binding over verified HTTPS, setup
opens the browser. In Settings, **Connect Runner** shows the last confirmed
installation contact. **Platform and Runner Status** shows reports from a
configured Runner and may say **Unknown** until the first report. With the
automatically enrolled contact credential, a heartbeat refreshes the
installation contact only. A Full source installation enables dashboard dispatch by
default: an eligible single job queued by the signed-in local owner carries a
one-use grant that the per-user host dispatcher redeems through the guarded
Runner launcher. A pipeline submitted by that owner authorizes its selected
stages in the same action; dependent stages resolve current in-scope targets
as their predecessors complete. No second Runner login or terminal launch is
needed. The contact credential does not gain general execution authority. Set both
`VARDRMAP_DASHBOARD_RUN_AUTHORITY=0` and `VARDRMAP_AUTO_DISPATCH=0` in the
installation's `.env` before setup to opt out. Existing installations need the
updated API image and Compose configuration. A controlled update registers the
dispatcher when the protected installation contact is active; starting Full
also repairs a missing registration. No second account sign-in is needed for
that registration. Changing a source file alone does not update the service.
The Run action authorizes only the selected work. Resume interrupted setup with
`vardrsec finish-setup` and sign in as the same owner.

In **Settings → Connect Runner**, select your installation. Choose **Rotate contact
credential** or **Reconnect installation**, then **Continue on installation host**.
Allow the browser to open the VardrSec helper on that computer, sign in as the
local Map owner and confirm the installation. Refresh Settings to see activation
and cleanup. If interrupted, reopen the pending request. During rotation, the old credential continues to work while the host tests the
replacement against Map over HTTPS. Map retires the old credential when the
helper then confirms local activation.

**Revoke installation contact** works while the host is offline. Once it returns,
choose **Remove revoked credential from host** to clear its keyring, or reconnect
to replace the revoked credential. These actions retain the installation identity. If a managed worker is already
enrolled, Settings can still manage this contact credential independently.
If the host link is unavailable, `vardrsec start` or `vardrsec finish-setup` registers
the link for the desktop user. For manual recovery of a revoked credential, use
`vardrsec finish-setup --reconnect`. If a restored host lost its key and Map still
shows it active, revoke that exact key first. If manual reconnection is interrupted,
ordinary finish-setup can verify a replacement Map already registered. If the
predecessor is still revoked, run `vardrsec finish-setup --reconnect` and sign
in again to authorize a fresh replacement. `vardrsec status` shows local contact
configuration or an unfinished change. Use `vardrsec doctor` to verify current
access. When Map recognizes the saved credential and binding as revoked,
doctor reports revocation. Refresh Settings for the owner's current view.

For advanced manual Runner access or recovery, sign in and open Settings →
Connect Runner → Generate Runner Key. Then use the existing recovery commands:

```text
vardrsec connect
vardrsec doctor
```

Paste the Runner key at the hidden prompt. Do not paste it into the command line.
`connect` discovers the selected project, frozen toolkit, backend port and public
CA. It compares the exported CA with the actual proxy, verifies local HTTPS and
Runner-only authentication, and sends one contact report using the existing
Runner identity. Only then does it save the connection in your host credential
store. A stopped worker is not started and no assessment runs.

The connection persists when you close PowerShell or open a new terminal.
`vardrsec doctor` uses it automatically; resolve any remaining reported setup
before assessments, then continue in Map. Explicit connected component commands,
including `vardrrunner heartbeat`, `vardrrunner doctor` and guarded `jobs run`,
also use the saved connection. Help and the bare Runner console retain their
existing behavior; the console does not retrieve a saved Map key. Invoke
authenticated commands from the host shell. Mapless does not use any of these
connection or account steps.

If commands have not been registered, use `python vardrsec.py connect` in
PowerShell or `python3 vardrsec.py connect` on Ubuntu from this checkout; the
same substitution applies to `doctor`, `disconnect` and `connect --replace`.

### Saved connection and key rotation

Windows uses **Credential Manager for the current Windows user on this computer**.
Ubuntu uses **Secret Service through `/usr/bin/secret-tool`**, supplied by
`libsecret-tools`, with an existing unlocked desktop keyring. A locked or missing
provider leaves connection setup incomplete; no plaintext file fallback is used.
Headless installations without Secret Service can use the explicit session-only
automation route below. Provider prerequisites are checked before asking for a key.

Saved credentials remain bound to the host account and installation. A successful
provider check does not verify every desktop keyring, terminal or headless setup;
see [support limits](limitations.md#platforms-and-networking).

The checkout contains only `.runner-connection.json`, a nonsecret reference bound
to the exact checkout path, Compose project, backend and CA fingerprint. It is
not a portable credential. Another checkout, a changed endpoint/CA, or a restored
installation requires verification and reconnection. Never copy that reference
as a migration mechanism. A failed connection does not replace a working saved
key. Running `connect` again verifies an existing connection without prompting
for a replacement.

To rotate a key, generate a new Runner key in Map and run:

```text
vardrsec connect --replace
vardrsec doctor
```

Keep the old API key active until the new connection works, then revoke the old
key under Map Settings → Active Keys. The replacement is verified and read back
from protected storage before the local reference changes. Failed verification
or saving preserves the previous connection. Revoking a key causes the next
authentication check to report setup incomplete; a service/TLS outage is reported
separately as an unverified connection.

To remove this computer's saved connection:

```text
vardrsec disconnect
```

Disconnect works while Map/Docker are stopped, provided the owning user's
credential store is available. It removes the exact local credential and its
reference. It does not revoke the Map key, delete Runner identity/evidence, clear
an independently supplied environment key, or modify managed-worker enrollment.
Uninstall performs the same exact cleanup before deleting installation data.
Backups exclude both this host credential and its local reference; run `connect`
after a restore. Legacy keys explicitly stored in Runner state remain subject to
the existing sensitive-backup rules.

The key is not placed in Docker's configured environment, command arguments,
Compose files or Runner config. Diagnostics use a bounded stdin packet; terminal
commands use a private FIFO in container memory so prompts and stdin remain
available. The FIFO is removed before Runner starts. The key exists in the
authorized Runner process environment; same-user malware and privileged host or
Docker administrators remain outside this protection boundary. This is not a
claim that credentials are hidden from the machine's administrator.

Managed-worker enrollment keeps its separate existing custody contract. Ordinary
`connect` refuses that enrollment rather than replacing its credentials. Before
opting into [managed setup](local-managed-setup.md), disconnect the ordinary host
connection and follow the managed enrollment procedure. Connection alone does
not enable UI execution or authorize any job.

### Explicit session-only automation

The existing environment route remains available for automation and hosts without
a supported secure provider. It lasts only for the current shell and does not
create a persistent connection. Use it without a saved host connection; conflicting
credentials are refused instead of silently overriding the saved key. Do not put
the key in command arguments, `.env`, an image or shared terminal logs.

Alternatively, in a private terminal, generate a secure password instead of typing
one: `python3 vardrsec.py bootstrap --username operator --generate-password`.
Store the displayed password securely; it is shown once. Do not record terminal
output containing it in shared logs. The default bootstrap remains interactive.

In Windows PowerShell, read the Runner key privately and send a one-shot report:

```powershell
$key = Read-Host 'Runner API key' -AsSecureString
$env:VARDRMAP_API_KEY = [System.Net.NetworkCredential]::new('', $key).Password
.\runner.ps1 heartbeat
vardrsec doctor
```

This keeps the key out of command history, but it is still present in the process
environment while needed. Clear it with `Remove-Item Env:VARDRMAP_API_KEY` when
finished. Target credential references for the manual assessment can be supplied
using the same private prompt pattern; never put their values in command arguments.

On Ubuntu/Bash, provide the Runner key without putting it in shell history or
command arguments, then invoke the existing diagnostics and one-shot report:

```bash
read -rsp 'Runner API key: ' VARDRMAP_API_KEY
export VARDRMAP_API_KEY
echo
python3 vardrsec.py runner -- heartbeat
python3 vardrsec.py doctor
```

The distribution doctor writes the [distribution health report](#installation-health-and-readiness)
as JSON. It verifies the installed prerequisites and Runner-only authentication;
the explicit heartbeat prepares first-use Runner state and sends the normal
Runner contact report to Map. A fresh Full installation without retained Runner
state remains setup incomplete until `connect` or that explicit component setup has occurred.
The distribution diagnostic does not create a state volume to hide that prerequisite. Follow any
reported remediation before testing. Sign in at the installer's HTTPS address
and confirm Settings shows API/database readiness and recent Runner contact.
Neither command scans images for vulnerabilities or starts assessments.
`unset VARDRMAP_API_KEY` when the shell no longer needs the key. This environment
setup applies to the current shell; it does not enroll a persistent connection.

Settings displays API/database readiness and Runner reports with observation times.
Use an explicit Runner heartbeat to report contact/tool versions; the status view
does not run a worker or invoke diagnostics. Reports expire after five minutes,
fetched observations after one minute, and failed/unsupported checks remain
unreachable or unknown. A recent heartbeat confirms contact; it does not test
every tool or target route.

Runner is excluded from ordinary startup. The tool-enabled image includes Gate,
libpcap (for naabu, the port-discovery tool; Nmap is not packaged) and Runner's checksum-verified managed tools. Managed tools live in
read-only image storage, separate from persistent Runner state. Native/keychain
operation remains available. Raw-packet scans, headless-browser tooling, operator
wordlists and template provisioning are outside this baseline.
Nuclei is available through the [optional native Runner path](../README.md#optional-nuclei).
Ordinary Full queue processing requires the distribution launcher. Its fixed firewall
bootstrap temporarily receives the capabilities needed to install the packet filter
and drop privileges. Runner and its tools then operate without Linux capabilities.
A selected image lacking the bootstrap cannot start the queue. Diagnose the intended
tools and host/VPN target reachability before explicitly invoking `jobs run`.
Host VPN routes, split DNS and reconnect behavior require verification in the
actual host and network configuration.
See [networking and VPN guidance](networking.md) for choosing native or container Runner.

`python3 vardrsec.py stop` stops services and retains all volumes. `start` reuses
them. Never use `down --volumes` on a retained installation. Core start/stop commands do not start scans; explicit execution commands do.

## Installation health and readiness

Use the distribution commands to distinguish an installation problem from
unfinished setup or an observation that has not been made:

```sh
vardrsec status
vardrsec status --details
vardrsec doctor
vardrsec version
```

`status` shows a concise human-readable result. `--details` includes every check
and its explanation; `--json` returns the distribution report. It inspects the
recorded mode and project, frozen local images, canonical service containers,
retained Runner state and current configuration. For Full, it verifies local
HTTPS and public API/database/migration readiness, checks host CA enrollment,
and queries whether the first account exists using a read-only transaction.
It does not start containers, run a worker, repair files, create accounts,
enroll certificates or check external release services.

`doctor` prints a short summary. Use --details for all checks or --json for automation. In addition
to the installation observations, it runs a fixed, temporary diagnostic in the
already selected Runner image with image pulling disabled. That process uses UID
10001, a read-only root filesystem and read-only access to existing Runner state,
with all capabilities dropped and no new privileges. It checks bundled tool
files and their receipts, state access and the diagnostic process's containment
prerequisites. It creates no workspace or journal, invokes no assessment tool,
and does not repair or migrate retained state. In Full, `doctor` verifies the
automatically enrolled installation contact with a read-only request. The
contact's last-used timestamp changes when the host sends a contact report, such
as during successful `vardrsec finish-setup`. If `doctor` checks a manual Runner
connection, Map records normal use of that Runner key. The diagnostic report omits
key values.

Each invocation collects its own observations. `status` deliberately leaves
unperformed toolkit and authentication checks **UNKNOWN**, even after an earlier
successful `doctor`. Use `doctor` when you need a current result for those
prerequisites. A green prerequisite check does not establish target connectivity,
successful tool execution or permission to run a particular assessment; those
remain part of the reviewed execution workflow.

### Interpreting the result

The report's `healthy` field covers required **installation** checks. Its `ready`
field covers **all required diagnostic prerequisites**, including configuration,
connection and toolkit observations. Full can be healthy while certificate trust,
the first account or installation contact still needs setup. A successful contact
check confirms communication with Map using the installation's credential.
Execution readiness requires separate checks for the chosen workflow and valid
authorization for the work.

| Check state | Meaning |
|---|---|
| `ok` | This check has a current successful observation. |
| `warn` | A condition needs attention but does not by itself block readiness. |
| `fail` | An observed requirement failed, such as a missing frozen image or stopped Full service. |
| `needs_setup` | An applicable setup prerequisite is incomplete, such as first account, host CA enrollment or installation contact. |
| `unknown` | Required evidence is missing, unavailable, stale or unsupported; it is not treated as success. |
| `not_applicable` | The check is not required for this mode or current state. |

Local HTTPS validation and host trust enrollment are separate checks. A valid
certificate issued by the installation's matching CA does not prove that the
host trusts it. The observer checks the supported Windows or Linux root store;
an unavailable or unsupported store remains unknown. Browser-specific stores,
including a separate Firefox store, are not inspected. Use `vardrsec finish-setup`
to review explicit trust enrollment; health commands never grant that consent.

For Mapless, an idle stopped Runner is expected. Map authentication, account
creation, PostgreSQL and CA enrollment are not applicable. A workspace or journal
that has not yet been initialized is also normal: the first explicit Runner
workflow creates it. Existing state must still be accessible and compatible.

### JSON and exit-code contract

`vardrsec doctor --json` and `vardrsec status --json` return distribution **schema 1**.
The report identifies `component: "vardrsec"` and `profile: "distribution"` and
includes `mode`, `project`, `healthy`, `ready`, `status`, observation timestamps,
`summary`, `checks` and `versions`. Each check includes its name, category,
status, `required` flag, observation time, detail and remediation. The current
freshness window is recorded as `fresh_for_seconds: 120`; old observations are
not promoted to current success. No report is cached between commands.

| Overall `status` | Exit code | Meaning |
|---|---|---|
| `ready` | `0` | Every applicable required prerequisite was observed without a failure, missing setup or unknown result. |
| `failed` | `1` | At least one required check failed. |
| `setup_incomplete` | `2` | No required check failed, but setup remains incomplete. |
| `unknown` | `3` | No required check failed or needs setup, but a required observation is unknown. |

These exit codes apply to `status` and `doctor`; parser usage errors also use
exit code `2`. Inspect the JSON `status` when distinguishing a readiness result
from an invocation error. An informational check with `required: false`, such as
offline update availability or unavailable source attestation, can remain unknown
without preventing operational readiness. Operational readiness does not establish
image provenance or absence of vulnerabilities.

The default `doctor` output is still JSON, but its payload now describes the
distribution. Automation that requires the original Runner diagnostic fields
should invoke Runner explicitly:

```sh
# Full component diagnostics
vardrrunner doctor --platform --offline --json

# Mapless component diagnostics
vardrrunner doctor --standalone --offline --json
```

Those commands retain Runner's component contract and may initialize its normal
local diagnostic state. They are distinct from the distribution's read-only
state inspection. The original `vardrsec runner -- doctor ...` forwarding form
also remains available.

### Installed versions and compatible updates

`vardrsec version` reports the distribution's `VERSION`, local checkout revision
and tracked-file state, required component source commits, selected frozen image
IDs and image IDs actually observed on the local Docker Engine. `--json` exposes
these identities separately, together with metadata status. Older restored
installations without `VERSION` or Git metadata report those fields as unknown.

A completed update can replace the required component commits with the adopted
candidate's declaration only when its record matches this installation and frozen
image set. The original checkout manifest pins remain visible separately. The
declaration is not a source attestation: the installed source commit stays unknown
where there is no supported provenance observation. Missing or mismatching local
images, malformed metadata and unavailable observations remain distinguishable.

Compatible update availability is **UNKNOWN** offline. These commands neither
query the latest individual component releases nor treat them as compatible
distribution candidates. Use the existing [controlled update procedure](updates.md),
including backup, rehearsal and adoption, for a reviewed replacement set.

## Uninstall VardrSec

In PowerShell, open a folder outside the installation and run:

```powershell
vardrsec uninstall -y
```

On Ubuntu the registered `vardrsec uninstall -y` works from outside the checkout
as well. If commands are not registered (or on macOS), use
`python3 /path/to/vardrsec/vardrsec.py uninstall -y`. The same command works for
Full and Mapless. Linux command cleanup removes only this checkout's recognized
registration; it preserves other commands and does not edit shell profiles.
If the Linux command directory cannot be inspected safely, uninstall reports
that it was kept and continues removing the selected installation.

Uninstall permanently deletes the selected VardrSec installation, including
VardrMap accounts and engagements, Docker resources and installation images,
installation-local state, and the command registered to that checkout.
The command also removes the Git checkout when it can verify that it is a
clean clone with no unpublished commits or local files outside the removal plan.

Run `vardrsec uninstall --dry-run` to see the list before deleting anything.
Omit `-y` to review the same list and confirm it interactively.

Native tools and sibling repositories can be shared by independent projects
and are **preserved by default**. For deliberate legacy/development cleanup,
preview the optional additional scopes separately:

```powershell
vardrsec uninstall --include-native --include-component-checkouts --dry-run
```

- `--include-native` additionally selects verified pipx environments for
  VardrRunner, VardrGate and VardrMap (including suffixes and injections),
  verified orphaned Windows pipx launchers, recognized standalone Windows
  Gate files, and the current user's shared `~/.vardrmap` profile. This
  can delete native assessment history, documents and tools used by other
  installations. Back up anything needed before opting in.
- `--include-component-checkouts` additionally selects verified clean
  sibling VardrMap, VardrRunner and VardrGate clones. Clones with unpublished
  commits, uncommitted files or linked worktrees are retained. A clean clone
  may still be an independent project: only use this option when you intend
  to remove it.

Use either flag alone or both together. Rerun the same selected command
without `--dry-run` to review and confirm. Neither flag searches arbitrary
directories or removes other Compose projects.

To remove an older installation, run the command from a checkout containing the
uninstaller and add `--installation "PATH-TO-THE-OLD-INSTALLATION"`.
Use the same local Docker engine you used to install. If uninstall stops midway,
correct the reported problem and rerun the command from the same installation.

Full uninstall preserves host CA trust by default. Original and restored
installations can share the same CA, so removing either installation must not
remove trust needed by the other. The selected installation's local certificate
export and proxy data are still removed. The preview and completion output
report that host trust was left unchanged, including the CA fingerprint when
available.

If you intend to remove trust for that CA from the host, first confirm that no
remaining installation needs it, then explicitly select certificate removal:

```powershell
vardrsec uninstall --remove-ca-trust --dry-run
vardrsec uninstall --remove-ca-trust
```

This removes only the verified CA before deleting the proxy data. On Windows,
the removal includes matching certificates in both the current-user and
local-machine Root stores; Windows may request confirmation or elevation.
Ubuntu system trust and macOS system keychain removal may require administrator
permission. Other installations sharing that CA can lose HTTPS trust.
`--yes`, `--include-native`, and `--ca-sha256` do not select CA trust removal.

If you previously removed the proxy and its volume, supply the SHA-256
fingerprint recorded at install with `--ca-sha256 FINGERPRINT` to verify the
remaining export. On Windows an export absent from both Windows Root stores
can be deleted automatically without changing the trust stores.
On retry, once the export and proxy CA are gone, the command
skips the trust step. For a frozen installation, Docker cleanup still requires
a matching project container, a verified project-volume CA matching the export,
or this checkout’s uninstall receipt from the same Docker engine.
Separately imported browser certificates require removal in
that browser’s settings. If the installation has already been removed, use
the host's certificate management tools and the recorded fingerprint to remove
any retained CA trust when it is no longer needed.

The preview reports separately installed component executables found on
`PATH` that are outside its selected removal scope. Use the explicit native
cleanup option for verified legacy tools, or remove independent tools through
their original installation method. Docker build cache, external backups and exports, and
credentials stored in the operating system's credential manager are managed
separately. Clone the distribution again to reinstall after checkout removal.

## First assessment walkthrough

Use only a target you own or are explicitly authorized to test. Steps 1–5 and 7
use the browser at the installer's HTTPS address. Step 6 switches to a private
terminal for explicit execution, then returns to the browser for review.

1. **Engagement.** Create an engagement. For a pentest or internal assessment,
   choose a client when creating it, or add one later in step 2.
2. **Client, window and authorization.** On the engagement's Overview, use
   *Client & testing window* to create or link the client and set the window, and
   *Written authorization* to record who authorized the work and what it permits.
   Map queue and claim enforce stop-work, recorded testing windows and target scope when scope rules exist. Legacy engagement and authorization status remains advisory. Controlled managed execution has additional signed authorization checks; see [managed setup](local-managed-setup.md).
3. **Scope.** Open Scope and add the target as an in-scope asset.
4. **Identities and cases.** Open Review → API Surface and generate draft cases from
   your OpenAPI document. Drafts are review-only: edit each access decision for
   every identity yourself and tick the review confirmation before saving. Identities
   reference credentials by environment variable name (for example
   `"value_env": "OWNER_TOKEN"`); never paste a token into a case.
5. **Queue.** On the Dashboard choose the `vardrgate` tool, select your saved case and
   queue the job. Queuing runs nothing.
6. **Run it explicitly.** In a private terminal, supply the Runner key for Map
   and the local credentials referenced by the saved case. In this example,
   `OWNER_TOKEN` and `PEER_TOKEN` are the case's `value_env` names. For this
   engagement, create a grant for each case credential reference, including
   any separate verification identity, at each origin the case contacts.
   Count the main request, setup, principal preflights, write verification and
   reset. Repeat the approval command for every reference and origin pair.
   The example uses expiring grants. Replace `ENGAGEMENT_ID` with the
   engagement UUID, `TARGET_ORIGIN` with `scheme://host[:port]`, and `MAP_BASE_URL`
   with the bundled Runner's configured API address, including its deployment
   path: `https://vardrsec.localhost:8443/backend` for the default Full install.
   If you selected a different `HTTPS_PORT`, use that port in the address.

```bash
export VARDRMAP_API_KEY OWNER_TOKEN PEER_TOKEN   # set beforehand without echoing them
python3 vardrsec.py runner -- credentials approve --engagement ENGAGEMENT_ID \
  --origin TARGET_ORIGIN --env OWNER_TOKEN --issuer MAP_BASE_URL --expires-in 1800
python3 vardrsec.py runner -- credentials approve --engagement ENGAGEMENT_ID \
  --origin TARGET_ORIGIN --env PEER_TOKEN --issuer MAP_BASE_URL --expires-in 1800
python3 vardrsec.py runner --env OWNER_TOKEN --env PEER_TOKEN -- jobs run --expiring-grants
```

   Each grant records a reference name and permits Runner to resolve its local
   credential for the selected engagement, origin and issuer for 30 minutes.
   Use `--expiring-grants` to require valid grants from this separate namespace.
   After Runner checks the grants, review the targets and answer the separate
   terminal execution prompt. Managed jobs require their own signed approval.
   See Runner's pinned
   [expiring-grant instructions](https://github.com/VardrSec/VardrRunner/blob/e9aa42b5d8b73c837ea52becf54e8a1291bb3052/docs/cli.md#expiring-gate-reference-grants).

   `--env NAME` passes one variable from your shell by name; its value never appears
   on a command line. An authorized private Gate target also needs
   `VARDRRUNNER_ALLOW_PRIVATE_TARGETS=1` passed the same way
   (`--env VARDRRUNNER_ALLOW_PRIVATE_TARGETS`). Before running that queued job,
   provide an operator-authored JSON `--network-grant` with its exact job ID and
   each destination IP address, TCP/UDP protocol and port. For example:

   ```json
   {"job_id":"reviewed-job-id","destinations":[{"address":"10.20.30.40","protocol":"tcp","port":443}]}
   ```

   ```bash
   python3 vardrsec.py runner --network-grant /private/network-grant.json \
     --env VARDRUNNER_ALLOW_PRIVATE_TARGETS --env OWNER_TOKEN --env PEER_TOKEN \
     -- jobs run --expiring-grants
   ```

   Resolve every authorized DNS answer into an exact grant entry before launch;
   include a private DNS resolver if the job needs one. The grant does not
   authorize a hostname or subnet. Host, metadata and installation
   control-plane addresses remain blocked. See [networking](networking.md) for
   deployment-specific reachability.

   `python3 vardrsec.py runner -- <command>` runs any Runner command once in the
   installed Runner image, the one recorded after a controlled update or restore.
   Use it rather than a plain `docker compose run`, which builds or reuses the
   development-tagged image instead. Everything after `--` goes to Runner.
7. **Review.** Back in the browser, the job shows its assessment status and evidence.
   Results are candidates: confirm or reject each finding yourself, link the
   supporting evidence, then draft and export a report.

`inconclusive` is not a pass. It means an expectation could not be judged, for
example a rejected credential or an unavailable resource.

### Review policy, evidence and retest together

For a simple ownership case, write the policy before execution: the owner may
read the selected record; a peer and an anonymous identity must be denied. Keep
the request, resource owner, identity references and each expected decision in
the reviewed case. Possessing a target token establishes an identity, not
permission to assess that target; the written authorization and scope remain
separate requirements. A Runner API key connects Runner to Map and is not a
target credential or a job approval.

When reviewing the result, compare every identity's expected decision with its
observed access and supporting evidence. An unexpected successful peer request
is a candidate ownership failure requiring human confirmation. A failed owner
baseline or credential preflight makes the comparison inconclusive rather than
proving that peer access is safely denied.

After a confirmed fix, retain the original job and evidence. Review the same
policy against the fixed target, check the current testing window and
authorization, and explicitly queue and execute a new job. Managed execution
requires a fresh review and approval; never reuse a spent bundle or approval.
Compare the original and retest evidence, link both to the finding, and export
the reviewed report. Redact credentials, private response data and identifying
target details before sharing it. Completing the procedure does not independently
validate a finding or prove coverage of every authorization rule.

## Updates and recovery boundary

Use the [controlled updater](updates.md) for an explicitly reviewed local image
set. Application startup applies migrations, so replacing an image is an upgrade
operation. Before any upgrade,
stop API/web/Runner activity, make a PostgreSQL logical backup plus a protected
backup of `.env`, Runner state and proxy-data/config, and prove restoration into
a separate installation. Protect CA private keys and credential hashes in backups.
Keep old image IDs/source pins and matching backups together. A failed migration
requires a compatible restore; image rollback alone is not a database rollback.

Use the [backup and restore commands](recovery.md) to create a portable snapshot
and verify it in a separate installation before any controlled upgrade. Restored
applications remain stopped until credential review and explicit startup.

Use the [platform guide](platforms.md) for Windows 11 Docker Desktop and Ubuntu
24.04 amd64 coverage. Long-term certificate behavior and broader tool/network
modes, including real VPN routes, retain their documented [support limits](limitations.md).
The current distribution manifest selects source builds; separately available
component or database artifacts do not constitute a published Community distribution.

## Installation safeguards

The fresh-install guard asks the existing Compose frontend to resolve the selected
Full model with all profiles and normal interpolation, as used by installation.
Compose determines the project
identity, including `.env` and process overrides; the guard does not parse `.env`
or provide placeholder secrets. Trusted Compose reads/interpolates configuration and service
environment files internally. Its output and errors are captured, never printed or
saved by the guard. Missing configuration, resolver failure, malformed output and
unsupported mappings refuse before installation steps or volume inventory.

Only the shipped Full service/state layout is recognized: default project-scoped
volume names, the database and Runner state mounts, proxy state and the existing
read-only trust/Caddyfile binds. Custom volume names, external/driver mappings,
additional mounts/services and unresolved paths refuse. Existing `.env` files are preserved and an interrupted installation
can still resume when the selected supported model resolves and none of its four
state volumes is observed. Retained proxy state also prevents fresh installation:
its CA identity and configuration belong to the existing installation, even when
the database and Runner-state volumes are absent. Preserve it and use recovery.

For a fresh checkout without `.env`, one-command Full installation is restricted to
this revision's exact shipped `compose.yaml` (LF or CRLF) without an active-image
override. Alternate `COMPOSE_*` settings are refused except `COMPOSE_PROJECT_NAME`.
Custom layouts receive a refusal with recovery/clean-checkout instructions; do not
remove configuration or volumes to bypass it. Configured recovery and update paths
are unchanged.

The installer generates the normal configuration once in memory. Preflight supplies
these prospective defaults to trusted Compose while preserving process-variable
precedence. It resolves and checks the standard state mappings and inventories the
expected volumes before creating `.env` or `trust`. Only after a successful check
does the existing exclusive writer persist those same generated values. The process
environment is not changed. Observed layout/configuration changes refuse; exclusive
creation never overwrites a newly appeared `.env`. This does not prevent arbitrary
concurrent writers or prove absence of other/native/external state.

The standard-layout fingerprint is a compatibility boundary, not a signature or
hostile-file sandbox.
Interrupted installs with complete existing configuration retain the normal resume
path; incomplete required configuration still refuses rather than regenerating keys.
The separate Mapless installer recognizes its exact shipped one-service model
and refuses existing state from either mode. Its controlled one-job adapter is
an explicit selection; ordinary startup never enables it.

The subsequent bounded Docker inventory checks all four resolved state-volume
names without reading contents. Inventory failures refuse. Absence of those
names does not establish absence of native state, operator-selected evidence,
other projects or external writers. Configuration and inventory are point-in-time
observations, not protection from concurrent changes. These layout checks do
not establish compatibility across Compose versions. This is not a migration,
backup/revocation reconciliation or no-loss upgrade check; preserve existing state
and use a reviewed transition procedure.


### Source cache safeguards

Source preparation also checks Git's read-only resolved worktree, absolute
metadata directory and common metadata directory against each managed component
directory and its `.git`. Shared `commondir` indirection outside it is refused.
This refuses a plain `.git/config` with redirected `core.worktree`, not just
filesystem links. Existing selected repositories are checked before preparation;
newly initialized repositories are checked before fetch/checkout. Unavailable,
malformed or mismatched binding observations refuse without rewriting config or
touching outside files. Git/user configuration remains trusted operator input:
this is not a sandbox for arbitrary hostile Git settings or concurrent mutation.
The directory-query semantics are documented in
[Git rev-parse](https://git-scm.com/docs/git-rev-parse).

Managed source preparation refuses observed symlinks/reparse points at `.sources`,
selected component directories and `.git`, and refuses `.git` files (including
worktree metadata references). All selected paths are checked before the first Git call.
Links and outside files are retained; use a fresh private cache rather than
deleting or rewriting them. These are point-in-time checks, not a guarantee
against concurrent ancestor/cache replacement. Keep the checkout exclusively
under trusted operator control during preparation. These checks do not establish
safety against concurrent path replacement, including through Windows junctions.


## Full and Mapless selection

For read-only access to local Runner workspace and run metadata from an MCP
client, run `python3 vardrsec.py mcp-config` (`python` on Windows) in the
installed directory. See the [client setup and session lock](mapless.md#optional-local-assistant-metadata).

`python3 vardrsec.py sources --mapless` prepares only the existing exact Runner
and Gate source pins. It needs Git and component-source access, but does not fetch
Map, create `.env`, configure PostgreSQL, build/start containers or run tools.
Existing different/dirty source caches are preserved and refused as before; an
existing Map cache is not inspected or changed by this selection. Bare `sources`
continues preparing Map, Runner and Gate for Full.

`install --mapless` selects the standalone model in a clean checkout and
persists the selection for build/start/stop/Runner/backup. Unmarked installations
retain Full behavior. See the [standalone walkthrough](mapless.md) for private
issuer custody, signed one-job execution and export. The [platform guide](platforms.md)
describes the tested hosts and the distinction from native components. Arguments after the
`runner --` separator still belong to Runner. No automatic Full/Mapless state or
authority migration is implied.
