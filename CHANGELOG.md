# Changelog

- Prepare the database image's coordinated ACL 2.4.0 and descriptor-bound
  coreutils/tar backport, retaining sources and bounded regression evidence.

- Allow explicitly selected, exact-image and evidence-bound human adjudications
  in the existing image checker, preserving raw findings and default blocking.

## Unreleased

- Improve the VardrSec CLI help with grouped commands, scoped options, examples,
  and consistent command branding without changing invocation syntax.

- Brand newly generated local HTTPS certificate authorities as VardrSec and
  explain the Windows trust warning, scope, and matching certificate thumbprint
  before enrollment. Preserve existing CA state and explicit consent.

- The Windows installer registers a per-user `vardrsec` command for PowerShell.
  Existing installations can enable it with `.\install.ps1 --register-command`.

- Add `vardrsec.py uninstall` to remove a Full or Mapless installation, including
  its Docker data and local certificate trust. Shared native tools, Runner
  profiles, and clean sibling component repositories require explicit opt-in.

- The bundled `vardrgate coverage` reports how many cases are defined, executed
  and conclusive for each OpenAPI operation when given saved Gate results.
- Fresh component checkouts preserve the LF bytes used by Linux image checksums
  when Windows Git has automatic CRLF conversion enabled.

- Add `mcp-config` to print the local Runner MCP client settings for an installation.

- Backups now reject an explicitly empty encryption recipient, preventing an
  unintended plaintext backup.

- Runner audit exports require explicit overwrite for existing output files and
  protect the active SQLite journal and its sidecar files.

- Map links coverage candidates to their recorded evidence and supports paging
  through authorization coverage. Route matching is faster on larger inventories.

- Map lets reviewers edit draft identity IDs, roles, tenants, credential
  references and expected access before confirming a case.

- Standalone Gate refuses to start when the same API key is assigned to
  different tenants.

- Align platform support wording with the v0.1.0 Alpha owner decision: Ubuntu
  24.04/amd64 only; retain but mark Windows/macOS paths deferred or unqualified.

- Clarify the browser and terminal sequence in the Full first-assessment walkthrough.

- Clarify local CA trust scope, Full versus native Runner setup, and the existing
  expiring credential-reference prerequisite in the first-assessment guide.

- Refuse image evidence when the final database libxml2 differs from the exact
  backport payload exercised by the bounded entity regression; retain an
  image/source-bound receipt without changing vulnerability or publication gates.

- Select verified Runner #136: Nuclei becomes an explicit optional native install
  instead of a bundled Full/Mapless binary; preserve existing execution controls,
  state and installation guards. Other component pins are unchanged.

- Preserve POSIX line endings for database/VM build scripts on Windows, preventing
  guest preparation from failing before the unchanged upstream tests can run.

- Select the checksum-verified fixed x/crypto revision in the frozen proxy graph;
  retain the existing Caddy release and verified JOSE v3 source backport.

- Run the existing Mapless installed journey independently of the Full database
  build and retain its sanitized receipt; its authorization checks are unchanged.

- Retain and verify all integrated OS backport source payloads from the exact
  images selected for security evidence, including Full and Mapless components.

- Build distribution Go binaries with Go 1.27.4 and retain pinned builder identity.
- Add repeatable, verified source-only snapshots and CI review artifacts.
- Refresh exact-image dependency/license evidence without asserting redistribution clearance.
- Show a sanitized completed synthetic assessment, including independent write
  verification, retained report revisions and the limits of automated validation.

- Add fixed recovery guidance to held worker reconciliation replies when no
  terminal receipt is observed; retain read-only behavior and existing controls.

- Explain existing managed-worker status and recovery actions, distinguish
  assessment authorization from credentials, and connect policy review to evidence
  and a separately authorized retest. Clarify exact-image security evidence limits.
- Backport bounded RSA JWK parsing to the proxy's existing go-jose v3 API and
  retain original/patched source, build metadata and dependency notices.

- Backport the maintained util-linux mount/descriptor security fixes and their
  header/flag follow-ups, retaining the Trixie ABI and corresponding source.

- Bound database Archive::Tar entry allocation using the upstream security fix,
  with guarded original/modified source and license delivery.

- Backport the upstream infocmp analysis bound to the existing Trixie ncurses
  source; retain original/modified source without replacing runtime libraries.

- Rebuild SQLite 3.54.1 on the existing runtime platform and retain matching
  source materials; ship the reviewed original Go module source collection.


## [0.1.0-dev.1] — source snapshot prepared

This version identifies the development source snapshot, not a published release.
The installation manifest remains development-only; no image release is declared.

- Clarify the separate Full and Mapless first-assessment paths and distinguish
  manual advisory checks from controlled execution requirements.

- Extend the database libxml2 backport with maintained dictionary, validation,
  XPointer, output and XInclude security fixes, retaining the patch sources.
- Select the reviewed Runner libpcap fix and Dalfox dependency notice/source
  delivery for both Full and Mapless installations.

- Backport the maintained libxml2 entity-parsing security fix in the database
  image and retain its exact source and build recipe alongside package notices.

- Retain rebuilt proxy/database Go dependency legal texts and the Go license
  alongside their existing runtime notices, and select Runner’s upstream
  license-corrected LDAP source dependency.

- Align Full and Mapless source pins with merged source-access links, license
  notice delivery and the public-documentation cleanup.

- Align installation platform guidance, managed-worker availability and historical
  notice-delivery descriptions with the current operator guides.

- Attribute the Full web source link to its pinned revision only when the actual
  build context is the clean managed Map checkout; custom builds keep a
  repository link without claiming an exact revision.

- Retain the rebuilt Caddy and gosu licenses and available upstream notices in
  their runtime images, alongside the unchanged binaries.

- Remove unused GnuPG package-acquisition tools from the database runtime image,
  preserving PostgreSQL, apt signature verification and existing privileges.

- Verify optional component source archives against every tracked Git blob;
  refuse omitted/altered files and unsupported LFS/submodule payloads before
  recording a completed delivery manifest.

- Provide separate source-built Full and Mapless installations on Windows 11
  Docker Desktop and Ubuntu 24.04/amd64, with explicit mode selection.
- Connect reviewed Gate jobs to separately enabled managed workers. Normal
  startup remains inert; each job requires its own finite authorization.
- Keep signing custody separate from execution, with credential grants,
  target/duration limits, cancellation and held-state recovery.
- Export original-run evidence and audit manifests, and reconcile stopped workers
  without replaying jobs or restoring spent permission.
- Preserve data through controlled updates, encrypted backup/restore and
  state-preserving Mapless recovery.
- Provide trusted local HTTPS, readiness diagnostics and operator instructions.
- Collect exact-pin component notices and optional source archives with explicit
  licensing and completeness limits.
- Protect agent-local credentials and retain secret scanning.
- Separate public user documentation from private planning and validation notes.

This is source-built software, not a published Community release.
See [support and safety limits](docs/limitations.md) for unresolved boundaries.
