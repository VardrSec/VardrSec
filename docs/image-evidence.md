# Container image security reports

Collect inventory and vulnerability evidence for all five Compose service images.
The reports describe the exact built images; Runner provides installation diagnostics
and execution controls.

```sh
python vardrsec.py configure
python vardrsec.py sources
python vardrsec.py build
python image_evidence.py collect
python image_evidence.py check artifacts/image-evidence/run-EXAMPLE/reports
```

Use the actual output directory printed by `collect`. In an already-prepared
workspace, skip `configure`: it refuses an existing `.env`. Source preparation
refuses existing checkouts that differ from the pins. Follow the installation
guide for a clean build workspace; these commands never replace existing state.

## Evidence and interpretation

The pinned Trivy 0.76.1 container generates a CycloneDX SBOM and an unfiltered JSON
vulnerability report for each of `api`, `web`, `db`, `proxy` and `runner`. Reports
include OS and detected language packages, including detected Go binaries. The
receipt records Docker image IDs, selected configuration IDs, platform, repository
digests where present, exported archive hashes, report hashes, scanner digest and
version, database metadata/hash, distribution commit/dirty state, input-file hashes
and declared component pins. Source pins are declarations; they do not prove the
local images were built from those sources. CI builds from the declared pins.

Docker may identify an OCI index while the scanner identifies its selected
configuration. The collector validates the exported index/manifest/configuration
digest chain, platform and ordered layer identities against Docker inspection,
then requires both reports to name that configuration. Classic configuration IDs
are also supported. See the OCI [index](https://github.com/opencontainers/image-spec/blob/main/image-index.md),
[manifest](https://github.com/opencontainers/image-spec/blob/main/manifest.md) and
[configuration](https://github.com/opencontainers/image-spec/blob/main/config.md)
specifications. Hashes detect changed evidence; these receipts are unsigned and
are not authenticated provenance, a signature or proof of reproducible builds.

`collect` exits zero when all five image reports are complete and validated,
including when they contain vulnerabilities. The CI workflow is named **Image
evidence collection**: green means collection succeeded. Its logs and receipts
state each image's vulnerability gate. The CI job summary also displays the
verdict and severity counts. This baseline deliberately preserves
findings for remediation rather than introducing an exception list.

`check` reopens the reports, verifies hashes and identities, recomputes counts and
rejects stale databases, unsupported OS/inventory, missing images, incomplete or
malformed evidence. It exits **1** for any HIGH, CRITICAL or UNKNOWN severity or an
end-of-support OS, including findings with no available fix. It exits **2** for
invalid evidence or execution errors; only a valid report set without these
blockers exits zero. Database metadata must be timezone-aware, no more than 48
hours old and no more than five minutes in the future. No stored summary can
override the actual report findings. Counts represent package/path occurrences,
so one advisory may appear several times.

### Explicit evidence-backed adjudication

The default check and collector remain raw-only. An authorized reviewer can
explicitly select a separate trusted review record with
`check REPORTS --adjudications REVIEW.json`. Never accept a review record merely
because it was supplied alongside scan artifacts. Hashes establish identity and
integrity, not the truth of a reviewer's conclusion or authenticated provenance.

Adjudication files and supporting reports can contain credentials, personal data,
local paths or deployment details. Keep originals intact with access limited to
authorized recipients. Inspect attachments and metadata before sharing; prepare
separate sanitized copies when needed, without hiding vulnerability findings or
altering the original evidence. A modified copy will have different hashes and
cannot substitute for the evidence bound to an existing adjudication.

The record has `schema_version: 1`, `receipt_sha256` (the exact receipt file hash),
and a nonempty `adjudications` list. Each entry requires `service`, Docker
`image_id`, scanner `config_id`, `vulnerability_id`, `finding_sha256`, `status`
(`fixed` or `not_affected` only), `reviewer`, `rationale`, an HTTPS `advisory`, and
an `evidence` object mapping relative file paths to SHA-256 hashes. Evidence paths
are relative to the review record and cannot escape it or traverse symlinks.
`finding_digest(result, finding)` computes the finding hash from canonical JSON
of the entire finding plus its result's target, class and type. Every entry must
match exactly one occurrence; duplicates, stale identities, missing evidence,
changed hashes and unsupported statuses fail closed.

A reviewer must establish the complete advisory fix or absence of the affected
code using exact source, package and runtime evidence. A bounded regression alone
does not prove full CVE coverage. Do not use acceptance of risk, package-family
exclusions, absence of an available fix, or filename absence alone as adjudication.
The checker verifies bindings; it cannot independently judge a rationale.

Output retains raw counts and `raw_vulnerability_gate`, and adds remaining
counts, individual adjudications and the review-record hash. Exit 1 still means
unreviewed blocking findings or an end-of-support OS remain. `clear_after_review`
is distinct from raw `clear_at_scan_time`. Raw reports are never rewritten,
database freshness and other checks still apply.

The command does not establish exploitability or absence of vulnerabilities.
Review source advisories and component exposure before remediation. A clear
vulnerability check covers only these frozen images at scan time; functional,
network, certificate and provenance checks require separate evidence.
See Trivy's [SBOM](https://trivy.dev/docs/latest/guide/supply-chain/sbom/),
[image CLI](https://trivy.dev/docs/latest/references/configuration/cli/trivy_image/)
and [vulnerability coverage](https://trivy.dev/docs/latest/guide/scanner/vulnerability/)
documentation for scanner behavior and limits. Headless/browser provisioning,
undetected non-packaged software and runtime behavior are not certified here.

## Execution and artifact boundary

The collector pulls the exact scanner digest and downloads its database using the
scanner's configured registry sources. The download container mounts only its
disposable cache. Each image scan then runs with networking disabled and the
database frozen. It reads an exported archive through a read-only bind mount;
there is no Docker socket mount and no image or target execution. Version notices,
dependency API lookup and implicit config/ignore files are disabled. No severity
filter or unfixed-vulnerability suppression is used. Evidence is also rejected if any
image's SBOM or package inventory contains `nmap` or `nmap-common`: the distribution
excludes Nmap.

Scanner containers have a read-only root filesystem, no capabilities,
no-new-privileges and a temporary writable `/tmp`. Linux uses the invoking UID/GID;
Windows uses UID 0 for Docker Desktop bind-file interoperability. Only disposable
cache and report directories are writable. This does not change the product
containers' users or capabilities. Database access needs outbound registry
connectivity; it does not upload image archives or reports to a scanning service.

The exported archive for each service is deleted after scanning, including on
failure. Reports and the cache remain under ignored `artifacts/image-evidence/`.
Downloadable reports, diagnostic logs and receipts expire after one day, including
those from failed runs. Review metadata before sharing reports from private images.
No platform volumes, credentials or engagement data are mounted. The collector
does not publish images, signatures or releases.

## Full installation ACL checks

The Full installation job records the database, API, web and Runner image IDs
before the joint smoke test. After smoke it verifies the image identities and
checks the installed `cp`, `tar` and `libacl` bytes against the package
manifests in all four images. Inspect the per-image output and exit codes for the
exact revision and image IDs being evaluated; results for different images do not
establish their integrity. See the [Compose checks](../.github/workflows/compose.yml).

## Interpreting security reports

Use the reports and receipt for the exact distribution commit and built images
being evaluated. Historical counts and checks on different images do not clear
that image set.

Findings can include base OS packages, embedded Go runtimes and dependencies in
Caddy and bundled Runner tools. Repeated package/path occurrences are not distinct
advisories or confirmed exploit paths. Review vendor affected-status and exposure,
prioritize available fixes, and rescan changed images. Successful collection is
not a passing security result. Image signing, authenticated build provenance,
and immutable release artifacts are not established by vulnerability scanning.
