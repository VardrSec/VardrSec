# Map dependency source delivery

Collect sources and notices for the **exact API and web images being distributed**.
Use their [image inventories and receipts](image-evidence.md), together with the
component revisions in [`versions.json`](../versions.json). Direct dependency
lists and a component source archive do not describe every package or native
library in a built image. Rebuilds can resolve different transitive dependencies.

## Python source collector

From the distribution checkout, use the API image's CycloneDX SBOM:

```sh
python python_source_delivery.py reports/api.cdx.json --output api-python-sources.tar
```

Replace the input path with the actual report location and choose a new output
path. The [collector](../python_source_delivery.py) deduplicates Python package
name/version identities from the SBOM, fetches only official PyPI release metadata
and source distributions, and verifies each source archive against the registry's
SHA-256. Nothing is installed or executed. Archive paths are not extracted onto
the filesystem, and existing output is never overwritten.

The bundle retains the input SBOM, registry metadata, full source archives and
conventional license, notice and copyright files. Its `manifest.json` records
package status, source locations and hashes, legal-text paths and the input SBOM
hash. Keep the bundle's printed SHA-256 with the receipt for the actual image.
A digest correlates these artifacts; it does not prove that an installed wheel
was built from the retained source.

Per-package registry or archive failures, including missing or multiple source
distributions, registry identity mismatches and invalid hashes, remain explicit
in the manifest and produce a nonzero exit. The collector still writes the
available material so gaps can be inspected. Invalid SBOM input can stop collection
before a bundle is written. Do not treat a partial bundle as complete.

A package without a conventional legal filename is flagged, but that alone does
not make source-distribution coverage incomplete or force a nonzero exit. Its
full source archive may contain applicable terms in other locations.

`complete_sdist_coverage` means only that every Python package in the input SBOM
has a retained, registry-hash-verified source distribution. It does not verify
wheel equivalence, complete notices, license compatibility or native-library
source coverage. Identical captured inputs serialize identically, but a new
network collection can receive changed registry metadata.

## Native libraries and frontend dependencies

The Python collector does not assemble npm packages, OS-package sources or the
native libraries embedded in wheels and frontend packages. Complete corresponding
source, required replacement or relinking material, and reproducibility of those
native binaries are not established by this collection.

| Dependency type | Material to match to the delivered image |
| --- | --- |
| Binary Python wheels, including `psycopg-binary` | The exact wheel, upstream build recipe, patches, bundled native-library versions and their matching source packages. A separate `psycopg` source distribution is not proof of complete source for the binary wheel or its bundled libraries. |
| Native npm bundles, including `sharp`/`libvips` | The exact npm artifact and integrity data, matching build recipe, patches, library source inputs, and full applicable license and notice texts. A package's version list or README license table alone is insufficient. |
| Transitive native build inputs, including Rust crates | The lockfile, source archives and checksums, enabled features, target and build inputs used for the delivered binary. An upstream lockfile alone does not establish the actual build configuration. |
| Other npm packages and frontend data | The installed package inventory, resolved artifacts, applicable license choices, notices and attribution requirements, including material incorporated into browser bundles. |

Some binary-wheel releases have no source distribution. Preserve that gap rather
than substituting a similarly named package. For bundled libraries such as libpq,
OpenSSL, Kerberos or OpenLDAP, an upstream version alone does not identify any
additional distribution patches. Match the exact source-package revision and
build inputs to the delivered library.

Preserve required third-party notices and corresponding source, including
modified and linked dependencies. Where a license requires replacement or
relinking material, include the applicable build inputs and instructions. Missing
legal filenames, a successful build or a collector's zero exit status do not
establish that these obligations are satisfied.

## Check the final artifacts

Use [runtime notice collection](runtime-notice-evidence.md) to retain supported
legal-text files and selected native-file hashes from the actual images. Its
coverage is deliberately limited: it does not find every legal text, prove whole
wheel identity or establish native build provenance. Keep unmatched libraries,
missing source inputs and unresolved notice coverage visible until they are
resolved for the delivered image.

Use [component notices and source archives](source-notices.md) for the separate
repository-level material. Preserve each applicable license and notice verbatim;
this guide does not replace those files or establish complete transitive source
delivery. Upstream links to changing branches are not substitutes for the exact
source bytes, patches and notices required for a distributed artifact.

Keep original inventories, manifests and collected material intact. Before sharing
reports, check for credentials, personal data, local paths and deployment details
that are unnecessary for the recipient. Prepare a separate sanitized copy when
needed, without hiding vulnerability or source-delivery gaps. Required notices
and source material must remain available to recipients entitled to them.
