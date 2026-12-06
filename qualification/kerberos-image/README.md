# Source-built Kerberos database integration

The `db/Dockerfile` builds the four Kerberos client-library packages
from exact source inside the disposable Debian TCG guest.
No prebuilt binary endpoint, GitHub token or expiring Actions artifact is needed.
The PostgreSQL package/ABI and runtime configuration are unchanged.
Both PostgreSQL 18.6 and libpq5 directly require libgssapi-krb5-2; removing it is
not a compatible fix.

The source is Debian's `1.21.3-5+deb13u2` security update. Its applied patch
series includes the two previously reviewed upstream changes for ASN.1 decoding
and CAMMAC checksums. Qualification checks the two vendor patch hashes and the
applied patch ledger, runs the original package tests and stripped-library
regression, and retains the original VardrSec patch copies for comparison.
The four source files in `db/kerberos-vm/inputs.json` match the signed
trixie-security source index. The index was verified with Debian's security
archive key `5E04 A1E3 223A 19A2 0706 E20F 9904 613D 4CCE 68C6`.
[Debian Kerberos security status](https://security-tracker.debian.org/tracker/source-package/krb5)
and [Debian archive signing keys](https://ftp-master.debian.org/keys.html).

Docker installs build tools only inside its disposable stage. QEMU runs as UID
65534, with no host mounts/devices, KVM, published ports or security relaxation.
The preparation boot acquires normal signed Debian dependencies; the package
build boot has no virtual NIC. Full ordinary Debian tests, symbol checks and the
bounded stripped-library regression must pass. Newly built package bytes must
also match all four independently reproduced package hashes before installation.
Any mismatch fails closed; there is no stale-artifact fallback.

Two separately prepared VMs built the Debian u2 packages with identical bytes.
Each job hashed its four packages after the complete offline build passed.
The pinned digests and the two GitHub receipt ZIP hashes are recorded in
`reproduction-evidence.json`. Use `reproduce.py --job-receipts` with the two
verified ZIPs to repeat the comparison. [Independent package builds](https://github.com/VardrSec/VardrSec/actions/runs/45321182770).

The image retains corresponding source plus the VM builder scripts, input pins,
prepared dependency inventory, keyring prerequisite and source-only build
receipt. Source-only receipts contain an input hash, not a fabricated Git commit.
The image build and standalone VM qualification both use `db/kerberos-vm/`.

The normal Full installation/build commands use this Dockerfile automatically.
Mapless does not build a database. A cold database build needs around 4 GiB guest
memory plus build overhead and additional disposable disk space; the first build
can take tens of minutes under TCG. The guest preparation/build budgets remain
30/120 minutes. Docker may reuse an unchanged successful build layer. Windows
Docker Desktop end-to-end qualification remains an independent platform check.

The Full integration workflow tests the ordinary Compose recipe. Its
explicit override changes only the image alias, never the recipe or runtime
policy. It verifies source/runtime custody and PostgreSQL smoke, then exports
the stopped image for retained legal notices and bounded component inventory.
The workflow does not skip or suppress upstream tests. Package qualification
does not establish whole-image reproducibility, unrelated vulnerability status,
or license compliance.

