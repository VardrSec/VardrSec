# Isolated Debian Kerberos package qualification

The standalone workflow runs the VM scripts in `db/kerberos-vm/` and records the
checked-out distribution commit. The database Dockerfile runs the same scripts
in source-only mode and records the input hash. Docker's default seccomp policy
blocks kernel keyrings. The reviewed
Debian test suite deliberately rejects the resulting EPERM. This workflow does
not relax that policy or change the test to pass.

An official Debian 13 cloud image boots as a disposable QEMU guest under its
normal kernel policy. The first boot acquires ordinary build dependencies. The
second boot has **no virtual NIC** and runs the exact repository
`db/build-krb5.sh`, including the full Debian tests, symbol checks and stripped
package regression. A real guest keyring create/read/revoke prerequisite must
also succeed. The guest has no SSH access, public port forwarding, host directory
share, KVM permission adjustment, or persistent infrastructure. QEMU uses TCG
software emulation and 4 GiB RAM. Preparation and standalone qualification
use two virtual CPUs. The source image build can use four for the offline
phase when the builder has at least eight CPUs available. This leaves CPU
capacity for the native libraries compiling alongside Kerberos.

When the source image uses a two-CPU guest, an unprivileged Docker build step
can compile objects from the pinned sources with networking disabled. The guest
reads the checksummed compiler cache from its input disk. It preprocesses its
own headers and uses objects only for a matching toolchain and compiler inputs.
Cache misses compile in the guest. Its normal package tests and the four
package hashes still gate the image. The build log records native compilation
time and guest cache statistics. Standalone qualification always starts cold.

QEMU tooling runs in a disposable, digest-pinned official Debian 13 container,
not an installation on the Ubuntu host. This avoids the unavailable Ubuntu
package mirrors without changing DNS, firewalls, proxy configuration or package
signature verification. The container uses Docker's default seccomp profile,
drops all capabilities, enables no-new-privileges, and runs the harness as the
runner's non-root UID. It is bounded to two CPUs, 6 GiB RAM and 512 processes.
Only its dedicated output directory is writable from the host; the repository
is mounted read-only. Neither privileged mode nor a KVM device is used. The
Debian tool image digest, installed package versions and preparation logs are
retained. Guest test requirements and the second boot's no-NIC check remain
unchanged.

The image is pinned to the official 20261103-2651 QCOW2 SHA512 in
`db/kerberos-vm/inputs.json`.
The official HTTPS checksum manifest is preserved and checked against that
reviewed pin. A detached signature was not available at the reviewed image
location; do not describe this as GPG-authenticated image verification.

Preparation is bounded to 30 minutes and the offline build to 120 minutes, within
a 180-minute CI job. Dependency package versions, kernel details, exact source
and script hashes, raw build logs, package metadata/payload hashes and source
receipts are retained. Output is read from a separate guest disk using read-only
debugfs after the VM exits. A missing or nonzero guest verdict fails the job.

Successful qualification establishes this package build/test result in this
VM. It would not prove independently reproducible binaries, close unrelated
vulnerabilities, or automatically qualify a runtime image. Build dependencies
are recorded, not snapshot-locked. The normal source build now binds all four output package hashes to independently
reproduced bytes and retains VM builder/source custody. Actual-image acceptance
remains separate from package qualification; package checks do not establish release readiness.

Local harness checks do not boot a VM:

```sh
python -m unittest discover -s qualification/kerberos-vm -p 'test_*.py' -v
bash -n db/kerberos-vm/guest.sh
```
