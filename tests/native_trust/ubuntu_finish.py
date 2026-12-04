"""Exercise the Ubuntu provider on a disposable GitHub-hosted runner."""

import hashlib
import os
from pathlib import Path
import platform
import ssl
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import ubuntu_trust


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or sys.platform != "linux"
            or platform.freedesktop_os_release().get("VERSION_ID") != "24.04"
            or platform.freedesktop_os_release().get("ID") != "ubuntu"):
        raise SystemExit("Requires a disposable GitHub-hosted Ubuntu 24.04 runner.")

    with tempfile.TemporaryDirectory() as directory:
        pem = Path(directory) / "ca.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=VardrSec disposable onboarding test",
                        "-addext", "basicConstraints=critical,CA:TRUE", "-keyout",
                        str(Path(directory) / "key.pem"), "-out", str(pem)], check=True)
        der = ssl.PEM_cert_to_DER_cert(pem.read_text(encoding="ascii"))
        enrolled = ubuntu_trust.CA_DIRECTORY / f"vardrsec-{hashlib.sha256(der).hexdigest()}.crt"
        if os.path.lexists(enrolled) or ubuntu_trust._system_trusts(der):
            raise RuntimeError("Test root unexpectedly exists before enrollment.")
        try:
            with patch("builtins.input", return_value=""):
                assert not ubuntu_trust.offer_trust(der)
            assert not enrolled.exists() and not ubuntu_trust._system_trusts(der)
            with patch("builtins.input", return_value="yes"):
                assert ubuntu_trust.offer_trust(der)
            assert ubuntu_trust._has_source(enrolled, der) and ubuntu_trust._system_trusts(der)
            with patch("builtins.input", side_effect=AssertionError("duplicate consent prompt")):
                assert ubuntu_trust.offer_trust(der)
        finally:
            if ubuntu_trust._has_source(enrolled, der):
                subprocess.run(["sudo", "--", "/usr/bin/unlink", "--", str(enrolled)], check=True)
                subprocess.run(["sudo", "--", "/usr/sbin/update-ca-certificates", "--fresh"], check=True)
        assert not ubuntu_trust._system_trusts(der)


if __name__ == "__main__":
    main()
