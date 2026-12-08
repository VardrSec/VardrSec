# Exact sqv static dependency source supplement

This supplement applies to Debian `sqv 1.3.0-3+b2`. The [signed package entry](sqv-signed-index-stanza.txt) declares the Static-Built-Using and Built-Using dependencies. [Source identities](inventory.json) and [source downloads](capture.json) identify exact descriptors, archives and patchsets with their sizes and hashes.

The retained `sqv-static-source-closure.tar` is 117,964,800 bytes, SHA256 `8e608e2ef460b58ed046b4fac4c40d47e7c46e3b5810b98f57ab3da3754f0999`. It includes the authenticated metadata, complete source inputs, retained notices and an offline `verify_capture.py` verifier. After extracting into a new dedicated directory, run that verifier with an existing trusted Debian archive keyring; it needs the existing sqv utility and does not install software or execute the source. Do not run Python with optimization enabled, which disables this verifier's assertion checks.

This closes the identified exact-source retention gap, not all recursive build-tool dependencies, source-to-binary reproduction, LGPL relinking, license compatibility or recipient delivery. A stable recipient-facing location for the complete retained bundle and final image reconciliation remain release requirements; this documentation is neither a published release nor a formal written source offer.
