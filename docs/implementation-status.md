# SignMedia Implementation Status

This status log tracks current progress through the 15 roadmap phases.

| Phase | Issue | Title | Status |
| --- | --- | --- | --- |
| 0 | #22 | Freeze SMED v0 and publish specification | Validated |
| 1 | #23 | Format-independent provenance model and shared validation | Validated |
| 9 | #24 | Separate capture, authorship, edit, and publication claims | Validated |
| 11 | #25 | Version and harden chunk commitments / Merkle proof | Partial: v1 proofs are hardened. The v2 tree is library-only |
| 2 | #26 | Integrate C2PA Rust SDK & core commands | Validated |
| 5 | #27 | Configurable credentials and trust policy | Partial: C2PA credentials are configurable. The policy types are not used by the SMED commands, which always require the TTP |
| 3 | #28 | Map OWD/DWD lineage into C2PA ingredients and actions | Validated |
| 4 | #29 | Define and verify C2PA chunk-lineage assertion | Validated |
| 6 | #30 | Validated RFC 3161 timestamp evidence | Partial: only the stated imprint is compared. TSA signatures are not validated, so no time is proven |
| 7 | #31 | Formalize revocation and historical validation policy | Validated |
| 10 | #32 | Decoded-content fingerprints | Validated |
| 13 | #33 | Archival package alongside playable C2PA media | Validated |
| 8 | #34 | Capture attestation profiles & hardware prototype | Experimental / Prototype |
| 12 | #35 | Post-quantum archival evidence experiment | Experimental / Simulated |
| 14 | #36 | Interoperability/conformance suite & C2PA submission readiness | Partial: local SDK tests and CI only, no independent validator |
