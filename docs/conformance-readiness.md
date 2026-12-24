# Conformance: tests, and what certification still needs

Three different things, which should not be confused:

| | Status |
| --- | --- |
| Works together with other C2PA tools | **Yes**, for the cases below. CI checks it on every change |
| Ready to apply to the C2PA conformance program | **No.** The open points are listed below |
| Certified by C2PA | **No.** SignMedia is not on the conforming products list |

## Comparison with other validators

`tests/conformance/run.py` signs, clips and damages files, and asks three programs about
each. The first two get the same root certificates.

| Validator | Version | Independent of SignMedia? |
| --- | --- | --- |
| SignMedia | this repository | |
| c2patool | 0.29.1 | **No.** It is built from the same SDK |
| `@trustnxt/c2pa-ts` | 0.14.1 | **Yes**, a separate implementation in TypeScript. It checks hashes and signatures but not trust |

```bash
cargo build
npm ci --prefix tests/conformance/js
cargo install c2patool --version 0.29.1 --locked
python3 tests/conformance/run.py
```

This writes `target/conformance/matrix.md` and `matrix.json`, with versions, commit and
error codes. CI keeps them as the artifact `conformance-matrix`. The run needs no network.
[`sources.json`](../tests/conformance/sources.json) lists sources and licences. All test
media is generated, and all certificates are made for one run.

| Cases | Expected | All agree |
| --- | --- | --- |
| JPEG, PNG and MP4 import, MKV packed as MP4, new creation | Valid | Yes |
| Names with a CAWG identity, custom fingerprint | Valid | Yes |
| Clip, clip of a clip, converted `.smed` file | Valid | Yes |
| Signer outside the anchors | Untrusted | Yes (c2pa-ts: intact) |
| Changed picture, video, custom assertion or claim | Invalid | Yes |
| Credentials copied from another picture, file cut short | Invalid | Yes |
| No credentials, or removed by another tool | Absent | Yes |

The runner also checks that the WebAssembly build judges old `.smed` manifests like the
program (with `--wasm`), and that the separate Python reader in
`tests/conformance/reference.py` still agrees with the test vectors.

Custom assertions do not disturb the other two validators, which skip them.

This comparison found two real faults while it was built, both fixed: `c2pa.repackaged`
did not name its source, which c2pa-ts refused, and badly damaged credentials were
reported as absent instead of invalid.

## Further tests

`cargo test` runs offline. Timestamp servers and OCSP responses are made locally.

| Subject | Tests |
| --- | --- |
| Timestamps: wrong hash, wrong nonce, garbage, no answer, unknown server | `timestamp_tests` |
| OCSP and status records | `revocation_tests` |
| Randomly damaged files, always the same ones | `conformance_suite_tests` |
| Malformed `.smed` files, sizes and proofs | `legacy_format_tests`, `integrity_tests`, `chunk_lineage_tests` |

## Not covered

- Files made by other generators. c2pa-ts and cameras would be good sources.
- The public C2PA test files. Their licences have to be checked first.
- A second validator that also judges trust, timestamps and OCSP.
- Fragmented MP4, and formats outside the [profile](c2pa-profile.md#formats).

## The C2PA conformance program

As described on [c2pa.org/conformance](https://c2pa.org/conformance/) and by the
[Content Authenticity Initiative](https://opensource.contentauthenticity.org/docs/conformance/)
in December 2026 (program documents version 0.2). Check for newer versions before applying.

SignMedia would be both a **generator** product (it signs) and a **validator** product.

| Step | Who | Status |
| --- | --- | --- |
| Decide whether to apply, as which legal person, for which product | Project owner | Open |
| Expression of Interest form | Project owner | Open |
| Legal agreement with C2PA | Project owner | Open |
| Choose the assurance level (1 or 2) | Project owner | Open. Level 2 asks for hardware-protected keys |
| Security architecture document (template in the Generator Product Security Requirements) | Project owner and developers | Open. Notes below |
| Evidence that output conforms | Developers | Partly there: the comparison above |
| Evidence that validation is correct | Developers | Partly there. The program may ask for its own test files |
| Certificate from an authority on the C2PA trust list | Project owner, after C2PA's approval | Open |
| Own `signmedia.org`, or rename the custom assertions | Project owner | Open |

### Known gaps for the security document

- The signing key is a file. There is no signer for hardware, a key service or HSM. The
  library accepts any signer through `SignOptions::signer`, so one can be added.
- Anyone can run the program with their own certificate. The program certifies an
  operated product, so someone must control who can sign with the certified certificate.
- ffmpeg reads untrusted files. Run it in a sandbox when files come from strangers.
- There is no process yet for security reports and updates of dependencies.
