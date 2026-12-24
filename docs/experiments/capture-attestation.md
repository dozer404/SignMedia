# Experiment: capture devices that sign

**Status: prototype.** Tested with a key file and with SoftHSM, a software stand-in for a
hardware token. It was not tested with a camera, phone or physical token. Available in
the library only. The CLI can check such statements but not make them.

A device signs a statement about the media before the file gets its C2PA signature. The
statement goes into the custom assertion `io.github.dozer404.signmedia.capture-attestation`. Reports show
it apart from the signer and from the author.

## Backends

| Backend | State | Notes |
| --- | --- | --- |
| `software` | Implemented, tested | The baseline. Shows the protocol works and nothing about hardware |
| `pkcs11` | Implemented, tested with SoftHSM | P-256 keys on smart cards, YubiKeys, HSMs. Build with `--features pkcs11` |
| `tpm2` | Planned | A key in the computer's TPM, certified through its endorsement key |
| `android-keystore` | Planned | Android's key attestation certificates |
| `secure-enclave` | Planned | Apple gives no certificate for such keys to other parties. It would need App Attest |
| `external-camera` | Not available | Needs a maker who offers such an interface |

Asking for one that is not implemented gives an error (`Backend::check_available`). There
are no stand-ins that pretend to work.

## Statement

```json
{
  "version": 1,
  "challenge": "<32 bytes, hex>",
  "content": { "kind": "media-packets", "sha256": "..." },
  "backend": "pkcs11",
  "algorithm": "ecdsa-p256-sha256"
}
```

The device signs `SignMedia-Capture-v1`, a zero byte, and these exact bytes. The assertion
holds `statement` and `signature` (Base64) and `certificates` (PEM, device first).

| `kind` | `sha256` is over |
| --- | --- |
| `media-packets` (MP4) | The [`tracks`](../assertions/chunk-lineage-v1.md) list as compact JSON. It commits to every packet |
| `file-without-credentials` (JPEG, PNG) | The file with its C2PA data removed |

Both stay the same when the file is signed with C2PA later.

## What a verifier decides

The statement cannot say how good its key is. The verifier's `device_anchors` do, for each
root certificate: `software-key`, `hardware-key`, `attested-pipeline` or `sensor-origin`.
Give a root the highest level only if you know what its issuer guarantees.

| Check | If it fails |
| --- | --- |
| Signature by the certificate's key | The claim is `unsupported` |
| Certificate leads to a device anchor | `unsupported` |
| Content is the media in this file | `unsupported` |
| Device not revoked ([status record](../revocation-policy.md)) | `unsupported`, and the file is `policy-failed` |
| Challenge is one you handed out, once | `Challenges::consume` gives an error. Only for online use |

The media signature stays valid by itself. An unsupported capture claim does not make the
content wrong.

## Lab report

Setup, as in `tests/capture_attestation_tests.rs`: SoftHSM 2 with a new token, a P-256 key
made inside it, and a device certificate from a test authority.

| Question | Answer |
| --- | --- |
| Can the key leave the token? | The program refuses keys that are marked as extractable. SoftHSM itself is a set of files, so an administrator can copy them. A real token prevents this |
| **Could an app replace the content before signing?** | **Yes.** The token signs whatever hash it is given. It never sees the sensor |
| Can an old statement be used again? | Not for other content, and not twice for one challenge |
| Does it show who filmed? | No. It identifies a device certificate |

So this backend supports `hardware-key` at most, and only with real hardware. A protected
key alone never shows that the content came from a sensor.

## Privacy

A device certificate is the same in every file, so it links all recordings of one device.
Makers could give out certificates in batches or short-lived ones. Do not put serial
numbers in the certificate's name.

## Try it

```bash
sudo apt-get install softhsm2 opensc
cargo test --features pkcs11 --test capture_attestation_tests
```
