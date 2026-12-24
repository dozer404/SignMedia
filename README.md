<div align="center">

# SignMedia

Sign video and images with standard C2PA Content Credentials, and prove that a clip
really comes from its source.

<h2>Donations</h2>
<p>
  <img src="./Donations.png" alt="Donations Logo" width="200">
</p>
<p><strong>XMR:</strong></p>
<p>
  <sub>87wqyoRwNdJaCpR9gvXwuQaBYAJtuytEw9NV8Rz2j31AJfhqkjxSSkogRLgB7zKcoDbwE2MAY9MdNZKNQRWmkNRJPNz2qXD</sub>
</p>
</div>

SignMedia signs ordinary MP4, JPEG and PNG files. The result plays everywhere, and any
[C2PA](https://c2pa.org) tool can check who signed it and whether it was changed.

On top of that, SignMedia adds the one thing C2PA has no way to express: a clip carries
proof that **every audio and video packet in it is an exact copy** from the source, even
through clips of clips, and without needing the source file. This proof is an extra
statement inside the normal C2PA data, so other tools simply skip it.

```
interview.mp4            signed by the newsroom
  └─ clip.mp4            signed by the editor, packets proven to come from interview.mp4
       └─ short.mp4      signed by someone else, packets proven to come from both
```

Contents: [Install](#install) · [Try it](#try-it-in-five-minutes) ·
[Everyday tasks](#everyday-tasks) · [Results](#what-a-result-means) ·
[Real use](#using-it-for-real) · [Use as a library](#use-it-in-your-own-program) ·
[Old .smed files](#old-smed-files) · [Roadmap](#roadmap) · [Documents](#documents)

## Install

You need [Rust](https://rustup.rs) 1.96 or newer, a C compiler with Perl (to build
OpenSSL), and [ffmpeg](https://ffmpeg.org) 6.1 or newer on your `PATH`.

```bash
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

## Try it in five minutes

```bash
# A test certificate for yourself, and a trust file that accepts it
signmedia dev-credentials --output-dir keys --name "My Newsroom"

# Sign a video
signmedia sign --input interview.mp4 --output signed.mp4 --title "Interview" \
  --author "Ana" --cert keys/signer.pem --key keys/signer.key

# Cut seconds 10 to 25 out of it, without re-encoding
signmedia clip --input signed.mp4 --output clip.mp4 --start-time 10 --end-time 25 \
  --editor "Ed" --cert keys/signer.pem --key keys/signer.key

# Check the clip
signmedia verify --input clip.mp4 --trust keys/trust.json
```

The last command prints something like this:

```
clip.mp4: VALID
  Signed by  My Newsroom (trusted)
  Media      unchanged since signing
  Time       no trusted timestamp
  History    clip.mp4, signed by My Newsroom [c2pa.opened, c2pa.edited]
  History      Interview, signed by My Newsroom [c2pa.opened]
  Packets    Every packet comes from 1 source(s)
  Statement  edited by Ed: according to the signer
  Status     Certificate: Unknown. The file has no usable OCSP response
  Note       The history starts from "interview.mp4", which had no Content Credentials
```

A clip starts at the keyframe at or before the time you ask for, and ends just before
the keyframe at or after the end. `clip` prints the times it used.

## Everyday tasks

Run `signmedia <command> --help` for all options. `$ID` below stands for
`--cert keys/signer.pem --key keys/signer.key`.

| Task | Command |
| --- | --- |
| Sign a photo | `signmedia sign --input a.jpg --output b.jpg $ID` |
| Sign an MKV or MOV (packed as MP4 without re-encoding) | `signmedia sign --input a.mkv --output b.mp4 $ID` |
| Sign the result of another editor, naming its signed source | `signmedia sign --input edited.mp4 --parent signed.mp4 --output out.mp4 $ID` |
| State that a file is a new work, not an import | add `--new-creation digitalCapture` to `sign` |
| Name people | `--author`, `--editor`, `--publisher`, `--captured-by` |
| Prove when it was signed | add `--tsa-url <RFC 3161 server> --tsa-required` |
| Let the author sign for themselves | `--identity-cert ana.pem --identity-key ana.key --author Ana` |
| See the raw C2PA data | `signmedia inspect --input clip.mp4` |
| Get the check result for a program | `signmedia verify --json --input clip.mp4` |
| Leave people's names out of the result | add `--redact` to `verify` |
| Keep everything in one file for years | `signmedia archive-pack --media clip.mp4 --attach signed.mp4 --trust keys/trust.json $ID --output clip.tar` |
| Check an archive, then unpack it | `signmedia archive-verify --input clip.tar`, `signmedia archive-unpack --input clip.tar --output-dir clip` |
| See if two files look alike | `signmedia fingerprint --input a.mp4 --compare b.mp4` |

`sign` records an **import** unless you say otherwise. SignMedia never claims by itself
that a file was filmed or created, because it cannot know that.

## What a result means

`verify` answers separate questions separately. A yes to one is not a yes to the others.

| Line | A good result shows | It does not show |
| --- | --- | --- |
| Media | Not one bit of the picture or sound changed since signing | That the content is true |
| Signed by … (trusted) | The certificate leads to an authority **you** listed | That the signer is honest |
| Time … (trusted) | The signature existed at that time | When it was filmed |
| Packets | The clip is an exact copy of parts of its sources | That the clip is fair to its context |
| Statement … according to the signer | The signer said so | That it is so |

| Exit code | Result | Meaning |
| --- | --- | --- |
| 0 | `valid` | All checks passed |
| 1 | | The check could not be done, for example because the file is missing |
| 2 | `invalid` | Something was changed or damaged |
| 3 | `policy-failed` | Intact, but not accepted by your trust configuration |
| 4 | `absent` | No Content Credentials. This is normal for most files and says nothing bad |
| 5 | `unsupported` | Not a format that SignMedia can check |

Things to know:

- Without `--trust`, a file can be `valid` while the signer is reported as not checked.
  Anyone can make a certificate with any name.
- Re-encoding (as most social networks do) removes the credentials. Nothing can prove the
  copy exact after that. A [fingerprint](docs/fingerprint-evaluation.md) can still hint
  at the original.
- MP4 file headers and padding are outside the signature, by C2PA's own rules.

## Using it for real

**Certificate.** `dev-credentials` is for testing. For real use, get a certificate for
C2PA signing from a certificate authority. Tools such as the public C2PA verifier show a
signer as trusted only if that authority is on the C2PA trust list. The
[C2PA conformance program](https://c2pa.org/conformance/) explains how to get there.
Within an organization, your own authority works too, if everyone who verifies lists it.

**Private key.** Keep it out of repositories, chats and cloud drives. `signmedia` writes
keys so that only your account can read them. If a key leaks, see
[revocation](docs/revocation-policy.md).

**Time.** Use a timestamp server you trust. With one, signatures stay useful after the
certificate expires. Without one, they do not.

**Trust configuration.** This JSON file says what you accept. Paths are relative to it.

```json
{
  "name": "Newsroom",
  "signer_anchors": ["roots/company.pem"],
  "tsa_anchors": ["roots/tsa.pem"],
  "require_timestamp": true
}
```

| Setting | Meaning |
| --- | --- |
| `signer_anchors` | Root certificates that may vouch for signers |
| `tsa_anchors` | Root certificates that may vouch for timestamp servers |
| `identity_anchors` | Root certificates that may vouch for people (CAWG identity) |
| `device_anchors` | `[{"file": "cam.pem", "assurance": "hardware-key"}]`, experimental |
| `require_timestamp` | Refuse files without a trusted time |
| `scope` | `private` (default), or `c2pa-trust-list` if the anchors come from there. Shown in reports |
| `allow_network` | Let `verify` ask certificate authorities about revocation. Off by default |
| `status_records`, `status_issuers`, `status_policy`, `status_max_age_days` | [Your own revocations](docs/revocation-policy.md) |
| `legacy_ttp_key`, `legacy_signer_keys` | For old `.smed` files |

An anchor counts only for the list it is in. A key or certificate found inside a media
file is never trusted because it is there.

## Use it in your own program

```rust
use signmedia::c2pa_backend::{clip_file, sign_file, verify_file, Origin, SignOptions};
use signmedia::lineage::RequestedRange;
use signmedia::provenance::Outcome;
use signmedia::trust::{credentials::Credential, policy::TrustConfig};
use std::path::Path;

fn main() -> anyhow::Result<()> {
    let me = Credential::from_files(Path::new("keys/signer.pem"), Path::new("keys/signer.key"))?;
    let (raw, signed, clip) = (Path::new("raw.mp4"), Path::new("signed.mp4"), Path::new("clip.mp4"));
    sign_file(raw, signed, Origin::Import, SignOptions::new(&me))?;

    let range = RequestedRange { start_us: 10_000_000, end_us: 25_000_000 };
    clip_file(signed, clip, range, SignOptions::new(&me))?;

    let trust = TrustConfig::load(Path::new("keys/trust.json"))?;
    let report = verify_file(clip, &trust, chrono::Utc::now())?;
    assert_eq!(report.outcome, Outcome::Valid);
    Ok(())
}
```

This is [`examples/workflow.rs`](examples/workflow.rs). `cargo doc --open` lists everything. To check SignMedia's packet proofs in another
language, implement [chunk lineage](docs/assertions/chunk-lineage-v1.md). There is a
schema, test vectors, and a short Python version.

The WebAssembly build checks the manifests of old `.smed` files in a browser. For C2PA
files in a browser, use the C2PA project's own JavaScript library.

| Path | Contents |
| --- | --- |
| `src/c2pa_backend/` | Sign, clip, convert and verify, on top of the official C2PA SDK |
| `src/lineage/` | Packet proofs |
| `src/media.rs` | Reading and cutting with ffmpeg |
| `src/trust/` | Certificates, trust configuration, status records |
| `src/provenance/` | The report that every check returns, and the `.smed` rules |
| `src/archive/`, `src/fingerprint/` | Archives, and finding copies that look alike |
| `src/capture/`, `src/experiments/`, `src/zk.rs` | Experiments |
| `tests/` | Start with `cli_workflow_tests.rs`, which runs the commands above |

Run the tests with `cargo test`. They need `ffmpeg` and `openssl`, and no network.

## Old .smed files

Earlier versions wrote their own `.smed` container. That format is **frozen**: SignMedia
still reads, clips and writes it, but nothing new will be added, and only SignMedia can
open it. Convert the files you have:

```bash
signmedia convert --input old.smed --output new.mp4 --cert keys/signer.pem --key keys/signer.key
```

The new file is a normal C2PA file. The complete old manifest, with its original
signatures, is kept inside and checked by `verify`. Keep the `.smed` file as well, for
example with `archive-pack --attach old.smed`.

`.smed` files need a co-signature by a "Trusted Third Party" (TTP), so set its public key
first. C2PA files do not need this; timestamps and certificates replace it.

| Variable (or line in `.env`) | Needed for |
| --- | --- |
| `SMED_TTP_PUBLIC_KEY` | Reading, unless the built-in key is the right one |
| `SMED_TTP_PRIVATE_KEY_FILE` or `SMED_TTP_PRIVATE_KEY` | Writing `.smed` files |
| `SMED_TTP_NAME` | Writing, optional |

`verify` also reads `.smed` files. The commands `verify-smed`, `extract` and
`verify-metadata`, and `sign`/`clip` with a `.smed` output, work as before. Keys for
them come from `gen-key`. [SPEC.md](SPEC.md) describes the format.

## Roadmap

[Implementation status](docs/implementation-status.md) lists every item with its tests.

**Done**

- C2PA signing, clipping, clips of clips, conversion and verification
- Packet proofs that need no source file
- Trust configuration, timestamps, revocation, statements about people
- Archives in a common format, and measured fingerprints
- The same results from SignMedia and two other C2PA validators, checked in CI

**Experimental**, off by default or not part of any result:

- [Capture devices that sign](docs/experiments/capture-attestation.md) (tested with a
  software token, not with a camera)
- [Post-quantum receipts](docs/experiments/pq-archival.md) for archives
- `src/zk.rs`, a demonstration of zero-knowledge proofs that has nothing to do with media

**Not done**

- Formal C2PA conformance. SignMedia is **not certified**. See
  [what is missing](docs/conformance-readiness.md)
- Confirming that the project owns `signmedia.org`, whose name is in the labels
- WebM and MKV output, which the C2PA SDK cannot sign
- Subtitle tracks, which are left out of clips (with a note)
- A public [transparency log](docs/transparency-log-design.md) (design only)

## Documents

| Document | For |
| --- | --- |
| [C2PA profile](docs/c2pa-profile.md) | What SignMedia writes, versions, formats |
| [Chunk lineage](docs/assertions/chunk-lineage-v1.md), [packet tree](docs/merkle-profile.md) | Implementing the packet proofs |
| [Revocation](docs/revocation-policy.md) | Stolen keys, withdrawn works, expired certificates |
| [Archive format](docs/archive-profile.md) | Reading archives without SignMedia |
| [Fingerprints](docs/fingerprint-evaluation.md) | Error rates and limits |
| [Capture time](docs/capture-bounds.md) | What can be said about when something was filmed |
| [Conformance](docs/conformance-readiness.md) | Tests against other tools, steps to certification |
| [`.smed` specification](SPEC.md) | The old format |

## License

[Apache 2.0](LICENSE)
