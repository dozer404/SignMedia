# Revocation and old signatures

What to do when a key is stolen, a certificate expires, or a work is withdrawn, and how
`verify` judges older files.

## Two sources

| Source | About | Who says so |
| --- | --- | --- |
| OCSP response | A signer's certificate | The authority that issued it |
| SignMedia status record | A key, a capture device or a single work | You, or an issuer you name |

Status records exist because certificates have no way to speak about devices or single
works. They never override the certificate authority.

**OCSP.** Give a stored response to `sign` with `--ocsp-response`, and it stays in the
file for offline checks. With `"allow_network": true`, `verify` asks the authority. The
SDK looks at OCSP only if `signer_anchors` is set.

**Status records.** Make them with your own key, and tell verifiers to accept it:

```bash
signmedia gen-key --private issuer.priv --public issuer.pub
signmedia verify --json --input clip.mp4          # shows "key_id" and manifest "label"
signmedia status-record --domain signer-key --subject sha256:... --status revoked \
  --reason "Laptop stolen" --effective-at 2026-05-01T00:00:00Z \
  --key issuer.priv --output status.json
```

```json
{
  "signer_anchors": ["roots/company.pem"],
  "tsa_anchors": ["roots/tsa.pem"],
  "status_records": ["status.json"],
  "status_issuers": [{ "key": "<contents of issuer.pub>", "domains": ["signer-key", "asset"] }],
  "status_policy": "permissive",
  "status_max_age_days": 30
}
```

`--domain asset` withdraws one work, by its manifest label. `device` is for
[capture devices](experiments/capture-attestation.md). `--effective-at` is when the key
was **stolen**, not when you noticed.

## States

| State | Meaning | `permissive` | `strict` |
| --- | --- | --- | --- |
| `good` | An authorized issuer said so, recently enough | Accept | Accept |
| `revoked` | Revoked, and no trusted time shows that the signature is older | Refuse | Refuse |
| `revoked-after-signing` | Revoked, but a **trusted** timestamp is older than that | Accept | Accept |
| `unknown` | Nobody has said anything | Accept | Refuse |
| `stale` | The last good statement expired | Accept | Refuse |
| `unavailable` | The source could not be read or reached | Accept | Refuse |

- "Accept" still shows the state in the report. Nothing is ever turned into `good`.
- `strict` needs a good OCSP response for the signer's certificate, and a good record for
  devices. Works need none, since a list of all good works would be useless.
- Refused files are `policy-failed`, with exit code 3. `content_integrity` stays
  `verified`, because the content is still what was signed.
- A record that is forged, or by an issuer without the right to that domain, is an error
  and makes the file fail. It is not treated as missing.
- A later `good` record does not cancel a revocation.

## Old signatures

| Trusted timestamp | Certificate now | Result |
| --- | --- | --- |
| Before it expired | Expired | Accept |
| None | Expired | Refuse |
| Before the theft | Revoked | Accept |
| After the theft, or none | Revoked | Refuse |

The signer's own clock never counts here, because a thief can set it. This is why a
timestamp server matters, and why `require_timestamp` is worth setting.

Reports hold `trust_snapshot`, the name and hash of the trust configuration with all its
certificates and records, and `times.observed`, when the check was made. An
[archive](archive-profile.md) keeps the configuration itself, so the check can be
repeated offline.

## Record format

`status.json` is a list of:

```json
{
  "record": {
    "version": 1, "domain": "signer-key", "subject": "sha256:...", "revoked": true,
    "reason": "Laptop stolen", "effective_at": "2026-05-01T00:00:00Z",
    "issued_at": "2026-05-03T09:00:00Z", "next_update": "2026-06-02T09:00:00Z"
  },
  "issuer_key": "<Ed25519 public key, hex>",
  "signature": "<hex>"
}
```

The signature is Ed25519 over `SignMedia-Status-v1`, a zero byte, and the record as
compact JSON with its fields in the order shown.
