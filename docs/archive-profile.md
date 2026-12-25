# Archive format, version 3

An archive is one `.tar` file that keeps a signed file together with everything needed to
check it later. It uses two common formats, so it stays readable without SignMedia:
[BagIt](https://www.rfc-editor.org/rfc/rfc8493) for the inventory, and CMS (RFC 5652) for
the optional signature.

Playable media is never stored in a form that needs unpacking software. The archive is
extra: `media/clip.mp4` in it is the same file you had, byte for byte.

## Layout

```
archive/
  bagit.txt, bag-info.txt         required by BagIt
  manifest-sha256.txt             SHA-256 of every file in data/
  signmedia.json                  profile name and the role of each file
  tagmanifest-sha256.txt          SHA-256 of the four files above
  tagmanifest-sha256.txt.p7s      signature over the line above (optional)
  data/
    media/<name>                  the signed media file
    c2pa/manifest-store.c2pa      a copy of its C2PA data
    report.json                   result of `verify` on the day of packing
    attachments/<name>            files given with --attach
    trust/trust.json              trust configuration, with paths that fit the archive
    trust/<n>-<name>              root certificates and status records it names
```

The C2PA data already holds certificates, timestamps and OCSP responses, so they are not
listed again. Attach the original recording or an old `.smed` file with `--attach`.

`signmedia.json` has `profile` (`signmedia-archive-v3`), `media` and `files`, a list of
`path` and `role`. Roles are `signed-media`, `c2pa-manifest-store`,
`validation-report-at-packing`, `attachment`, `trust-material` and `trust-configuration`.

The tag manifest covers the payload manifest, which covers the data. So the one signature
covers everything, and it is **not** the signature on the media.

## Check one without SignMedia

```bash
tar -xf clip.tar && cd archive
sha256sum -c manifest-sha256.txt tagmanifest-sha256.txt
openssl cms -verify -binary -inform DER -in tagmanifest-sha256.txt.p7s \
  -content tagmanifest-sha256.txt -CAfile root.pem -purpose any -out /dev/null
```

Then check `data/media/...` with any C2PA tool.

## Rules for readers

- Refuse absolute paths, `..`, links, special files, names that differ only in case, and
  more than one top directory.
- Refuse files that are missing, changed, listed twice, or in `data/` but not listed.
- Files outside `data/` that the tag manifest does not list are kept and reported. They
  let later versions add evidence. Nothing vouches for them.
- Refuse a `profile` that you do not know.
- At most 10,000 files, and 16 MiB for each file outside `data/`. Media has no limit, and
  is read as a stream.

`archive-unpack` writes nothing unless every check passed, and only into a new directory.

| Situation | `archive-verify` |
| --- | --- |
| Complete, no signature, no `--trust` | `valid`. A note says that a change to files *and* inventory would go unnoticed |
| Complete, but unsigned or signed by a stranger, with `--trust` | `policy-failed` |
| Anything changed or missing, or a bad signature | `invalid` |

## Trust

A trust configuration inside an archive says what the packer believed. It is not a reason
for you to believe it. Use your own `trust.json`, or check that the archive was signed by
someone you trust before you use the one inside.

## Older archives

Before version 3, `archive-pack` wrote one JSON file. `archive-verify` and
`archive-unpack` still read those. They had no signature, so their checksums only find
accidents.
