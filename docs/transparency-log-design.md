# Transparency log (design only)

**Nothing here is built.** No service runs, and no result of `verify` depends on one.
This describes what a later service would need.

## Why

A status record tells you that a key was revoked, if you receive it. An issuer could show
one record to you and another to somebody else, or quietly drop one. A public log that
can only grow makes this visible.

## Design

- **Entries** are the SHA-256 of a C2PA manifest store, or a complete signed status
  record. No media, titles or names.
- **Tree**: the one from RFC 6962 (Certificate Transparency), with its SHA-256 rules
  unchanged. Existing log software could then be used, such as Trillian or Tessera.
- **Signed tree head**: size, root and time, signed by the log's key.
- **Inclusion proof**: shows that an entry is in a tree head.
- **Consistency proof**: shows that a newer tree head only added entries.
- **Witnesses**: other parties sign the tree heads they saw. Without them, a log could
  show different trees to different people.

A verifier would keep the last tree head, ask for a consistency proof to each newer one,
and accept an inclusion proof only against a head that enough witnesses signed. Files
would carry their proof, so that checks work offline.

## Threats

| Threat | Answer |
| --- | --- |
| The log leaves out a revocation | Issuers check that their entry appears within a promised time |
| The log shows different trees | Consistency proofs and witnesses |
| The log's key is stolen | Witnesses do not sign a tree that does not continue the old one |
| Somebody logs a false manifest | Logging proves only that it existed. The C2PA signature still decides |
| The log disappears | Proofs stored in files still work. Tree heads are archived |

## Privacy

Entries can never be deleted, so nothing personal may go in. A hash still lets someone
who has the file find out that and when it was logged. Logging has to be a choice for
each file, and never the default. Reasons in status records can describe people, so
issuers would log a hash of the reason instead.

## Before building it

Someone has to run it for years, choose witnesses and pay for abuse protection. Until
then, a trusted timestamp and your own status records cover the common cases.
