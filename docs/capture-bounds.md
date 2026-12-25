# When was it filmed?

Short answer: SignMedia can show that a file existed **before** a time. It cannot show
when something was filmed, and it does not claim to.

| Report field | Comes from | Shows |
| --- | --- | --- |
| `times.claimed` | The signer's own clock | Nothing, on its own |
| `times.trusted` | A timestamp server (RFC 3161) | The signature existed at that time |
| `times.observed` | Your computer | When you ran the check |
| Statement "recorded by … (stated time …)" | `--captured-at` | Only that the signer said so |

A trusted timestamp is over the C2PA signature. A ten-year-old video that is signed today
gets a time from today.

## An interval, with a trusted device

Two timestamps **and** a capture device that signs could give an interval. The parts for
the lower end are in the library as an [experiment](experiments/capture-attestation.md).

1. **Before.** Get a timestamp token `T1` over a random value. Nobody can know this token
   earlier than its time.
2. **Capture.** The device records the content `M`. It signs a statement that contains
   `challenge = SHA-256("SignMedia-Capture-Not-Before-v1" || 0x00 || T1)` and the hash of
   `M`. So the signature is newer than `T1`.
3. **After.** Sign the file with C2PA and a timestamp `T2`. The C2PA signature covers the
   device's statement, so the statement is older than `T2`.

The device's **signature** then lies between `T1` and `T2`. A verifier must check:

- Both tokens, against its own `tsa_anchors`
- The device's signature and certificate, against its own `device_anchors`
- That the challenge comes from exactly this `T1`
- That the hash fits the media, and that `T1` is before `T2`

In code, `capture::challenge_from_timestamp` makes the challenge, and
`capture::check_not_before` checks the link. The caller has to validate `T1`. `verify`
does not report an interval.

## Why this is still not the time of filming

| Situation | Result |
| --- | --- |
| Someone films a screen that shows an old video | Interval is right, scene is old |
| The device signs what an app hands it, and the app hands it an old file | Interval is right, content is old |
| A valid token that is not linked to the statement | Refused |
| An old statement is used again for new content | Refused, since the hash differs |
| An old statement is sent to a verifier that asked with its own challenge | Refused, since each challenge works once |
| A software key was copied | Anyone can make such statements |

Only a device whose maker vouches for the whole path from sensor to signature
(`sensor-origin`) could rule out the second row. SignMedia has not been tested with one.
