# SMTP — evidence

Text evidence from the 2027-01-01 verification round. See the index in
`docs/evidence/README.md` for the other protocols.

## What was run

Group A soak: Docker image `honeypot-machine:local`
(`sha256:1b693e3d2cd6…b164c8`), container `hp-soakA-6169`, ports
published on loopback only. Rotation ran 2027-01-01T19:31:23Z to
19:46:55Z (932 s), roughly one probe every 1–2 s across the group.
Differential: the same client sequences against the honeypot and a
real Postfix 3.11.8, both built ad-hoc in alpine 3.25.1
(digest-pinned), plus the real Postfix behind the front door
(stream passthrough).

## Results

| Check | Result |
|---|---|
| Cycles probing SMTP | 75 |
| Greeting (`220`) | 75/75 |
| `STARTTLS` advertised pre-TLS | 75/75 |
| TLS upgrade + `EHLO` | ok, 75/75 cycles |
| Mail certificate fingerprint (SHA-256) equal to IMAP's | 75/75 cycles, 0 divergences |

The shared mail fingerprint began `62:5D:E9:6C:…` and ended
`…:7C` in every cycle. Group-wide, container RSS grew from
41.4 MiB to 43.7 MiB over the 15-minute soak (bounded).
Cleanup was verified.

Through the front door, the real Postfix completed
`STARTTLS`+`SASL`+`DATA` with exit 0, identical to the direct
connection — fronting broke nothing.

## Known divergences from the real implementation

Observed in the differential against Postfix 3.11.8:

- Greeting: the version text differs (the differential observed
  greeting differences in version and extension set; the
  honeypot's string is a Postfix 3.8.4-era form, the real server
  presents the current `…ESMTP Postfix` form). The greeting's
  ESMTP shape is aligned to the Postfix form in code; the
  version string is world-derived.
- `EHLO` extensions: ours advertises a subset — only
  `SIZE 2097152` — versus the real `SIZE`, `VRFY`, `ETRN`,
  `8BITMIME`, `SMTPUTF8`, `CHUNKING`.
- Pre-TLS `AUTH` now refused with `503 5.5.1` (fixed this round).
- Relay denial is present, as on the real server.

## Verdict

SMTP greeted, advertised `STARTTLS`, and upgraded cleanly in
75/75 soak cycles with a certificate identical to IMAP's; the
remaining differential gaps are the greeting version text and
the narrower `EHLO` extension set.
