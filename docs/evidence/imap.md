# IMAP — evidence

Text evidence from the 2027-01-01 verification round. See the index in
`docs/evidence/README.md` for the other protocols.

## What was run

Group A soak: Docker image `honeypot-machine:local`
(`sha256:1b693e3d2cd6…b164c8`), container `hp-soakA-6169`, ports
published on loopback only. Rotation ran 2027-01-01T19:31:23Z to
19:46:55Z (932 s), roughly one probe every 1–2 s across the group.
Differential: the same client sequences against the honeypot and
a real Dovecot 2.4.5, both built ad-hoc in alpine 3.25.1
(digest-pinned), plus the real Dovecot behind the front door
(stream passthrough).

## Results

| Check | Result |
|---|---|
| Cycles probing IMAP | 75 |
| Greeting (`* OK`, with `STARTTLS`) | 75/75 |
| `CAPABILITY` answered | 75/75 |
| `NOOP` → `OK` | 75/75 |
| Wrong `LOGIN` → tagged `NO`/`BAD` (never `OK`) | 75/75 |
| `STARTTLS` upgrade | ok, 75/75 cycles |
| Mail certificate fingerprint (SHA-256) equal to SMTP's | 75/75 cycles, 0 divergences |

The shared mail fingerprint began `62:5D:E9:6C:…` and ended
`…:7C` in every cycle. Group-wide, container RSS grew from
41.4 MiB to 43.7 MiB over the 15-minute soak (bounded).
Cleanup was verified.

Through the front door, TLS-authenticated IMAP against the real
Dovecot exited 0, identical to the direct connection — fronting
broke nothing.

## Known divergences from the real implementation

Observed in the differential against Dovecot 2.4.5:

- Update 2027-01-02 (stock-client audit): legacy FETCH items
  `RFC822.HEADER` and `RFC822.TEXT` are now accepted (answered as
  `BODY[HEADER]` / `BODY[TEXT]`, non-peek-flag-free like PEEK forms)
  instead of `BAD Unknown FETCH item`; verified with `imaplib`.

- Pre-TLS `CAPABILITY` now includes `LOGINDISABLED` + `SASL-IR`
  (fixed this round).
- Wrong `LOGIN` draws a slow tagged `NO [AUTHENTICATIONFAILED]`;
  a real Dovecot requiring TLS answers cleartext `LOGIN` with
  `NO [PRIVACYREQUIRED]`. Ours answers plain `LOGIN` according
  to its own post-/pre-TLS design.
- Capability set differs from the Dovecot 2.4 era (version-era
  differences, as with POP3).

## Verdict

IMAP greeted with `STARTTLS` advertised, answered `CAPABILITY`
and `NOOP`, and never accepted a wrong login in 75/75 cycles;
its certificate matched SMTP's every cycle.
