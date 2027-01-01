# POP3 — evidence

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
| Cycles probing POP3 | 75 |
| Greeting (`+OK`) | 75/75 |
| `CAPA` contains `STLS` | 75/75 |
| Wrong `PASS` refused (`-ERR`) | 75/75 |

Group-wide, container RSS grew from 41.4 MiB to 43.7 MiB over the
15-minute soak (bounded). Cleanup was verified.

Through the front door, TLS-authenticated POP3 against the real
Dovecot exited 0, identical to the direct connection — fronting
broke nothing.

## Known divergences from the real implementation

Observed in the differential against Dovecot 2.4.5:

- Greeting stamp removed this round: ours now sends a plain
  `+OK Dovecot ready.`
- `CAPA` differs from real 2.4: ours advertises
  `EXPIRE NEVER` / `IMPLEMENTATION Dovecot 2.4.1`; the real
  server advertises `RESP-CODES` / `AUTH-RESP-CODE`. Version-era
  capability difference.
- Cleartext `USER`/`PASS` is accepted locally; a default real
  Dovecot refuses cleartext at `USER`. Accepted deviation: the
  honeypot accepts cleartext attempts for capture, and real
  deployments vary in their cleartext policy.

## Verdict

POP3 greeted and advertised `STLS` in 75/75 cycles and refused
every wrong password; known gaps are the era-specific `CAPA`
set and local cleartext acceptance, both documented above.
