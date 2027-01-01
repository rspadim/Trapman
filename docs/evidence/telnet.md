# Telnet — evidence

Text evidence from the 2027-01-01 verification round. See the index in
`docs/evidence/README.md` for the other protocols.

## What was run

Group A soak: Docker image `honeypot-machine:local`
(`sha256:1b693e3d2cd6…b164c8`), container `hp-soakA-6169`, ports
published on loopback only. Rotation ran 2027-01-01T19:31:23Z to
19:46:55Z (932 s), roughly one probe every 1–2 s across the group.
No Telnet differential against a real server was run this round.

## Results

| Check | Result |
|---|---|
| Cycles probing Telnet | 75 |
| Login prompt presented | 75/75 |
| Wrong-login attempts | 25 |
| `Login incorrect` after wrong login | 25/25 |

Group-wide, container RSS grew from 41.4 MiB to 43.7 MiB over the
15-minute soak (bounded). Cleanup of the container was verified
after the run.

In other words, the Telnet listener presented its prompt on
every cycle and consistently refused the wrong-login attempts
the rotation issued, with no variation across the soak.

## Known divergences from the real implementation

None measured this round: no side-by-side differential against a
real Telnet server was performed, so behaviour beyond the prompt
and the wrong-login refusal above is not claimed here.

## Verdict

Telnet presented a login prompt in 75/75 cycles and refused all 25
wrong logins with `Login incorrect`.
