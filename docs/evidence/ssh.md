# SSH — evidence

Text evidence from the 2027-01-01 verification round. See the index in
`docs/evidence/README.md` for the other protocols.

## What was run

Group A soak: Docker image `honeypot-machine:local`
(`sha256:1b693e3d2cd6…b164c8`), container `hp-soakA-6169`, ports
published on loopback only. Rotation ran 2027-01-01T19:31:23Z to
19:46:55Z (932 s), roughly one probe every 1–2 s across the group.
No SSH differential against a real OpenSSH server was run this round.

## Results

| Check | Result |
|---|---|
| Cycles probing SSH | 76 |
| Banner received (`banner_ok`, `SSH-2.0-…`) | 76/76 |
| Timeouts | 0 |
| Resets | 0 |
| Errors / unexpected responses | 0 |

Group-wide, container RSS grew from 41.4 MiB to 43.7 MiB over the
15-minute soak (bounded). Cleanup of the container was verified
after the run.

In other words, the SSH listener answered every probe in the
rotation with the same well-formed banner class and never
dropped, reset, or stalled a connection during the soak.

## Known divergences from the real implementation

None measured this round: no side-by-side differential against a
real SSH server was performed, so banner-version and handshake
details beyond the `SSH-2.0-…` shape above are not claimed here.

## Verdict

SSH presented a stable, correct banner in 76/76 soak cycles with no
timeouts, resets, or unexpected responses.
