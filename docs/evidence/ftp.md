# FTP — evidence

Text evidence from the 2027-01-01 verification round. See the index in
`docs/evidence/README.md` for the other protocols.

## What was run

Group A soak: Docker image `honeypot-machine:local`
(`sha256:1b693e3d2cd6…b164c8`), container `hp-soakA-6169`, ports
published on loopback only. Rotation ran 2027-01-01T19:31:23Z to
19:46:55Z (932 s), roughly one probe every 1–2 s across the group.
Differential: same client sequences against the honeypot and a
real vsftpd 3.0.5.

## Results

| Check | Result |
|---|---|
| Cycles probing FTP | 75 |
| Anonymous login accepted (`230`) | 75/75 |
| `SIZE /docs/backup-token.txt` | 595, stable all cycles |
| `MLST` consistent | 75/75 |
| Wrong `PASS` refused (`530`) | 18/18 tries |

Group-wide, container RSS grew from 41.4 MiB to 43.7 MiB over the
15-minute soak (bounded). Cleanup of the container was verified
after the run.

## Known divergences from the real implementation

Observed against vsftpd 3.0.5; accepted as documented deviations:

- Greeting: ours sends `(vsFTPd 3.0.3)`; the real server sends a
  plain `220 (vsFTPd 3.0.5)`. Version-string difference only.
- `LIST` owner: ours shows `ftp ftp`; the real server shows
  numeric `21 21`.
- `SIZE` varies by transfer type in the honeypot (526 in TYPE A,
  514 in TYPE I in the differential); the real server answers a
  constant. The TYPE A figure reflects CRLF conversion, which is
  protocol-correct behaviour for ASCII mode.

## Verdict

FTP was stable across 75 soak cycles (anonymous `230`, constant
`SIZE` 595, consistent `MLST`); residual differences from vsftpd
3.0.5 are limited to the greeting version, `LIST` owner form, and
TYPE-dependent `SIZE`.
