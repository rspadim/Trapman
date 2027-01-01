# MySQL — evidence

## What was run

- Group B soak — image: `honeypot-machine:local`,
  `sha256:1b693e3d…e2096b164c8`.
- Container: `hp-soakB-6400`.
- Window: 2027-01-01T19:33:16Z to
  2027-01-01T19:49:48Z (992 s).
- Load: 978 probes at ~1/s across the
  group; 0 unexpected responses,
  0 timeouts, 0 premature closes.
- Memory: RSS 27.07 MiB to 33.3 MiB,
  then a plateau. Cleanup verified.
- MySQL probes in the soak: 140.
- Bonus check: real `mysql` 8.0.46
  client (cached image).
- Differential: same client against
  real MariaDB/MySQL 8.0.46 and the
  honeypot; real server direct and
  through the nginx stream front door.

## Results

- Soak: 140/140 probes behaved as
  expected; the handshake was parsed
  every time.
- Wrong-password login returned
  ERR 1045 every time.
- Real client result:
  `ERROR 1045 (28000) Access denied`.
- Success path identical direct vs
  through the front door.
- Authed bad SQL: byte-identical
  error 1064 near `'SELEC BADSQL'`
  from honeypot and real server.

## Known divergences

- Greeting version is world-derived:
  observed 8.0.36 / 8.0.38 vs real
  8.0.46. Cosmetic only.
- Wrong passwords, and passwords
  correct on the real server, are
  denied with the identical 1045 shape.
- Decoy root credentials succeed by
  design (observed `root` / `letmein`
  on one instance). Seeded weak
  passwords are world-derived and vary
  by secret.

## Verdict

Closest to the real server of the three
databases tested in this round.
Remaining differences are the cosmetic
greeting version and the intended
decoy-credential acceptance.

Index: [evidence index](README.md).
