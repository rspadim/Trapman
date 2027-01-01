# Redis — evidence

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
- Redis probes in the soak: 140.
- Differential: real Redis 7.4.2 via
  the ECR mirror, reached direct and
  through the nginx stream front door,
  compared with the honeypot using the
  same client operations.

## Results

- Soak: 140/140 probes as expected.
- `PING` before auth: `NOAUTH` ×56.
- `AUTH` with wrong password:
  `WRONGPASS` ×56.
- `INFO` before auth: `NOAUTH` ×28.
- Success path identical direct vs
  through the front door.
- Pre-fix: `SET` on one connection was
  not visible to `GET` on another.
  Fixed this round with a shared store.

## Known divergences

- FIXED this round — cross-connection
  persistence: `SET`→`GET` now persists
  across connections (shared store).
- Unknown-command error is shorter
  than real: honeypot sends
  `ERR unknown command`; real adds
  `, with args beginning with:`.
- `CLIENT LIST` output has truncated
  fields relative to real Redis.
- `INFO` version and OS fields are
  world-invented, not version-derived.
- Pre-auth and wrong-auth behaviour
  (`NOAUTH` / `WRONGPASS`) is identical.

## Verdict

Auth gating and the success path match
real Redis 7.4.2. Remaining differences
are cosmetic text/field details in
error and informational replies.

Index: [evidence index](README.md).
