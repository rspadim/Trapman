# TDS (SQL Server wire protocol) — evidence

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
- TDS probes in the soak: 139.
- No differential counterpart against a
  real SQL Server was run this round;
  evidence here is soak only.

## Results

- Soak: 139/139 probes as expected.
- Prelogin: OK, 35-byte response,
  ×104.
- Full login with wrong credentials:
  ×35 attempts.
  - LOGINACK (accepted): ×23.
  - ERROR 18456 (login failed): ×12,
    the seeded deny path.
- No timeouts, no premature closes,
  and no unexpected responses in the
  TDS portion of the soak.

## Known divergences

- No differential counterpart against a
  real SQL Server is in this round's
  data, so accept/deny ratios here are
  honeypot behaviour only, not a
  measured difference from real TDS.
- Observed split is by design:
  accept-mostly wrong logins via
  LOGINACK, with the seeded deny
  returning ERROR 18456.
- Query execution, TDS versions beyond
  prelogin/login, and encryption
  negotiation were not exercised by
  this soak and are untested here.

## Verdict

Stable under the sustained soak:
139/139 expected responses, bounded
memory in the group run. The
accept-mostly login behaviour is the
intended decoy posture; equivalence
with a real SQL Server has not been
measured this round.

Index: [evidence index](README.md).
