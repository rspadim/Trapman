# PostgreSQL — evidence

## What was run

- Differential test this round, plus a
  dedicated 31-minute wire soak of the
  listener on its own (1,844 probes:
  SSLRequest 369 → all `S`, GSSENCRequest
  369 → all `N`, Startup+MD5 wrong password
  553 → all `E` with 28P01, garbage frames
  369 and idle connects 184 survived;
  0 timeouts/resets/malformed; RSS
  72.7 → 77.1 MB; close in 2 ms).
- Real server: PostgreSQL 16.16 via the
  ECR mirror; honeypot pre-fix build
  observed first, fixes re-checked.
- Front door: nginx stream. Same client
  and operations against real, honeypot,
  and fronted real server.

## Results

- Success paths identical direct vs
  through the stream front door.
- Pre-fix honeypot sent FATAL twice
  for one failed login. Fixed: single
  FATAL, plus an idempotence guard.
- Pre-fix honeypot fabricated a row
  for a SELECT from an unknown table.
  Fixed: error 42P01 with position.
- Common/decoy passwords accepted by
  design, including `password`,
  `admin`, and `root`.
- Non-decoy wrong passwords still
  fail, e.g. `zabbix123`.

## Known divergences

- Any database name in the startup packet is accepted (real PostgreSQL
  refuses unknown databases with FATAL 3D000). Deliberate breadth for a
  decoy: probing clients land on the persona instead of an early error.
  Found by the stock-client audit (2027-01-02), kept by design.
- FIXED this round — duplicate FATAL:
  now a single FATAL with an
  idempotence guard against repeats.
- FIXED this round — unknown-table
  SELECT: now returns 42P01 with
  position instead of a fabricated row.
- Intended decoy breadth: common and
  seeded passwords succeed by design.
  This is behaviour, not a defect;
  arbitrary wrong passwords still fail.
- SSLRequest answered `S` and TLS
  succeeded where the test real server
  had SSL off and answered `N`. The
  fingerprint therefore depends on the
  real server's TLS configuration.
- Version string is fabricated:
  observed 17.2 vs real 16.16.

## Verdict

Wire success behaviour matches the real server
through the front door. Both pre-fix structural
defects were fixed this round; remaining
differences are intended decoy breadth, the
TLS-config-dependent fingerprint, and the
fabricated version string.

Index: [evidence index](README.md).
