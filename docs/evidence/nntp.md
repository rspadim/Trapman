# NNTP — evidence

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
- NNTP probes in the soak: 139.
- No differential counterpart against a
  real NNTP server was run this round;
  evidence here is soak only.

## Results

- Soak: 139/139 probes as expected.
- Greeting: `200` on connect.
- `USER` answered `381`
  (password required).
- `PASS` answered `281`
  (accepted).
- `LIST` answered `215` with
  8 lines of group listings.
- No timeouts, no premature closes,
  and no unexpected responses in the
  NNTP portion of the soak.

## Known divergences

- No differential counterpart run this
  round (soak only), so article access,
  posting, group content, and error
  texts were not compared with a real
  NNTP server.
- No divergence was observed within
  the soak probes actually run:
  greeting, auth dialogue, and `LIST`
  replies were well-formed throughout.

## Verdict

Stable under the sustained soak:
139/139 expected responses, bounded
memory in the group run. This establishes
robustness of the dialogue, not
equivalence with a real news server.

Index: [evidence index](README.md).
