# Gopher — evidence

## What was run

- Group C soak: Docker `honeypot-machine:local`
  (`sha256:1b693e3d…b164c8`), container `hp-soakC-38512`,
  2027-01-01T19:36:11Z–19:52:14Z (963 s).
- Soak total: 847 attempts across Group C; RSS 31.68→33.34 MiB,
  stable; cleanup verified after the run.
- Probes: Gopher root-menu requests and a request for a docs
  file served by the honeypot.

## Results

- Soak: Gopher 85/85 expected.
- Root menu: 43 replies, each with the expected 9-item menu.
- Docs file: 42 replies, matched the expected file response.
- Menu item count (9) and file content class were stable across
  repeated probes; no probe degraded into an error reply.
- No timeouts, resets, or malformed replies were recorded.

## Known divergences

- None observed in this soak: root menu (9 items) and docs file
  returned the expected content classes in all 85 probes.
- No differential test against a real Gopher server was run in
  this round, so equivalence beyond these response classes is
  not claimed here.

## Verdict

- Pass: 85/85 expected (43 root-menu, 42 docs-file).
- Resource behaviour matches the group: RSS stable across the
  963 s soak and cleanup verified.
