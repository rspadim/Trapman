# Whois — evidence

## What was run

- Group C soak: Docker `honeypot-machine:local`
  (`sha256:1b693e3d…b164c8`), container `hp-soakC-38512`,
  2027-01-01T19:36:11Z–19:52:14Z (963 s).
- Soak total: 847 attempts across Group C; RSS 31.68→33.34 MiB,
  stable; cleanup verified after the run.
- Probe: repeated Whois queries against the honeypot's published
  Whois port during the soak window.

## Results

- Soak: Whois 85/85 expected.
- Every expected reply (85/85) contained a `Domain Name` field.
- Presence of the field was the pass criterion for this probe
  class; its content class matched expectation in all 85 replies.
- No timeouts, connection resets, or malformed replies were
  recorded for Whois in this soak.

## Known divergences

- None observed in this soak: the `Domain Name` field was present
  in all 85 expected replies.
- No differential test against a real Whois server was run in
  this round, so byte-for-byte equivalence with a production
  Whois service is not claimed here.

## Verdict

- Pass: 85/85 replies carried `Domain Name`, as expected.
- Resource behaviour matches the group: RSS stable across the
  963 s soak and cleanup verified.
