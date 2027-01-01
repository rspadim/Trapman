# Ident — evidence

## What was run

- Group C soak: Docker `honeypot-machine:local`
  (`sha256:1b693e3d…b164c8`), container `hp-soakC-38512`,
  2027-01-01T19:36:11Z–19:52:14Z (963 s).
- Soak total: 847 attempts across Group C; RSS 31.68→33.34 MiB,
  stable; cleanup verified after the run.
- Probes: well-formed Ident queries and garbage input, to check
  both the USERID and ERROR response paths.

## Results

- Soak: Ident 85/85 expected.
- Well-formed queries: 43 replies, each `USERID` as expected.
- Garbage input: 42 replies, each `ERROR` as expected.
- The two classes never crossed: well-formed queries never drew
  `ERROR`, and garbage never drew a fabricated `USERID`.
- No timeouts, resets, or replies outside the expected classes
  were recorded.

## Known divergences

- None observed in this soak: valid queries returned `USERID`
  and garbage returned `ERROR`, in all 85 probes.
- No differential test against a real Ident server was run in
  this round, so equivalence beyond response class is not
  claimed here.

## Verdict

- Pass: 85/85 expected (43 `USERID`, 42 garbage→`ERROR`).
- Resource behaviour matches the group: RSS stable across the
  963 s soak and cleanup verified.
