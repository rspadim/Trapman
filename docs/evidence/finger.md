# Finger — evidence

## What was run

- Group C soak: Docker `honeypot-machine:local`
  (`sha256:1b693e3d…b164c8`), container `hp-soakC-38512`,
  2027-01-01T19:36:11Z–19:52:14Z (963 s).
- Soak total: 847 attempts across Group C; RSS 31.68→33.34 MiB,
  stable; cleanup verified after the run.
- Probes: Finger queries for a known planned user and for an
  unknown user expected not to exist.

## Results

- Soak: Finger 85/85 expected.
- Known-plan user: 43 replies, matched the expected planned-user
  response class.
- Unknown user: 42 replies, matched the expected
  does-not-exist response class.
- The two classes stayed distinct across the whole soak: known
  plans were never answered as missing, nor the reverse.
- No timeouts, resets, or wrong-class replies were recorded.

## Known divergences

- None observed in this soak: known and unknown users returned
  their expected, distinct response classes in all 85 probes.
- No differential test against a real Finger server was run in
  this round, so equivalence beyond response class is not
  claimed here.

## Verdict

- Pass: 85/85 expected (43 known-plan, 42 unknown-does-not-exist).
- Resource behaviour matches the group: RSS stable across the
  963 s soak and cleanup verified.
