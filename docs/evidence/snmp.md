# SNMP — evidence

## What was run

- Group C soak: Docker `honeypot-machine:local`
  (`sha256:1b693e3d…b164c8`), container `hp-soakC-38512`,
  2027-01-01T19:36:11Z–19:52:14Z (963 s).
- Soak total: 847 attempts across Group C; RSS 31.68→33.34 MiB,
  stable; cleanup verified after the run.
- Probes: SNMP queries with the `public` community string and
  queries with a wrong community string.

## Results

- Soak: SNMP 84/84 expected.
- `public` community: 56 queries answered OK.
- Wrong community: 28 queries produced no reply within the probe timeout — consistent with the deliberate silent drop in `src/net/snmp.js` (wrong-community), though silence alone cannot distinguish it from packet loss.
- No timeouts on the `public` path and no replies on the
  wrong-community path were recorded.

## Known divergences

- None observed in this soak: correct-community queries were
  answered and wrong-community queries were silently dropped,
  matching the expected classes in all 84 probes.
- SNMPv3 behaviour was not exercised in this round; no claim
  is made for it here.

## Verdict

- Pass: 84/84 expected (56 `public` answered OK, 28 wrong
  community silent).
- Resource behaviour matches the group: RSS stable across the
  963 s soak and cleanup verified.
