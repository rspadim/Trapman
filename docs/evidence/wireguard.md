# WireGuard — evidence

## What was run

- Group C soak: Docker `honeypot-machine:local`
  (`sha256:1b693e3d…b164c8`), container `hp-soakC-38512`,
  2027-01-01T19:36:11Z–19:52:14Z (963 s).
- Soak total: 847 attempts across Group C; RSS 31.68→33.34 MiB,
  stable; cleanup verified after the run.
- Probes: garbage UDP datagrams and valid-shape WireGuard
  initiation messages sent to the honeypot's WireGuard port.

## Results

- Soak: WireGuard 84/84 silent-drop, as expected.
- Garbage datagrams: 77, all met silence.
- Valid-shape initiation messages: 7, all met silence.
- Total: 84/84 probes received no reply — the expected
  silent-drop behaviour for unauthenticated initiation.

## Known divergences

- A valid handshake was NOT replayed in this soak: the planted
  keys exist only inside bait configs, so the soak could not
  (and should not) complete a real handshake.
- Protocol correctness is covered elsewhere: the unit suite and
  an earlier `wg-quick` smoke test. This page claims only the
  soak result (silent drop), not a completed handshake.

## Verdict

- Pass for the soak's purpose: 84/84 silent-drop expected
  (77 garbage + 7 valid-shape initiation, all silence).
- Caveat: no valid handshake was replayed in the soak — see
  Known divergences. Handshake correctness rests on the unit
  suite and the earlier `wg-quick` smoke, not on this soak.
- Resource behaviour matches the group: RSS stable across the
  963 s soak and cleanup verified.
