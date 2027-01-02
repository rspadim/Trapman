# MQTT — evidence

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
- MQTT probes in the soak: 140.
- No differential counterpart against a
  real MQTT broker was run this round;
  evidence here is soak only.

## Results

- Soak: 140/140 probes as expected.
- `CONNECT` answered with CONNACK
  bytes `20 02 00 00` (return code 0,
  no session present) every time.
- QoS 0 `PUBLISH` packets were accepted
  without error or disconnect.
- `PINGREQ` was answered with
  `PINGRESP` as expected.
- No early close by the server in any
  probe; sessions stayed open until
  the probe ended them.

## Known divergences

- Update 2027-01-02 (stock-client audit R2): publishes were acked but
  never delivered to subscribers — fixed: live QoS0 fanout to matching
  subscribers of the same listener instance is now implemented (no
  retained-message store; retained publishes are not replayed on
  SUBSCRIBE). Round-3 hardening added: QoS2 fanout deferred until
  PUBREL, spec-4.7.2 `$SYS` isolation for wildcard-first filters,
  malformed filters SUBACK-failed (0x80), and a per-subscriber
  backpressure cap so a non-reading subscriber cannot grow memory.
- No differential counterpart run this
  round (soak only), so broker-specific
  behaviour — retained messages, QoS 1/2
  flows, wills, topic ACLs — was not
  compared with a real broker.
- No divergence was observed within
  the soak probes actually run:
  CONNACK, PUBLISH handling, and
  keepalive replies were all correct
  in form and timing.

## Verdict

Stable under the sustained soak:
140/140 expected responses, no
premature closes, bounded memory in
the group run. Wire-identical claims
against a real broker await a
differential run that has not happened.

Index: [evidence index](README.md).
