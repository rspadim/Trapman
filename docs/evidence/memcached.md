# Memcached — evidence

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
- Memcached probes in the soak: 140.
- No differential counterpart against a
  real Memcached server was run this
  round; evidence here is soak only.

## Results

- Soak: 140/140 probes as expected.
- `VERSION` ×112: each returned a
  version reply and the connection
  stayed usable for the next probe.
- `stats` ×28: each returned `STAT`
  lines terminated by `END`.
- No timeouts, no premature closes,
  and no unexpected responses in the
  Memcached portion of the soak.

## Known divergences

- No differential counterpart run this
  round (soak only), so behaviour
  against a real Memcached server was
  not compared byte-for-byte.
- No divergence was observed within
  the soak probes actually run:
  `VERSION` and `stats` replies were
  well-formed for every probe.
- Anything beyond those two commands —
  storage, retrieval, eviction, slab
  behaviour — is untested in this
  round and should not be inferred
  from this page.

## Verdict

Stable under the sustained soak:
140/140 expected responses, bounded
memory in the group run. Treat as
"does not fall over", not as
"byte-identical to real Memcached" —
that comparison has not been run yet.

Index: [evidence index](README.md).
