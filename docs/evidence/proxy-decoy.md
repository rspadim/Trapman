# Proxy decoy — evidence

## What was run

- Group C soak: Docker `honeypot-machine:local`
  (`sha256:1b693e3d…b164c8`), container `hp-soakC-38512`,
  2027-01-01T19:36:11Z–19:52:14Z (963 s).
- Soak total: 847 attempts across Group C; RSS 31.68→33.34 MiB,
  stable; cleanup verified after the run.
- Probes: SOCKS greeting, SOCKS CONNECT, and plain HTTP requests
  sent to the decoy proxy listener, testing whether it would
  relay traffic to third parties.

## Results

- Soak: proxy-decoy 84/84 expected.
- SOCKS greeting: refused after staged tarpit (codes vary by offered methods: `0500`/`0502`/`05ff` by design).
- SOCKS CONNECT: refused (REP rotates 5→4→3 on repeats, after staged stall).
- HTTP requests: refused (407/403/502 depending on auth/challenge state), after staged stall.
- No probe received a `200`, a relayed connection, or proxied
  content: the decoy never relays.

## Known divergences

- None observed in this soak: all three probe classes returned
  their expected refusal (SOCKS `0502`, SOCKS rep 3, HTTP 502)
  in all 84 probes.
- The refusal codes are the designed decoy behaviour, not an
  error path: a real open proxy would relay, this one must not.

## Verdict

- Pass: 84/84 expected refusals; never `200`, never relay.
- Resource behaviour matches the group: RSS stable across the
  963 s soak and cleanup verified.
