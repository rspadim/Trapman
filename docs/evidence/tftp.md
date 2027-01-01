# TFTP — evidence

## What was run

- Group C soak: Docker `honeypot-machine:local`
  (`sha256:1b693e3d…b164c8`), container `hp-soakC-38512`,
  2027-01-01T19:36:11Z–19:52:14Z (963 s).
- Soak total: 847 attempts across Group C; RSS 31.68→33.34 MiB,
  stable; cleanup verified after the run.
- Probes: TFTP read requests (RRQ) sent via the container's
  published TFTP port during the soak.
- Follow-up check: the same RRQ sent from inside the container
  network namespace.

## Results

- Soak via published port: 0/85 — every probe timed out.
- Inside the container netns: RRQ returned DATA block 1,
  516 bytes, from TID 33647. The protocol path works.
- Historically, `curl tftp` in the smoke matrix passed against
  this service.

## Known divergences

- Published-port path fails on Docker Desktop: the reply comes
  from an ephemeral TID port that is not published, so replies
  do not reach the external probe. This may also be a
  connected-mode probe-socket artifact.
- Status: protocol OK (verified inside the netns), published-port
  delivery NOT verified in this soak. Documented as a caveat,
  not a pass. No fix is claimed in this round.

## Verdict

- Caveat, not a pass: 0/85 via the published port (all timeouts).
- The TFTP implementation itself answered correctly inside the
  container netns (DATA block 1, 516 B, TID 33647).
- Anyone relying on TFTP must account for the ephemeral reply
  port: on Docker Desktop the published-port path does not
  deliver replies to external probes.
