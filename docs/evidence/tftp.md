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

## Update 2027-01-02 — conntrack helper fix (in-network verified)

Root cause found after the soak above: the entrypoint's egress
`OUTPUT DROP` ate every transfer reply, because the first packet
from a fresh ephemeral TID socket is a NEW conntrack flow (not
ESTABLISHED/RELATED) and no `nf_conntrack_tftp` expectation existed.
Fix in `docker/entrypoint.sh`: a raw `PREROUTING … udp --dport 69 -j
CT --helper tftp` rule (IPv4 and IPv6, warn-only if the module is
unavailable) creates a narrow RELATED expectation for exactly the
reply flow. (Round-3 deploy audit briefly shipped an `-i ! lo`
restriction that xtables-nft in the image rejects; reverted and
re-proven live — see the commit history.)

Disposable internal-bridge proof (2027-01-02, audit round 2):
RRQ `config.txt` completed — 3 DATA blocks / 1257 B via an ephemeral
TID; WRQ upload completed (ACK0 + 3 DATA); unsolicited outbound
UDP/TCP from the honeypot still produced zero arrivals at a probe
listener (egress DROP counters moved). In-network delivery: PASS.

What does NOT change: the published-port caveat above. The Docker
Desktop NAT return path for ephemeral TID ports was not re-proven,
so published-port delivery remains unverified. The 24 h soak that
was running predates this fix (old image) and its TFTP loader
buckets stay error-classified — do not cite that soak for TFTP.
