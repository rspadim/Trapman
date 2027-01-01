# DNS — evidence

## What was run

- Group C soak: Docker `honeypot-machine:local`
  (`sha256:1b693e3d…b164c8`), container `hp-soakC-38512`,
  2027-01-01T19:36:11Z–19:52:14Z (963 s).
- Soak total: 847 attempts across Group C; RSS 31.68→33.34 MiB,
  stable; cleanup verified after the run.
- Differential: real BIND 9.20.30 vs the honeypot DNS listener,
  same queries to both; all traffic container-internal.
- Cases compared: in-zone A, TXT, NXDOMAIN, REFUSED, AXFR,
  ANY over UDP, and TCP transport.

## Results

- Soak: DNS 85/85 expected.
- A over UDP: 61; A over TCP: 12 — rcode 0, answer count 2.
- AXFR over UDP: 6; AXFR over TCP: 6 — rcode 5 (REFUSED),
  answer count 0.
- Differential matches: NXDOMAIN, REFUSED, AXFR, and TCP behaviour
  matched BIND.
- In-zone A differs in shape: BIND returns a single A record;
  the honeypot returns a CNAME+A chain. This is a fingerprint
  difference, intentionally left as-is.
- BERT case, TXT on `www`: BIND returns NODATA + SOA; the
  honeypot returns CNAME-only. Fingerprint, left as-is.

## Known divergences

- ANY over UDP, before fix (this round): BIND returned ANSWER:1;
  the honeypot returned ANSWER:9 + ADDITIONAL:7, untruncated.
  Oversized unsigned UDP answers are a fingerprint.
- FIXED this round: EDNS version > 0 now returns BADVERS, and
  non-EDNS UDP responses are capped at a true 512 bytes with the
  TC bit set. Unit-tested.
- Remaining known fingerprint: in-zone A shape (CNAME+A chain vs
  BIND single A) and the BERT TXT case above. Not fixed; noted
  here so the difference is a known, deliberate one.

## Verdict

- Soak: pass (85/85 expected), including AXFR refusal on both
  UDP and TCP.
- Differential: protocol behaviour (NXDOMAIN/REFUSED/AXFR/TCP)
  matches BIND 9.20.30.
- The ANY-over-UDP truncation fingerprint is FIXED and
  unit-tested; the remaining shape differences are documented
  fingerprints, left as-is.
