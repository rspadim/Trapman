# DNS: real BIND 9 authoritative server + honeypot DNS listener, split by resolver address

A real BIND 9 (pinned by digest) serving `example.test` authoritatively
(`named.conf` + `db.example.test` in this folder) and the honeypot's `dns`
listener with `TRAP_DOMAIN=example.test` — the **same zone name** — on
segmented networks. There is no proxy/front door and there cannot be an
auth-based one: DNS carries no credential or SNI to route on. The split is
by resolver address (port/IP) only:

| Service | Image | Network | Published? |
|---|---|---|---|
| `dns-real` | `internetsystemsconsortium/bind9:9.20@sha256:1b79…` | `appnet` (alias `dns-real`) | `127.0.0.1:15354` → 53 udp+tcp (loopback, for the checks) |
| `honeypot` | repo-root build, `HP_PROTOCOLS=dns`, `TRAP_DOMAIN=example.test` | `decoynet` (alias `honeypot`) | `127.0.0.1:15353` → 53 udp+tcp (the decoy surface) |
| `client` (profile `checks`) | same BIND image (ships `dig`) | both | no |

Pinning, verified before writing this example: `internic/bind9` does not
exist on Docker Hub, and there is no exact `9.20.x-alpine` tag — the
official ISC repo `internetsystemsconsortium/bind9` publishes only the
rolling channel tags `9.18` / `9.20` / `9.21` (Hub API). So `9.20` is
pinned **by digest**:
`sha256:1b79cac9c1f83c459a0171dd62130f2b195807afa192e9b4287cb67f07b84aed`
(= BIND 9.20.32, `named -V` / `dig -v` inside the image; verified with
`docker buildx imagetools inspect`, via a registry mirror while docker.io
returned 429 unauthenticated rate-limit — the digest is identical on
Docker Hub). The image itself ships `dig`, `named-checkconf` and
`named-checkzone`, so the checks client is that same image with its
`named` entrypoint overridden to `dig` — no separate bind-tools image and
no `apk` fetch. BIND runs authoritative-only (`recursion no`;
`allow-transfer { none; }`) and contacts nothing external.

## Run it

```bash
docker compose -f deploy/examples/protocols/dns/compose.yml up -d --build
docker compose -f deploy/examples/protocols/dns/compose.yml ps
# dns-real   127.0.0.1:15354->53/udp, 127.0.0.1:15354->53/tcp
# honeypot   127.0.0.1:15353->53/udp, 127.0.0.1:15353->53/tcp
```

If host port 15353 is taken (e.g. by a root-compose honeypot, which also
defaults to 15353), start with
`DNS_HONEYPOT_PORT=15363 DNS_REAL_PORT=15364 docker compose … up -d --build`
and use those ports in the host-form checks below.

## Prove which side answered

Inside Docker the checks client reaches each side by its service alias on
port 53 (`@dns-real` on `appnet`, `@honeypot` on `decoynet`). From a host
with `dig` installed the same checks are
`dig @127.0.0.1 -p 15354 …` (real) and `dig @127.0.0.1 -p 15353 …`
(honeypot). Expected outputs (header/answer lines; ids, cookies and query
times vary):

```bash
F="deploy/examples/protocols/dns/compose.yml"
C="docker compose -f $F --profile checks run --rm client"

# 1. www.example.test A — real: one authoritative A. Honeypot: a
#    CNAME→apex chain to a fabricated 10.x address (TTL 300, and the
#    fabricated values are fixed by the demo TRAP_SECRET in compose.yml):
$C @dns-real  www.example.test A +short   # → 192.0.2.10
$C @honeypot www.example.test A +short   # → example.test.  /  10.223.44.54
$C @honeypot www.example.test A +tcp +short  # → same CNAME chain over TCP

# 2. NXDOMAIN inside the zone — both NXDOMAIN with an SOA in authority
#    (real serial 2027010101 / admin@; honeypot serial 2026122011 / hostmaster@):
$C @dns-real  nope.example.test A   # status: NXDOMAIN, flags: qr aa rd, ANSWER: 0, AUTHORITY: 1 (SOA)
$C @honeypot nope.example.test A   # status: NXDOMAIN, flags: qr aa rd, ANSWER: 0, AUTHORITY: 1 (SOA)

# 3. Out-of-zone — REFUSED on both (neither recurses; aa=0 on both):
$C @dns-real  outside.test A        # status: REFUSED, flags: qr rd, ANSWER: 0
$C @honeypot outside.test A         # status: REFUSED, flags: qr rd, ANSWER: 0

# 4. AXFR — refused on both (`; Transfer failed.` from dig; raw TCP flags
#    0x8105 real / 0x8505 honeypot = qr+rd+REFUSED rcode 5, aa differs):
$C @dns-real  example.test AXFR
$C @honeypot example.test AXFR

# 5. ANY over UDP — dig defaults ANY to TCP, so force UDP with
#    +notcp +ignore. Real BIND answers minimally (4 records: SOA, both NS,
#    MX; no TC). The honeypot truncates: TC set, ANSWER: 0 on UDP (over
#    TCP it returns 8 fabricated records: A/AAAA/NS×2/SOA/MX/TXT×2):
$C @dns-real  example.test ANY +notcp +ignore  # NOERROR, flags: qr aa rd,    ANSWER: 4
$C @honeypot example.test ANY +notcp +ignore  # NOERROR, flags: qr aa tc rd, ANSWER: 0

# 6. EDNS version 1 — BADVERS on both (+noednsnegotiation shows the raw
#    status instead of dig's automatic EDNS-0 retry; without it dig
#    prints `;; BADVERS, retrying with EDNS version 0.` then succeeds):
$C @dns-real  www.example.test A +edns=1 +noednsnegotiation  # status: BADVERS, flags: qr rd (aa=0)
$C @honeypot www.example.test A +edns=1 +noednsnegotiation   # status: BADVERS, flags: qr aa rd
```

## The honest model

- **Split by resolver address only.** A client uses whichever resolver IP
  and port it is configured with; there is no per-query routing here. Point
  a client at the decoy resolver and it gets fiction for exactly the names
  the real server owns (`www` becomes a CNAME to the apex and a fabricated
  `10.x` address), because `TRAP_DOMAIN=example.test` gives the honeypot
  the same zone name.
- **Production shape:** publish **only the decoy resolver port** to the
  untrusted side and keep the real resolver on the LAN/trusted network
  only — never publish a recursive/real resolver to an untrusted network
  (cache-poisoning and amplification surface). This example publishes the
  real one on loopback only, solely so the checks can reach it from the
  host.
- Both sides refuse what they must: out-of-zone queries and AXFR are
  REFUSED on both (BIND by `recursion no` + `allow-transfer { none; }`,
  the honeypot by plan), and in-zone misses are NXDOMAIN with SOA on both.
  The tells are in the answers: the honeypot's CNAME chain and `10.x`/
  `fd00::` fabrication, TTL 300 vs 3600, its generated SOA serial and
  `hostmaster@`, minimal-ANY vs truncated-UDP ANY, and BADVERS with the
  AA bit set.
- The honeypot world is pinned by the fixed demo `TRAP_SECRET` in
  `compose.yml`, so the fabricated values above are reproducible. Anyone
  can rebuild the same decoy from that public value — correct for a demo;
  a real deployment uses a private, high-entropy secret.
- The `client` container joins both networks only so the checks can reach
  each side from inside Docker; it is profile-gated (`checks`) and routes
  nothing between the networks.

## Tear down

```bash
docker compose -f deploy/examples/protocols/dns/compose.yml down -v
```

## Evidence (verified live)

Same `dig` queries against @real (BIND 9.20.32, `:15354`) and @honeypot (`:15353`):

- `www A`: real `192.0.2.10` (single A) vs honeypot CNAME→apex + invented A (fingerprint, documented).
- `nope.example.test`: NXDOMAIN + SOA on both.
- `outside.test`: REFUSED on both.
- AXFR: refused on both (`Transfer failed`); flags differ in `aa` (cosmetic).
- ANY over UDP: real answers its 4 records; honeypot truncates post-fix (TC, small answer) — TCP returns its fabricated set.
- EDNS version 1: BADVERS on both (honeypot fixed this round).
