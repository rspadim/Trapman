# DNS: real zone (BIND 9) + honeypot listener, fronted by CoreDNS routing by zone

A stock BIND 9 (pinned) authoritative for `example.test` and the
honeypot's `dns` listener as the decoy world `decoy.test`, behind one
published resolver: **CoreDNS on `127.0.0.1:15355`** (udp+tcp). Clients
point their resolver at the front and nothing else; the Corefile routes
each query by zone — `decoy.test` → honeypot, `example.test` → BIND,
everything else → BIND (authoritative-only, so REFUSED). Neither backend
is published: BIND sits on `appnet`, the honeypot on `decoynet`, and only
the front straddles both (plus `edge`, where the checks client lives).

Pinned images (verified with `docker manifest inspect` before writing
this example; pulled via the Google Docker Hub mirror `mirror.gcr.io`,
whose digests are identical to the canonical `docker.io` ones, because
unauthenticated Hub pulls are rate-limited and fail with 429 on shared
hosts): BIND `internetsystemsconsortium/bind9:9.20`,
index digest `sha256:1b79cac9c1f83c459a0171dd62130f2b195807afa192e9b4287cb67f07b84aed`
(reports BIND 9.20.32 in-container); front `coredns/coredns:1.12.1`,
index digest `sha256:e8c262566636e6bc340ece6473b0eed193cad045384401529721ddbe6463d31c`;
checks client `alpine:3.21`, index digest
`sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab`.
Note: `internic/bind9` does not exist on Docker Hub (the hub API 404s
it) — `internetsystemsconsortium/bind9` is ISC's own official image
and the one used here.

## Run it

```bash
docker compose -f deploy/examples/protocols/dns-coredns/compose.yml up -d --build
docker compose -f deploy/examples/protocols/dns-coredns/compose.yml ps
# bind      53/tcp, 53/udp                 (not published — by design)
# honeypot  53/tcp, 53/udp, …              (not published — by design)
# front     127.0.0.1:15355->53/tcp, 127.0.0.1:15355->53/udp  (THE resolver)
```

All traffic stays on the Docker networks in `compose.yml` plus the
front's loopback publish. There is no external resolver anywhere — no
`8.8.8.8`-style forwarder in the Corefile, in `bind/named.conf`, or on
any service — and the services contact nothing off-host. Give it a few
seconds after `up` (the honeypot applies its egress DROP, BIND loads
the zone), then run the checks. Two ways to ask, both against the
front only:

- **Host dig** (any OS with dig): `@127.0.0.1 -p 15355`.
- **In-network client** (profile `checks`, BusyBox `nslookup`, on `edge`
  only — it never reaches a backend directly):
  `docker compose -f deploy/examples/protocols/dns-coredns/compose.yml --profile checks run --rm client nslookup -type=A www.example.test front`

## Prove which side answered

```bash
# 1. Real zone via BIND (bind/zones/example.test.zone):
dig @127.0.0.1 -p 15355 www.example.test A +short
# → 192.0.2.10
dig @127.0.0.1 -p 15355 mail.example.test A +short
# → 192.0.2.20

# 2. Decoy world via the honeypot (TRAP_DOMAIN=decoy.test; www is an
#    alias of the apex there):
dig @127.0.0.1 -p 15355 www.decoy.test A
# → status: NOERROR, flags: qr aa rd
#   www.decoy.test.  <ttl>  IN  CNAME  decoy.test.
#   decoy.test.      <ttl>  IN  A      10.26.44.54
dig @127.0.0.1 -p 15355 decoy.test A +short
# → 10.26.44.54

# 3. Unknown zone falls through the root block to BIND, which is
#    authoritative-only and refuses recursive/unknown queries:
dig @127.0.0.1 -p 15355 outside.test A
# → status: REFUSED

# 4. Zone transfer against the decoy (TCP, as AXFR always is):
dig @127.0.0.1 -p 15355 decoy.test AXFR
# → status: REFUSED        ; Transfer failed (dig reports: refused)
```

`docker compose -f deploy/examples/protocols/dns-coredns/compose.yml logs front`
shows every routed query (`"A IN www.example.test. udp …" NOERROR qr,aa,rd`,
`… REFUSED`), which is the fastest way to confirm the zone split from
the front's side. The honeypot answer in (2) is deliberately unlike a
real zone file: a seeded RFC1918 address (`10.26.44.54` with this
example's fixed `TRAP_SECRET`; another secret, another address), the
`www`→apex CNAME alias, and a small answer delay — see `src/net/dns.js`.

## The honest model

- **Routing by qname is native to DNS, so no extra proxy is needed.**
  Every query carries the name being resolved; CoreDNS picks the
  server block by longest zone suffix and its `forward` plugin proxies
  udp+tcp. That replaces the stream/L7 front door the other protocols
  need to share one address — here one published resolver port serves
  both worlds because the *zone in the question* is the routing key.
  The same split in production: publish the front (loopback here; a
  real IP/port only on a dedicated VM/VLAN), keep BIND authoritative
  for the real zones, and add decoy zones to the Corefile pointing at
  the honeypot. Never add a public upstream forwarder to make the
  demo "resolve the internet" — that would punch the honeypot's
  isolation model and leak the decoy/real split to a third party.
- **Resolver split, not port split.** Clients are configured with one
  resolver (the front). BIND and the honeypot are unreachable except
  through it, and the front only forwards the zones listed in the
  Corefile. BIND runs `recursion no` (`bind/named.conf`): it answers
  for `example.test` and REFUSES everything else, including transfers
  (`allow-transfer { none; }`). The honeypot likewise refuses
  out-of-zone names, AXFR/IXFR (check 4), bad classes and malformed
  packets rather than inventing answers for them.
- **Static backend IPs are a CoreDNS 1.12 constraint, not a style
  choice.** Its `forward` plugin accepts only IP addresses (or a file
  of them) and rejects service names with
  `not an IP address or file: "bind:53"`. Hence the pinned subnets and
  addresses in `compose.yml` (bind `10.253.250.10`, honeypot
  `10.253.251.10`) echoed in the Corefile. If `10.253.250.0/24`–`252.0/24`
  collides with a route on your host, change all three files together.
  (Also note the front deliberately has no `cap_drop`: the coredns
  binary's file capability makes `exec` fail with `operation not
  permitted` under a dropped bounding set; the
  `ip_unprivileged_port_start: 0` sysctl is what lets its nonroot user
  bind port 53.)
- **Honeypot semantics (verified above, from `src/net/dns.js`):**
  `TRAP_DOMAIN=decoy.test` defines its world; the apex and its host
  aliases answer `NOERROR` with seeded private addresses, unknown
  in-zone names get `NXDOMAIN` with the zone SOA, and AXFR/IXFR get
  `REFUSED`. The fixed example `TRAP_SECRET`
  (`example-dns-fixed-secret-00000001`) pins the seeded address above
  deterministically — anyone can rebuild the same decoy from it, which
  is correct for a demo; a real deployment uses a private secret.
- **The checks client is not a shortcut.** It joins `edge` only, so it
  can prove the front answers for both worlds but cannot bypass the
  front to either backend. For the AXFR check use a real `dig` (or any
  TCP DNS client) against the loopback publish; BusyBox `nslookup`
  cannot do zone transfers.

## Tear down

```bash
docker compose -f deploy/examples/protocols/dns-coredns/compose.yml down -v
```

## Evidence (verified live)

Through the CoreDNS front on `127.0.0.1:15355` (host client):

1. `www.example.test A` → `192.0.2.10`, NOERROR `aa` (real zone via BIND; `mail` → `192.0.2.20`).
2. `www.decoy.test A` → honeypot CNAME `decoy.test` + invented A; apex likewise.
3. `outside.test A` → REFUSED (BIND authoritative-only via root block).
4. `AXFR decoy.test` (TCP) → REFUSED.
