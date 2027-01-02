# Memcached: real server + honeypot listener, split by port/network only

A stock memcached 1.6.29 (pinned) as the real service and the honeypot's
`memcached` listener as the decoy, on separate Docker networks. There is
no proxy/front door in this example and there cannot be an auth-based
one — see the honest model below. The split is: **real memcached is
never published** (appnet only, reached as `memcached:11211`), and the
**decoy is the only published surface** (`127.0.0.1:21112` → honeypot).

Pinned images (verified with `docker manifest inspect` before writing
this example): real `memcached:1.6.29-alpine`, index digest
`sha256:462ae4a35c26d8b66490856514c751651e63bdfd965742bbbe188fae79b32408`;
checks client `alpine:3.21` (BusyBox `nc`), index digest
`sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab`.

## Run it

```bash
docker compose -f deploy/examples/protocols/memcached/compose.yml up -d --build
docker compose -f deploy/examples/protocols/memcached/compose.yml ps
# memcached  11211/tcp                    (not published — by design)
# honeypot   127.0.0.1:21112->11211/tcp   (the decoy surface)
```

All traffic stays on the Docker networks in `compose.yml` (`appnet`,
`decoynet`) plus the honeypot's loopback publish; the services contact
nothing external. The checks use the bundled `client` profile
(`alpine:3.21`, BusyBox `nc`, on both networks, not started by a plain
`up`) — or talk to the honeypot from the host on `127.0.0.1:21112` with
any `nc`/telnet. Give the honeypot a few seconds to print
`memcached 0.0.0.0:11211` in its log.

## Prove which side answered

```bash
F="deploy/examples/protocols/memcached/compose.yml"
C="docker compose -f $F --profile checks run --rm client sh -c"

# 1. Real memcached: set on one connection, get on a SECOND one -> persists:
$C "printf 'version\r\n' | nc -w 3 memcached 11211"
# → VERSION 1.6.29
$C "printf 'set greeting 0 0 5\r\nhello\r\n' | nc -w 3 memcached 11211"
# → STORED
$C "printf 'get greeting\r\n' | nc -w 3 memcached 11211"
# → VALUE greeting 0 5 / hello / END        (separate nc = second connection)

# 2. Honeypot: fabricated version, seeded keys, minimal stats shape:
$C "printf 'version\r\n' | nc -w 3 honeypot 11211"
# → VERSION 1.6.22        (real side said 1.6.29 above; see honest model)
$C "printf 'get deploy:notes\r\n' | nc -w 3 honeypot 11211"
# → VALUE deploy:notes 0 118
#   Maintenance notes: mail schedule lives at mail.tarnwick.localhost; …
$C "printf 'get config:feature:beta-ui\r\n' | nc -w 3 honeypot 11211"
# → VALUE config:feature:beta-ui 0 3 / off / END
$C "printf 'stats\r\n' | nc -w 3 honeypot 11211"
# → STAT pid / pointer_size / rusage_user / rusage_system / uptime / time /
#   version 1.6.22 / libevent / accepting_conns / curr_connections /
#   total_connections / curr_items 6 / total_items 6 / bytes / cmd_get /
#   cmd_set / cmd_flush / cmd_delete / cmd_incr / cmd_decr / get_hits /
#   get_misses / delete_hits / evictions / limit_maxbytes / threads / END
#   (curr_items 6 = the seeded dataset; real stats has many more fields:
#    max_connections, connection_structures, slab/byte counters, …)

# 2b. Honeypot set/get — same connection AND across connections both hit
#     (its store is process-global, shared by all connections):
$C '{ printf "set sameconn 0 0 4\r\nSAME\r\n"; sleep 1; printf "get sameconn\r\n"; sleep 1; } | nc -w 3 honeypot 11211'
# → STORED / VALUE sameconn 0 4 / SAME / END
$C "printf 'set hpkey 0 0 8\r\nHPVAL123\r\n' | nc -w 3 honeypot 11211"   # conn A → STORED
$C "printf 'get hpkey\r\n' | nc -w 3 honeypot 11211"                     # conn B
# → VALUE hpkey 0 8 / HPVAL123 / END

# 3. Cross-talk guard — a key exists on exactly one side:
$C "printf 'set demo:only-real 0 0 10\r\nREALONLY42\r\n' | nc -w 3 memcached 11211"  # → STORED
$C "printf 'get demo:only-real\r\n' | nc -w 3 honeypot 11211"
# → END                                   (miss on the decoy)
$C "printf 'set demo:only-honeypot 0 0 11\r\nHONEYONLY42\r\n' | nc -w 3 honeypot 11211"  # → STORED
$C "printf 'get demo:only-honeypot\r\n' | nc -w 3 memcached 11211"
# → END                                   (miss on the real server)
```

## The honest model

**Two ports is the whole design here:** the real memcached stays
unpublished on `appnet` (`memcached:11211` for internal clients), and
the honeypot's listener is the only published memcached port. There is
no smarter front door to add later — see the first bullet for why.

- **Memcached has no auth, so no auth routing is possible.** The classic
  text protocol carries no user, password, TLS or SNI — there is nothing
  for a front door to terminate and route on (unlike the MySQL/PostgreSQL
  examples). A stream proxy could only choose by listen port, which is
  exactly what publishing the decoy port does. Separation is therefore
  **by network/port only**: public/native port → honeypot, real server
  stays un-published on `appnet` for internal clients. Anyone who can
  reach a port reaches that backend; plan accordingly.
- **Never publish real memcached beyond a trusted network — not even
  "only on the LAN".** With no authentication, anyone who can connect
  can read, write, delete and `flush_all` every key; this example does
  not publish the real server even on loopback (checks go through the
  `client` container). Treat reachability as full compromise of the
  cache, and keep it off untrusted networks entirely.
- **Honeypot semantics (verified above, from `src/net/memcached.js`):**
  one bounded in-memory store (max 1000 keys) **shared across all
  connections** — a `set` on one connection is visible on the next, for
  the life of the process; nothing is written to disk, and a restart
  re-seeds. It boots with **6 seeded keys** (`session:<login>:<id>`,
  `cache:user:<id>`, `product:<SKU>`, `counter:<sys>:hits`, plus the two
  fixed-name keys used above, `deploy:notes` and
  `config:feature:beta-ui`); `flush_all` clears seeded keys too.
  Client-stored values never reach events/captures (command/key/result
  and lengths only).
- **Version difference is the tell worth teaching:** real `1.6.29` vs
  honeypot `1.6.22` (`version` and `STAT version` agree with each other
  on both sides). The honeypot fabricates a patch in `1.6.21`–`1.6.29`;
  with this example's fixed `TRAP_SECRET`
  (`example-memcached-fixed-secret-0000001`) it deterministically lands
  on `1.6.22` and the seeded values above, every restart. Anyone can
  rebuild the same decoy from that public value — correct for a demo;
  a real deployment uses a private, high-entropy secret.
- The `client` container joins both networks only so the checks can
  reach each side from inside Docker; it is profile-gated (`checks`)
  and is not a proxy — it routes nothing between the networks.

## Tear down

```bash
docker compose -f deploy/examples/protocols/memcached/compose.yml down -v
```

## Evidence (verified live)

- Real: `VERSION 1.6.29`; `set greeting` on connection A → `STORED`, `get greeting` on connection B → `hello` (persists across connections).
- Honeypot: `VERSION 1.6.22` (fixed example secret), `stats` shows the seeded set (`curr_items 6`), seeded key `deploy:notes` readable, `config:feature:beta-ui` → `off`; SET/GET work and are shared across connections, not disk-persistent.
- Cross-talk: a key set only on the real side misses (`END`) on the honeypot, and vice versa.
