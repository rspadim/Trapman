# Redis: real server + honeypot listener behind an AUTH router

A real Redis 7.4.2 (pinned) and the honeypot's Redis listener on segmented
networks, with the custom RESP AUTH router from
[`tools/mitm/redis/`](../../../../tools/mitm/redis/README.md) as the only
front door. Neither backend publishes a port; the router publishes
`127.0.0.1:16379`. The router decides on the **first** command: a first
`AUTH` matching its users file goes to the real Redis, everything else
(wrong AUTH, or a first command that is not AUTH) goes to the honeypot.
All bytes — the AUTH included — are replayed verbatim, so each backend
still validates the credential itself.

| Service | Image | Network | Published? |
|---|---|---|---|
| `redis` | `redis:7.4.2-alpine` | `appnet` (alias `redis`) | no |
| `honeypot` | repo-root build, `HP_PROTOCOLS=redis` | `decoynet` (alias `honeypot`) | no |
| `router` | `node:22.14-alpine`, repo `tools/mitm/redis/` mounted read-only | both | `127.0.0.1:16379` → 6379 |

Digests verified with `docker manifest inspect` when this example was
written: Redis `7.4.2-alpine` amd64 manifest =
`sha256:519f0189dfdee3bc0bad61fb265fe73d864b5c64020e6579ad48a45c49965635`;
Node `22.14-alpine` =
`sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944`.
Passwords in `compose.yml` / `users.example.json` are labelled lab
placeholders — change both together before anything leaves your machine.
The real Redis sets the `default` user via `--requirepass` and adds the
named ACL user the `AUTH <user> <pass>` form needs
(`--user appuser on >example-app-pw ~* +@all`).

## Run it

```bash
docker compose -f deploy/examples/protocols/redis/compose.yml up -d --build
```

Wait for readiness with a correct default-form AUTH through the router:

```bash
docker compose -f deploy/examples/protocols/redis/compose.yml exec -T redis \
  redis-cli -a example-redis-pw PING   # or any client against 127.0.0.1:16379
```

If host port 16379 is already taken (e.g. by a root-compose honeypot),
start with `REDIS_ROUTER_PORT=16380 docker compose … up -d --build` and
use that port below.

## Prove which side answered

With `redis-cli` (the `redis` image ships it; run it in a throwaway client
container on `mitm-redis-example_appnet` if you have no host client):

```bash
# Correct AUTH, default form → REAL Redis (version 7.4.2):
redis-cli -h 127.0.0.1 -p 16379 --no-auth-warning -a example-redis-pw PING
redis-cli -h 127.0.0.1 -p 16379 --no-auth-warning -a example-redis-pw SET routekey real-value
redis-cli -h 127.0.0.1 -p 16379 --no-auth-warning -a example-redis-pw GET routekey   # → "real-value"
redis-cli -h 127.0.0.1 -p 16379 --no-auth-warning -a example-redis-pw INFO server | grep redis_version
# → redis_version:7.4.2

# Correct AUTH, named-user form → also REAL:
redis-cli -h 127.0.0.1 -p 16379 --no-auth-warning --user appuser -a example-app-pw PING
redis-cli -h 127.0.0.1 -p 16379 --no-auth-warning --user appuser -a example-app-pw SET appkey app-value

# Wrong AUTH → honeypot (it rejects the credential; NOAUTH afterwards):
redis-cli -h 127.0.0.1 -p 16379 --no-auth-warning -a wrongpassword PING
# → AUTH failed: WRONGPASS … / NOAUTH Authentication required.

# The honeypot only accepts one seeded weak default password (fixed by
# TRAP_SECRET in compose.yml). For this example's secret it is `redis123`:
# AUTH with it does not match the router's users file, so it lands on the
# honeypot — and the honeypot accepts it:
redis-cli -h 127.0.0.1 -p 16379 --no-auth-warning -a redis123 PING             # → PONG
redis-cli -h 127.0.0.1 -p 16379 --no-auth-warning -a redis123 INFO server | grep redis_version
# → redis_version:7.2.4   (the honeypot's seeded persona, not 7.4.2)
```

Watch the router log in parallel
(`docker compose … logs -f router`): `route user=default decision=real
reason=match`, `… decision=decoy reason=no-match`, and
`route user= decision=decoy reason=no-auth` for a connection that sends
something other than AUTH first (e.g. a bare `PING` probe).

## Routing model and limits

Detailed in [`tools/mitm/redis/README.md`](../../../../tools/mitm/redis/README.md):

- **First command decides.** Clients must AUTH first (Redis clients do on
  connect). Anything else first — including an unauthenticated `PING`
  probe — lands on the honeypot.
- **No TLS termination.** `rediss://` (TLS) traffic is not understood by
  this router and is closed as malformed; plaintext RESP only.
- Pre-decision traffic is capped at 256 KiB with a 10 s deadline; malformed
  RESP never reaches a backend.

## Tear down

```bash
docker compose -f deploy/examples/protocols/redis/compose.yml down -v
```

## Evidence (verified live)

- `AUTH` correct (default form and `AUTH appuser …`) via router → real Redis 7.4.2: `PONG`, `SET`/`GET` roundtrip (`real-value` / `app-value`).
- Wrong AUTH → honeypot: `WRONGPASS`/`NOAUTH`; no-AUTH `PING` → decoy (`reason=no-auth` in router log).
- Decoy credential for the example's fixed secret: `redis123` accepted by the honeypot leg (`redis_version:7.2.4` vs real `7.4.2`).
- Router unit tests: 7/7 (pipelined AUTH, HELLO-first RESP3, inline AUTH, garbage, non-AUTH first).
