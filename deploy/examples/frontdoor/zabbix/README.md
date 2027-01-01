# Zabbix behind the front door (worked example)

A real monitoring stack — PostgreSQL, `zabbix-server`, Zabbix web UI — as
the *protected service*, with the honeypot as everything else on the same
address. Normal users reach Zabbix; anyone enumerating the host finds a
forgotten portal that is a labyrinth instead.

```
                        ┌─ appnet ──────────────────────────────┐
                        │ db ── zabbix-server ── zabbix-web     │
                        │                        (alias: app) │
visitor ──► frontend ───┤                                       │
  :8080     (nginx)     └───────────────────────────────────────┘
                │
                └─ decoynet ──► honeypot (maze + 24 listeners)
                      unknown hosts land here too (defaultAction: decoy)
dashboard: 127.0.0.1:9091 only, always
```

The trust split is the bundle's, made with networks: the honeypot is not
on `appnet` and cannot reach Zabbix at all; Zabbix cannot reach the
honeypot. Only the frontend straddles both. That is the shape to copy
when the real service is a second machine: put it where only the
frontend can walk to it.

## Run it

```bash
docker compose -f deploy/examples/frontdoor/zabbix/compose.yml up -d --build
```

First boot imports the Zabbix schema into the fresh database — give it a
minute or two. Then, on the host:

```bash
curl -H 'Host: zabbix.example.test' http://127.0.0.1:8080/   # real Zabbix login page
curl -H 'Host: old.example.test'    http://127.0.0.1:8080/   # honeypot maze
curl -H 'Host: nobody.example.test' http://127.0.0.1:8080/   # unmapped → decoy (default)
```

Log in to Zabbix as `Admin` / `zabbix` and **change that password** —
this example ships the well-known defaults for local testing only, and
the database password in `compose.yml` is a placeholder for the same
reason. `HP_BIND` in your shell decides whether the frontend port binds
loopback (default) or an external address.

Tear down:

```bash
docker compose -f deploy/examples/frontdoor/zabbix/compose.yml down -v
```

## Regenerating the nginx config

`nginx.conf` here was rendered from `routes.json` by the front-door
generator; change the spec there, not the output:

```bash
node tools/honeypot-proxy/gen-proxy.mjs \
  --input deploy/examples/frontdoor/zabbix/routes.json \
  --out-dir /tmp/hp-zabbix-out --upstream-ports app:8080
cp /tmp/hp-zabbix-out/nginx.conf deploy/examples/frontdoor/zabbix/nginx.conf
```

(`--upstream-ports app:8080` because the Zabbix web container listens on
8080, not the generator's default 80.)

## Notes

- The web container carries the network alias `app` (see `compose.yml`)
  because the generated nginx upstreams use `resolve` against Docker
  DNS, which ignores `/etc/hosts` — an `extra_hosts` entry for `app`
  would 502 here. Alias (or an upstream IP rewrite) is the reliable
  way to name a second machine; see "Real service on a second machine"
  in [`tools/honeypot-proxy/README.md`](../../../../tools/honeypot-proxy/README.md).
- `ZBX_SERVER_NAME` is set to the public vhost so Zabbix builds its URLs
  for the name users actually type. If you are also reachable by other
  names, revisit that value.
- The trapper/agent ports (10050/10051) are *not* published in this
  example. To front real agents, publish them on the appnet side only, or
  stream-forward a decoy 10051 to the honeypot network — one port, one
  backend, your call. See `../protocols.md` for the per-protocol rules.
- This generic shape (real/decoy/default routing through the generated
  nginx on segmented networks) is covered by
  `test/frontdoor-integration.test.js` in the repo root, Docker-gated.

## Splitting this across machines

The compose above keeps every container on one Docker host — fine for a
lab. For anything beyond it, split along the same seams the networks
already draw (this is the shape `tools/honeypot-proxy/README.md`
calls the VM straddle):

| Host | Runs | Reachable from |
|---|---|---|
| **A — monitoring** | `db`, `zabbix-server`, `zabbix-web` (this compose, minus frontend/honeypot) | only the frontend host, and only `zabbix-web:8080` |
| **B — honeypot** | `honeypot` service only (root compose, `HP_PROTOCOLS=all`) | only the frontend host, only the maze port the front door dials |
| **C — front door** | `frontend` (`nginx.conf` from this folder) | the internet on its listen ports; A and B by IP |

Concretely, in the generated `nginx.conf` rewrite the two upstream
`server` lines to the machines' addresses (the `resolve` lesson above:
Docker DNS names do not cross hosts):

```nginx
upstream v_zabbix_example_test_8080 { server 192.168.10.50:8080; }  # host A, zabbix-web
upstream v_old_example_test_8080    { server 192.168.10.60:8088; }  # host B, honeypot maze
# (the default-server upstream follows the honeypot line the same way)
```

Then host A's firewall accepts `8080` only from C, host B accepts
`8088` only from C, and C's firewall is the only one facing the
internet. A compromised B still cannot reach A: its egress is DROPPED
by the honeypot image itself, and there is no route in your VLAN
either. Verify after the split with the same three curls as above,
plus one negative check: from B, `curl http://192.168.10.50:8080/`
must time out.

## Evidence (verified live)

The same shape was exercised ad-hoc with a disposable Zabbix stack
behind a generated front door before this example was versioned:

- `zabbix.example.test` → real Zabbix web: `status=200 hasZabbix=true` through the front door.
- `old.example.test` and an unmapped host → decoy marker responses; unmapped falls to the default (decoy) server.
- The generic segmented shape is also covered continuously by
  `test/frontdoor-integration.test.js` (real/decoy/default routing
  through generated nginx, Docker-gated).
