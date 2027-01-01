# honeypot-proxy — dual-audience front door

One IP, two audiences. Normal clients reach the real application;
everyone else — decoy vhosts, unknown hosts, decoy ports — lands on the
honeypot. Anything not explicitly mapped to the real service falls to
the decoy (or a plain 404), never accidentally onto the real backend.

This is the productized version of the static example in
`deploy/examples/frontdoor/`: you write a validated `routes.json`, and
`gen-proxy.mjs` renders a standalone `nginx.conf` + `compose.yml`
bundle deterministically. (The sibling `tools/gen-fleet/` drafts whole
topologies; this tool owns the single-host front-door bundle.)

```
internet ──► host IP
               ├─ example.com     ──► app:80          (real traffic)
               ├─ old.example.com ──► honeypot:8088   (decoy portal)
               ├─ <unknown host>  ──► honeypot:8088   (or 404, per spec)
               ├─ 22 (stream)     ──► honeypot:22     (decoy SSH)
               ├─ decoyPorts      ──► honeypot        (direct, listed in spec)
               └─ 127.0.0.1:9091  ──► dashboard       (loopback only, always)
```

## Routing spec

Start from `routes.example.json`. Unknown fields are tolerated
(annotations pass through the validator untouched).

| Field | Meaning |
|---|---|
| `version` | Must be `1`. |
| `defaultAction` | `"decoy"` (default) or `"404"` — what the per-port default server does with unmapped hosts. |
| `routes[].serverName` | Domain (wildcard `*.example.com` allowed). |
| `routes[].kind` | `"real"` or `"decoy"`. |
| `routes[].upstream` | `<service>:<port>`. Real routes must point at `app`, decoy routes at `honeypot` — pinned by the validator. |
| `routes[].listen` | Optional; defaults to 80, or 443 when `tls` is true. |
| `routes[].tls` / `cert` / `key` | TLS routes require both `cert` and `key` paths (paths **inside** the frontend container, e.g. `/etc/nginx/certs/fullchain.pem`; mount host certs at `./certs`). |
| `streams[]` | `{listen, to}` TCP stream forwards (e.g. SSH). `to` service must be allowlisted and never `:9091`. |
| `decoyPorts[]` | Explicit direct-publish list for honeypot listeners the frontend does not proxy: `{hostPort, containerPort, proto? ("tcp" default), bind? ("external" default, or "loopback")}`. Nothing is published unless listed here. |

Validator rules (`validate-routes.mjs`): routes unique by
`(listen, serverName)`; upstream services must be in the allowlist
(default `[app, honeypot]`, override with `--allowlist a,b,c` — note
streams may use extra services, but real/decoy HTTP routes stay pinned
to `app`/`honeypot`); stream listens must not collide with http
listens; TLS and plain routes cannot mix on one listen port; and the
dashboard port **9091 is forbidden outright** — as an upstream, a
listen, a stream target, or a `decoyPorts` entry. The renderer always
publishes `127.0.0.1:9091:9091` on the honeypot service itself.

## Generate + run

```bash
cp routes.example.json routes.json   # edit to your topology
node tools/honeypot-proxy/validate-routes.mjs routes.json
node tools/honeypot-proxy/gen-proxy.mjs --input routes.json --out-dir tools/honeypot-proxy/out
```

Expected layout (paths in the rendered `compose.yml` assume this):

```
tools/honeypot-proxy/
  routes.json            # your spec (not generated)
  out/
    compose.yml          # build context ../../.. → repo root
    nginx.conf           # mounted at /etc/nginx/nginx.conf:ro
    .env                 # HP_BIND=<external IP>, TRAP_DOMAIN=..., TRAP_COMPANY=...
    certs/               # only when a TLS route exists
```

If you prefer the bundle at the top level, copy `out/compose.yml` and
`out/nginx.conf` into `tools/honeypot-proxy/` and change the honeypot
build `context: ../../..` to `context: ../..` (the `./nginx.conf`
mount is relative to the compose file and keeps working).

Then replace the placeholder `app` service in the rendered
`compose.yml` with your real application (image or `build:`), keeping
it **unpublished**, and start:

```bash
cd tools/honeypot-proxy/out
docker compose up -d --build
curl -H 'Host: example.com'     http://127.0.0.1/   # real app
curl -H 'Host: old.example.com' http://127.0.0.1/   # honeypot maze
curl -H 'Host: nobody.example'  http://127.0.0.1/   # default server (decoy or 404)
```

## What's in the bundle

- **frontend** (`nginx:alpine`): publishes each route/stream listen
  port on `${HP_BIND:-127.0.0.1}` and mounts `./nginx.conf` read-only
  (plus `./certs` when TLS is used). One `upstream` block per vhost,
  with the `resolve` parameter + Docker DNS (`127.0.0.11`) so the
  generated config also passes a standalone `nginx -t`.
- **Real blocks** forward `X-Real-IP`, `X-Forwarded-For`,
  `X-Forwarded-Proto` (plus `Upgrade`/`Connection` for websockets),
  keep upstream keepalive pooling, and use long timeouts
  (5s connect / 300s read+send). No rate or connection limits at all:
  a shared office/NAT address must never be punished for being popular.
- **Decoy blocks** (and the default server) skip
  `X-Forwarded-Proto`, use long decoy-friendly timeouts
  (10s/300s/300s), a 1m body cap and `limit_conn decoy_conn 5` — a
  scanner lingering on the maze does not starve the real app.
- **Default server**: an explicit `default_server` per http listen
  port is rendered *first* (`server_name _;`), so unknown hosts can
  never fall through to the first real vhost. On TLS ports it reuses
  the first TLS route's certificate so SNI-less clients still get a
  handshake.
- **app**: placeholder `nginx:alpine`, unpublished. Replace it; the
  frontend is the only way in.
- **honeypot**: built from the repo root, `HP_PROTOCOLS=all`, the same
  hardening as the root `compose.yml`, dashboard on
  `127.0.0.1:9091` only, and published ports **only** from
  `decoyPorts`.

## Reloading

After editing the generated `nginx.conf` (the mounted file), validate
before reload — never reload a broken config into the running
frontend:

```bash
cd tools/honeypot-proxy/out
../reload.sh                # or: ../reload.sh <frontend-container>
```

`reload.sh` runs `docker exec <frontend> nginx -t` and only then
`nginx -s reload`.

Tuning is per audience: real routes keep generous timeouts/body size,
websocket upgrades and no edge throttling at all (no rate or connection
limits on real routes — a shared office/NAT IP must never be punished),
so normal clients see no difference from connecting directly. Decoy routes throttle bursty
explorers at the edge (low request rate, long timeouts, tiny connection
cap) on top of the honeypot's own delays.

## Credentials vs routes

Who gets in is decided differently per protocol, and this proxy only ever
makes the routing half of that decision:

- **With credentials** (SSH, FTP, mail, SMB, databases, Redis, LDAP, MQTT,
  SNMP communities): the honeypot behind the decoy route judges the
  credential — planted decoys open the maze, everything else is rejected
  slowly in the protocol's own shape. The proxy passes bytes through and
  never authenticates anyone itself; real routes keep the real service's
  own auth exactly as if the proxy were not there.
- **Without credentials** (public HTTP, DNS, Whois, Finger, Gopher, TFTP,
  Ident): knowing the exact vhost/path/port *is* the credential. Correct
  route → real service; anything else → decoy or plain 404, per
  `defaultAction`. The fiction is in the answers (invented zones, records,
  plans), not in a login.
- **WireGuard**: the planted private key is a cryptographic credential.
  With it, the handshake completes into a tunnel that goes nowhere;
  without it, silence — like a real server.

Full rationale: the "Credentials and routes" section of the root README.

## Hard limits

- **Nginx is not a firewall.** It decides who answers on a port; it
  filters nothing by source. Host firewall rules, provider security
  groups and patching of the real app remain the actual boundary.
- **FTP, TFTP and WireGuard stay direct-published outside this tool.**
  FTP passive mode negotiates a separate data connection with
  advertised ports/IPs, TFTP renegotiates its UDP TID per transfer,
  and WireGuard is a UDP VPN tunnel — none of these survive a plain
  nginx stream proxy. Publish them exactly as the root `compose.yml`
  does (or not at all).
- **Stream routes lose the source IP by default.** The honeypot sees
  the frontend's IP for SSH etc. (HTTP routes still pass the real IP
  via `X-Real-IP`/`X-Forwarded-For`.) To keep real IPs on streams too,
  the honeypot side is ready — add `proxy_protocol on;` to the stream
  `server` blocks in the generated `nginx.conf`, set
  `HP_PROXY_PROTOCOL=1` on the honeypot service, and pin
  `HP_PROXY_TRUST` to the frontend's subnet. Claimed IPs are honoured
  only from trusted peers; never enable this on ports that are also
  published directly. The generator does not emit this yet — it is a
  three-line manual step after generation (then `../reload.sh`).
- The real app and the honeypot share a host kernel and a Docker
  network in this bundle. For anything beyond a lab, run the honeypot
  in its own VM and let only the front proxy straddle the two
  (next section).
- The dashboard must never be published off loopback, in any topology.
  This tool enforces it by construction.

## Real service on a second machine (VM straddle)

The `app` upstream does not have to be a container in this bundle. The
generator pins real routes to the service *name* `app`, so make that
name resolve to your second machine and delete the placeholder service.

One hard-won caveat first: the generated upstreams use nginx's
`resolve` parameter against Docker DNS (127.0.0.11), which **ignores
`/etc/hosts`** — an `--add-host`/`extra_hosts` entry for `app` will
answer 502s even though plain `getent`/`wget` in the same container
resolve it fine (verified live). What does resolve is a container DNS
name: either run the real service as a container on a network the
frontend shares, giving it the alias (compose does this for you):

```yaml
# the real service, as a compose service on the frontend's network:
networks:
  appnet:
    aliases: [app]
```

or, for a bare second machine, rewrite that one upstream line in the
generated `nginx.conf` to its IP (`server 192.168.10.50:8080;`) after
generation. Then remove the placeholder `app:` service (and its
`depends_on` entry). Nothing else changes: the validator, the generated nginx and
the routing rules stay exactly as rendered. If the second machine
speaks HTTPS only, flip that vhost's `proxy_pass http://app:…` to
`https://` in the generated `nginx.conf` (with `proxy_ssl_server_name
on;`) before reloading.

The beyond-lab shape this enables — only the frontend straddles the
two sides:

```
   real service (VM/B)          front door (VM or host)          honeypot (VM/C, isolated)
┌──────────────────┐      ┌───────────────────────┐      ┌──────────────────────────────┐
│ app:8080          │◄─────│ nginx                  │─────►│ maze + 24 listeners           │
│ (your real app)   │      │ real vhost ──► app     │      │ decoy vhosts/ports land here  │
│ accepts only from │      │ unknown ──► decoy/404  │      │ egress DROP: cannot reach     │
│ the frontend host │      │ dashboard: loopback    │      │   the real service at all     │
└──────────────────┘      └───────────────────────┘      └──────────────────────────────┘
        ▲                            ▲                                ▲
        └────────── firewall/VLAN: each side reachable only from the front door ──┘
```

What moves to your network gear in this shape: the segmentation the
bundle used to give you with Docker networks. The honeypot's own egress
DROP still means a compromised decoy cannot dial the real service; your
firewall/vSwitch must make sure it cannot be reached *around* the front
door either, and that the real service accepts traffic only from the
frontend's address. One port still means one backend for streams (no
vhost split without SNI routing); HTTP divides by name as before.

This topology is exercised end-to-end (with container backends standing
in for the two machines) by `test/frontdoor-integration.test.js` —
Docker-gated, skipped when Docker is unavailable.

## Files

- `routes.example.json` — example spec (real + TLS + decoy vhosts, one
  stream, decoy ports, default-to-decoy).
- `validate-routes.mjs` — spec validator (`validateRoutes(spec, {allowlist})`, CLI exit 0/1/2).
- `gen-proxy.mjs` — deterministic renderer (`renderProxy(spec)` → `{compose, nginx}`, CLI `--input/--out-dir`).
- `reload.sh` — `nginx -t`-gated reload of the running frontend.

For the protocol-by-protocol version of this (which listeners take a
stream route, which must stay direct-published, and the client command
that verifies each path), see
[`deploy/examples/frontdoor/protocols.md`](../../deploy/examples/frontdoor/protocols.md) —
the same front door written by hand, with snippets per protocol.
