# Runtime audit — honeypot-proxy bundle

Date: 2027-01-01. Method: rendered `routes.example.json` with
`gen-proxy.mjs` into a scratch copy under `%TEMP%\opencode\hp-proxy-audit\`
(repo tree untouched), substituted the placeholder `app` with a tiny Python
echo server on `app:80` (returns received headers as JSON; `/slow` delays
6 s), generated a throwaway self-signed cert (`CN=example.com`), and remapped
only the **host** side of published ports to avoid the already-running root
stack (`80→18080, 443→18443, 22→10022, 9091→19091, 2222→12222, 3306→13307,
6379→16380, 15353→15354`, all `127.0.0.1`; honeypot build context pointed at
the repo root). `docker compose up -d --build` took ~19 s (cached honeypot
layers). Bundle torn down with `down -v` afterwards; temp dir deleted; root
stack verified still `200` on 8088/9091 and continuously up.

## Per-check results

### 1. Real vhost HTTP — PASS

`GET /` with `Host: example.com` → `200`, echo app content:

```
HTTP/1.1 200 OK
Server: nginx/1.31.11
{"path": "/", "headers": {"Host": "example.com", "X-Real-IP": "192.168.160.1",
 "X-Forwarded-For": "192.168.160.1", "X-Forwarded-Proto": "http", ...},
 "client": "('192.168.160.4', 44988)"}
```

Spoofed `X-Forwarded-For: 9.9.9.9` arrives as `9.9.9.9, 192.168.160.1`
(append semantics correct). `X-Real-IP`/`XFF` values are the Docker-NAT
gateway because the test client is on the same Windows host; on a real
deployment behind `HP_BIND=<external IP>` nginx sees the real client.
App is unpublished — frontend is the only way in. (Server-version leak:
issue 3.)

### 2. Decoy vhost — PARTIAL (routes to honeypot, but no maze)

`Host: old.example.com`, `GET /` → `404` with the stock nginx body
(`<center><h1>404 Not Found</h1></center>…<center>nginx</center>`, 146 B),
identical to a direct in-network `GET http://honeypot:8088/` with that Host.
`GET /robots.txt` via the decoy vhost → `200`
`User-agent: *\nDisallow: /` + honeypot `Set-Cookie: session_id=…`, byte-equal
to direct honeypot `robots.txt` and to the root stack's — so traffic really
lands on the honeypot, and `Host` is preserved. But the maze portal itself
is **not** served for `old.example.com` (nor `/login` etc.). Cause:
`src/world.js:52-68` `resolve()` only accepts the apex, registered ALIASES
(`src/world.js:16-23`: `www, portal, api, git, …`) or signed labels; `old`
resolves to null and `src/trap.js:128,155` answers the nginx-style 404.
Probes `www/api/portal/mail.example.com` and apex via port 80 → `200` maze.
See issue 1.

### 3. Unknown Host on real port — PASS (core promise holds)

`Host: nobody.example` on :18080 → never the real app; `GET /` → same
honeypot nginx-404, `GET /robots.txt` → `200` honeypot robots (proves the
default server proxied to `honeypot:8088`). HTTP/1.0 with no Host → same
default-server 404. Honeypot events confirm `name=nobody.example` /
`name=_` recorded with status 404. Note alias-shaped unknown hosts
(`www.example.com`) also reach the honeypot maze — still never the app.

### 4. HTTPS real vhost — PASS

`curl -k https://127.0.0.1:18443/` (`Host: example.com`) → `200`, app sees
`X-Forwarded-Proto: https`. Presented cert fingerprint
`B6:98:02:1B:…:26:A2:BA` matches the mounted `certs/fullchain.pem` exactly.
Unknown Host over TLS → default server (same cert) → honeypot 404 body,
handshake OK.

### 5. Stream 22 → honeypot SSH — PASS (known source-IP limitation)

Banner + KEXINIT through the frontend stream are identical to the direct
decoy port: `SSH-2.0-OpenSSH_9.6p1`, `curve25519-sha256`, `ssh-ed25519`,
`aes128-gcm@openssh.com`… Honeypot `/data/events.jsonl` shows streamed
connections recorded from the **frontend container IP**
(`proto=ssh ip=192.168.160.4`, frontend is `.4`) vs direct-published
connections from the NAT gateway (`.1`) — i.e. no PROXY protocol, exactly
as `tools/honeypot-proxy/README.md:139-143` documents. All streamed SSH
clients share one honeypot identity. See issue 4.

### 6. Decoy tuning / slow requests — PASS

Six in-progress slow-body POSTs to the decoy vhost exhaust `decoy_conn 5`:
the next decoy request gets `503 Service Temporarily Unavailable` and the
frontend log records
`limiting connections by zone "decoy_conn", client: 192.168.160.1, server:
old.example.com`. A parallel real-vhost request → `200` in ~5 ms, unaffected.
Caveat: 8 partial-header trickle connections did **not** consume slots (an
extra decoy request still returned 200) — `limit_conn` only counts once the
request starts; header trickle is bounded solely by nginx's default 60 s
`client_header_timeout`, which the renderer does not set (issue 5).
Completed-but-idle keep-alive connections likewise don't count.

### 7. Reload gating — PASS

Appended a garbage directive to the mounted `nginx.conf`, ran
`reload.sh honeypot-proxy-frontend-1` → `nginx -t` emerg,
`reload.sh: nginx -t failed; NOT reloading`, exit 1; real vhost still
`200` on the old config. Restored config + valid tweak
(`server_tokens off;`): with a 6 s in-flight real request running, reload
succeeded (`config valid … reloaded`) and the in-flight request completed
`200` with full body. Post-reload `Server: nginx` (see issue 3).

### 8. Dashboard loopback-only — PASS

`docker compose port honeypot 9091` → `127.0.0.1:19091` (temp remap);
`curl 127.0.0.1:19091/` → 200; `curl <LAN-IP>:19091/` → connection refused
(exit 7); `ss`/`netstat` inside the frontend shows only 22/80/443 listening;
a `Host: localhost` request via the frontend returns the honeypot 404, not
the dashboard. By construction in the generator (`gen-proxy.mjs:220`
hardcodes `127.0.0.1:9091:9091`).

### 9. Resource sanity — PASS

`docker stats` (idle): frontend 4.9 MiB CPU 0.02 %, echo app 13.7 MiB,
honeypot 37.4 MiB of its 512 MiB limit (7.3 %). Zero restarts, no OOM kills;
no frontend/honeypot error lines other than the deliberate `limit_conn`
test and the reload test. Honeypot start log prints the usual
`No dashboard token yet` (no token configured in bundle `.env`).

## Issues (severity-ordered)

1. **Medium — Example decoy vhost never reaches the maze.**
   `routes.example.json:15` (`old.example.com`) and the README diagram
   (`tools/honeypot-proxy/README.md:17,84`) promise a decoy portal, but the
   maze only answers for apex/ALIASES/signed labels
   (`src/world.js:16-23,52-68`; 404 path `src/trap.js:128,155`). Scanners
   hitting the decoy or default server see a bare nginx 404 — still
   "not the real app", and `robots.txt` still proves honeypot routing,
   but the decoy-portal story is false as rendered. Fix: use a registered
   label as the decoy `serverName` (e.g. `portal.example.com`), or render a
   decoy `Host` rewrite to a maze label; at minimum correct README/example.

2. **Medium — Honeypot ignores the forwarded client IP for HTTP.**
   Nginx sends `X-Real-IP`/`X-Forwarded-For` (`gen-proxy.mjs:36-44`), but
   the honeypot only honors XFF when `TRAP_TRUST_PROXY=1`
   (`src/config.js:110`, `src/trap.js:85-91`), which the rendered honeypot
   env (`gen-proxy.mjs:212-214`) never sets. Evidence: all proxied HTTP
   events recorded `ip=192.168.160.4` (the frontend). Per-attacker
   rate/firewall buckets in the honeypot therefore collapse to one
   identity for decoy/default traffic. Fix: render `TRAP_TRUST_PROXY: "1"`
   (safe here: 8088 is only reachable via the frontend in this bundle).

3. **Low — `Server` header leaks exact nginx version and masks the decoy's.**
   No `server_tokens off;` in the rendered `http` block
   (`gen-proxy.mjs:93-102`): every proxied response says
   `Server: nginx/1.31.11`, while the honeypot served directly says
   `Server: nginx` — a fingerprinting giveaway and a decoy inconsistency.
   One-line fix, verified live via reload (check 7).

4. **Low (documented) — Stream routes lose source IP.** No `proxy_protocol`
   in the stream block (`gen-proxy.mjs:81-89`); confirmed in honeypot SSH
   events (check 5). Already stated in `README.md:139-143`; keep in mind
   before enabling honeypot-side IP firewalling for SSH.

5. **Low — Slow-header trickle not covered by decoy limits.** No
   `client_header_timeout` rendered (`gen-proxy.mjs:23-29`); partial-header
   connections don't count toward `decoy_conn` until headers complete
   (check 6). Bounded by the 60 s default; consider rendering an explicit
   decoy `client_header_timeout`.

6. **Info — Frontend container has no hardening block** (no `cap_drop`,
   `read_only`, mem/pid limits) unlike the honeypot service
   (`gen-proxy.mjs:169-179` vs `189-211`). The stock `nginx:alpine`
   entrypoint also runs its IPv6 script against an unused
   `conf.d/default.conf` — harmless noise.

## Teardown verification

`docker compose down -v` removed all three containers, the
`honeypot-proxy_hp-data` volume and network; scratch dir deleted
(0 matching containers/volumes remain). Pre-existing root stack untouched:
`honeypot-machine-honeypot-1` continuously up, `127.0.0.1:8088` and
`127.0.0.1:9091` both `200` after teardown. (The audit rebuild refreshed
the shared `honeypot-machine:local` image tag from the same sources/cache;
the running root container was not recreated.)
