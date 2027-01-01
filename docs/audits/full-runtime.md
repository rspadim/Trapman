# Full Runtime / Deploy Audit

Date: 2027-01-01 (host clock; audit run on the maintainer workstation).
Scope: read-only on repo code (one new file: this audit). Everything booted was
ephemeral: in-process scratch boots with all ports `0`, one throwaway container
on alternate high ports (`127.0.0.1:29088/29191/29222`), and renders into
`C:\Users\rober\AppData\Local\Temp\opencode\hp-audit\`. The pre-existing root
stack (`honeypot-machine-honeypot-1`) was never stopped or reconfigured.

Versions observed: Docker 29.10.2, Compose v5.8.1, host Node v24.10.0,
host OpenSSL 3.2.1. Root stack answered `HTTP 200` on `127.0.0.1:8088` before,
during, and after the audit (final check included).

## Verdicts

| # | Check | Verdict |
|---|-------|---------|
| 1 | Prod image build + all listeners probe | PASS |
| 2 | Exposure audit (binds + egress) | PASS (default env) — see Medium issue M1 |
| 3 | Frontdoor override render | PASS |
| 4 | Honeypot-proxy bundle + `nginx -t` | PASS |
| 5 | Gen-fleet render + merge config | PASS — see Low issue L2 |
| 6 | Lifecycle (`close()` timing, rebind) | PASS (5022 ms, < 15 s flag) |
| 7 | Idle footprint / growth | PASS |
| 8 | PROXY protocol spot-check | PASS — see Low issue L3 |

## Evidence

### 1. Prod image + 24 listeners — PASS

- `docker compose build` (repo root, project `honeypot-machine`): success,
  `Image honeypot-machine:local Built` (layers mostly cached, `src` recopy fresh).
- In-process boot via scratch script importing `src/config.js`/`src/app.js` by
  absolute path, `HP_PROTOCOLS` = all 24 modules, every port `0`,
  `TRAP_DELAY_MS=50`, `persist:false`. Boot 1171 ms; `listeners` = 24 modules
  (ssh, telnet, dns, smtp, pop3, imap, smb, mysql, postgresql, redis, tds, ftp,
  nntp, whois, finger, gopher, ident, tftp, ldap, proxy-decoy, memcached, mqtt,
  snmp, wireguard). `netPorts` has 25 keys (`proxy-decoy` yields `proxy-http` too),
  plus trap HTTP and dashboard.
- Raw protocol-correct probes: 28/28 endpoints OK. Highlights:
  HTTP trap + dashboard `200`; ssh `SSH-2.0-OpenSSH_9.6p1`; telnet IAC + `login:`;
  smtp `220 … Postfix 3.9.3`; pop3 `+OK … Dovecot ready`; imap `* OK [CAPABILITY…`;
  ftp `220 … vsFTPd 3.0.3`; whois `Domain Name:` (needs a query, no banner);
  finger `System:`; ident `USERID : UNIX`; ldap BER bind → result 0 (`6107…`);
  socks5 greeting `\x05\x02`; proxy-http `407` (never relays); memcached
  `VERSION 1.6.26`; mysql server handshake (78 B, `8.0.36`); pgsql SSLRequest → `S`;
  redis `PING` → `-NOAUTH Authentication required.`; smb2 negotiate → response
  (`fe534d42…`); dns TCP+UDP answered (u13=`1234`, AA, CNAME+A); tftp RRQ DATA
  block 1 from ephemeral TID; snmp GetRequest → response (sysDescr string).
- Two first-attempt probe failures were probe bugs, not app bugs, and were
  re-probed corrected (mini-boot, mqtt+tds only): MQTT CONNECT with username/
  password flags (`0xC2`) but no credentials was closed silently; corrected
  CONNECT (flags `0x02`, named client id) → CONNACK `20 02 00 00` in 39 ms.
  TDS prelogin with LE length field timed out; corrected per
  `test/tds.test.js:42-68` (BE length) → 43-byte prelogin response in 6 ms.
- Caveat: wireguard UDP cannot be positively probed from outside (invalid-MAC
  initiation is silently dropped by design); counted OK as "bound port up,
  no ICMP error" plus the module present in `listeners`.

### 2. Exposure audit — PASS (default), Medium issue M1 for documented external mode

- `docker compose config` (default env, no `.env`): 28 published entries, every
  one `127.0.0.1` (8088, 9091, 22, 23, 53/tcp+udp, 25, 110, 143, 445, 1433, 3306,
  5432, 6379, 21, 119, 43, 79, 70, 113, 69/udp, 389, 1080, 3128, 11211, 1883,
  161/udp, 51820/udp). Services rendered: `honeypot` only. `docker compose port`
  confirms `127.0.0.1:9091`, `127.0.0.1:8088`, `127.0.0.1:2222`.
  Hardening rendered as expected: `read_only`, `cap_drop:[ALL]`,
  cap_add only `NET_ADMIN/CHOWN/SETUID/SETGID`, `mem_limit` 512m, `pids_limit` 256,
  `dns: [127.0.0.1]` (no embedded Docker DNS escape).
- Egress (throwaway container from the freshly built image, only alternate
  loopback ports published, then removed):
  raw TCP to `1.1.1.1:80` → `TIMEOUT after 6008 ms` (connect never completed);
  DNS `lookup example.com` → `EAI_AGAIN`; `iptables -S OUTPUT` shows
  `ACCEPT lo`, `ACCEPT ctstate RELATED,ESTABLISHED`, `DROP` (v4+v6), matching
  `docker/entrypoint.sh:7-14`. Alternate ports answered HTTP 200 (8088-equiv
  and dashboard) while up.

### 3. Frontdoor topology — PASS

- `docker compose -f compose.yml -f deploy/examples/frontdoor/compose.override.yml config -q`
  (default loopback env): exit 0. Render: frontend publishes `80/443/22` on
  `127.0.0.1`; honeypot decoys + 8088 on `${HP_BIND:-127.0.0.1}` (=loopback by
  default); dashboard hard-coded `127.0.0.1:9091`
  (`deploy/examples/frontdoor/compose.override.yml:16`); `app` publishes nothing;
  honeypot gets `TRAP_TRUST_PROXY: "1"`.
- With `HP_BIND=0.0.0.0`: frontend 3/3 and honeypot 27/28 go external, dashboard
  stays `127.0.0.1:9091` — matches intent ("decoys external only when HP_BIND
  set exterior"), with the caveat in L4 about 8088 also going external.

### 4. Honeypot-proxy bundle — PASS

- `gen-proxy.mjs --input tools/honeypot-proxy/routes.example.json --out-dir <Temp>`
  → `Wrote … compose.yml and nginx.conf: routes=3 streams=1 decoyPorts=5`.
- `docker compose -f <Temp>/compose.yml config -q` → exit 0. Rendered bundle:
  frontend `22/80/443` on `${HP_BIND:-127.0.0.1}`, dashboard hard-coded loopback,
  honeypot on segmented `honeynet`, app unpublished on `frontnet`.
- Throwaway self-signed cert generated with host OpenSSL into the bundle `certs/`
  (needed `MSYS_NO_PATHCONV=1` + `C:/…` paths), then
  `docker run --rm nginx:alpine nginx -t` with both mounts → `syntax is ok` /
  `test is successful`, exit 0.

### 5. Gen-fleet render — PASS (config), Low issue L2

- `gen-fleet.mjs --input tools/gen-fleet/fleet.example.json --out-dir <Temp>` →
  `machines=3 published=6 vhosts=2 streams=1`.
- `docker compose -f compose.yml -f <Temp>/compose.override.yml config -q` →
  exit 0. Rendered `published` honors binds (frontend external entries rendered
  as `${HP_BIND:-127.0.0.1}`, honeypot dashboard `127.0.0.1:9091`).

### 6. Lifecycle — PASS

- Same in-process boot (default `HP_NET_DRAIN_MS`, i.e. 5000): opened 36 idle
  connections (3 each on ssh, telnet, smtp, pop3, imap, ftp, nntp, redis, mysql,
  postgresql, ldap, socks/proxy-decoy), waited 1 s, timed `app.close()` =
  **5022 ms** (not > 15 s). This equals the drain deadline
  (`src/app.js:150` races `h.drain()` against `cfg.net.drainMs || 5000`), i.e.
  shutdown waits out the full drain window whenever any long-lived session is
  open — bounded, by design, but see L5.
- Immediately after close: fresh `net.Server` bound the just-closed ssh port OK.
  Boots without idle connections closed in 4–8 ms. Process terminated naturally
  (exit 0, no force-kill needed in either boot).

### 7. Idle footprint — PASS

- `process.memoryUsage()` RSS: 95.3 MB at boot → **78.3 MB** after 10 s idle
  (heap 15.8 → 12.7 MB) → 84.8 MB after the probe burst → **84.8 MB** after
  20 s more idle (heap 15.9 → 16.0 MB). Delta between the two idle samples
  20 s apart: RSS +0.0 MB. Nothing growing unboundedly. Well inside the
  512 m container limit.

### 8. PROXY protocol spot-check — PASS

- `src/proxyproto.js` present and wired (`HP_PROXY_PROTOCOL=1`,
  `src/config.js:101-104`, install bracket in `src/app.js:119-140`).
- Scratch boot (telnet only, persisted into a temp `TRAP_DATA_DIR`): raw connect
  sending `PROXY TCP4 203.0.113.77 192.0.2.1 54321 23\r\n` → telnet banner +
  `login:` in 116 ms, login accepted to password prompt (`Password:` reached).
  Persisted `events.jsonl` contains one record with `"ip":"203.0.113.77"` —
  the claimed source IP, not the loopback peer.
- Direct client (no PROXY header) on the same boot also reached login+password,
  but at 2138 ms (the 2 s peek timeout, `src/proxyproto.js:30`). See L3.

## Issues (severity-ordered)

### M1 (Medium) — Base compose publishes the dashboard on `0.0.0.0` in the documented external mode
`compose.yml:39` binds dashboard as `${HP_BIND:-127.0.0.1}:${HP_PORT_DASH:-9091}:9091`.
Rendering with `HP_BIND=0.0.0.0` — the "real honeypot machine" mode documented
in `.env.example:37` — puts **all 28 ports including 9091** on `0.0.0.0`
(verified by render). This contradicts the frontdoor docs ("dashboard must
never be published off loopback, in any topology",
`deploy/examples/frontdoor/README.md:63`) and differs from both bundled
topologies, which hard-code loopback for 9091 (frontdoor override `:16`,
honeypot-proxy bundle). Default env is safe; an operator following
`.env.example` onto a LAN/VM exposes the dashboard login surface (token-gated,
but still contrary to the stated invariant). Fix: hard-code `127.0.0.1:9091`
in `compose.yml:39` like the frontdoor override does.

### L1 (Low) — No Critical/High findings
Build, all 24 listeners, egress block, all three generators, `nginx -t`,
lifecycle, RSS, and PROXY handling verified working as designed. The two
initial probe failures (MQTT/TDS) were auditor-side packet bugs.

### L2 (Low) — gen-fleet hard-codes the frontend nginx.conf path regardless of `--out-dir`
`tools/gen-fleet/gen-fleet.mjs:37` always renders the volume as
`./tools/fleet/out/nginx.conf`, while `:125` tells the operator to merge
`<out-dir>/compose.override.yml`. Rendering to any non-default out-dir (as in
this audit) yields an override whose frontend mounts a path that does not
exist (no `tools/fleet/` in repo). `config -q` passes; failure would surface
only at `up` time (empty dir mount → nginx default/failure). The documented
default out-dir (`tools/gen-fleet/README.md:21`) works.

### L3 (Low) — PROXY-mode peek adds ~2 s to server-first protocols for direct clients
With `HP_PROXY_PROTOCOL=1`, a client that sends nothing (the normal telnet/ssh
case with no frontdoor) waits the full peek timeout before the banner:
2138 ms vs 116 ms with a PROXY header (this audit, check 8). Documented
trade-off (`src/proxyproto.js:12-14`, timeout `:30`), and correct behind a
PROXY-speaking frontdoor, but a 2 s banner stall is itself a fingerprintable
trait for direct connects. Consider a shorter peek or per-protocol opt-out.

### L4 (Low/Info) — Frontdoor `HP_BIND=0.0.0.0` also publishes maze HTTP 8088 externally
In the frontdoor override, external bind moves every honeypot port except the
dashboard to `0.0.0.0`, including 8088 — decoys then bypass the frontend vhost
masking. Matches the override's own comments (decoy ports are meant to be
reachable), noted for operators expecting "frontend is the only ingress"
(the stronger claim made by the honeypot-proxy bundle, not the frontdoor
example).

### L5 (Info) — Shutdown always burns the full drain window with idle sessions
`app.close()` with open idle connections took 5022 ms ≈ `drainMs` 5000
(`src/app.js:150`); without idle sessions it is ~5 ms. Bounded and safe
(ports rebindable immediately), but restart latency under load is
`drainMs`-quantized.

### L6 (Info) — Stray empty directory `deploy/examples/frontdoor/nginx.conf;C`
Empty, untracked (git ignores empty dirs), pre-existing. Cosmetic only.

## Teardown

Ephemeral container removed (`docker rm -f`), `nginx -t` container was
`--rm`, in-process boots exited, scratch files lived only under the Temp
audit dir. Root stack untouched; final `curl http://127.0.0.1:8088/` → 200.
