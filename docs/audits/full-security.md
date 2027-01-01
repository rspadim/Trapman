# Full-stack security audit (read-only)

Scope: Docker/deploy surface, `src/net/*` (24 listeners), `src/proxyproto.js`,
generators (`tools/gen-world`, `tools/gen-fleet`, `tools/honeypot-proxy`),
dashboard/token/origin/capture. Method: code read, grep probes, `node --check`,
targeted runtime PoCs (proxy patch, gen-fleet render, probe refusals), existing
tests as evidence re-verified where cheap. No docker builds, no network scans
(runtime owned by another auditor). No code was edited for this audit.

## Working-tree state (half-landed feature)

`HP_PROXY_PROTOCOL` support is **uncommitted WIP** (`git status` at audit time):
`src/proxyproto.js`, `test/proxyproto.test.js`, `test/net-replay.test.js` untracked;
`src/app.js`, `src/config.js`, `src/telemetry.js`, `src/net/stats.js`,
`src/dashboard.client.js`, `test/net-wiring.test.js` modified. Nothing shipped
references it: no `proxy_protocol` in any nginx example/bundle, no `.env.example`,
compose, or docs entry except a now-stale note (`deploy/examples/frontdoor/protocols.md:13`).
`ctx.proxyProtocol` is plumbed (`src/app.js:106`) but no module reads it.
`node --check` passes on `proxyproto.js`/`app.js`/`config.js`; the 20
proxyproto/net-wiring/net-replay tests pass. Empty stray directory
`deploy/examples/frontdoor/nginx.conf;C/` also present (junk artifact).

---

## HIGH

### H1. PROXY-protocol header accepted from any peer → source-IP spoofing
`src/proxyproto.js:287-289` overwrites `socket.remoteAddress/remotePort` with the
claimed peer for **any** TCP client when `HP_PROXY_PROTOCOL=1`; there is no
trusted-frontend check. Verified live: a direct loopback client sending
`PROXY TCP4 203.0.113.99 …` is seen by the handler as `203.0.113.99:55555`.
Impact when combined with the shipped direct port publishes (`compose.yml:38-65`):
claim a `TRAP_ALLOW` address to get free/no-count treatment (`src/trap.js:148-149`
and per-module `cfg.allow.has` bypasses), evade per-IP rate/flood caps, poison
telemetry, or frame a third party. Inverse failure: with the flag on but no
front-end sending headers (true of every shipped nginx config — none sets
`proxy_protocol on;`), silent clients wait out the 2 s peek (`proxyproto.js:361`)
and module admission/per-IP counting does not run until handlers fire (`:285-371`).
Fix: accept a header only if the real peer is in a trusted set (e.g.
`HP_PROXY_TRUST` CIDR, default the docker frontend range); otherwise finish with
the real peer and ignore the header. Wire `proxy_protocol on;` into
frontdoor/gen-proxy stream blocks if the feature ships, and never combine it
with direct publishes.

### H2. Frontdoor example: `TRAP_TRUST_PROXY=1` + directly published maze port
`deploy/examples/frontdoor/compose.override.yml:13` sets `TRAP_TRUST_PROXY=1`
while `:15` publishes honeypot `8088` on `${HP_BIND}` (external placeholder,
`deploy/examples/frontdoor/.env.example:3`). `src/trap.js:85-91` trusts the last
`X-Forwarded-For` entry from **any** peer, so a direct client can set XFF to a
`TRAP_ALLOW` IP for free/no-count (`src/trap.js:148-149`) or rotate XFF to evade
rate limits and corrupt attribution. The generated bundle
(`tools/honeypot-proxy/gen-proxy.mjs:254,258-264`) avoids this (8088 unpublished,
dashboard loopback-only) — the hand-written example does not.
Fix: in the override, publish `8088` on loopback only (or not at all; only the
frontend needs it), and/or trust XFF only when the peer is the frontend.
Same caution for root `compose.yml` if an operator copies `deploy/setup.sh:42`
values into `.env` (setup.sh itself is safe: systemd binds loopback only).

### H3. gen-fleet: unvalidated spec fields inject arbitrary YAML (verified PoC)
`tools/gen-fleet/validate-fleet.mjs:28` accepts any non-empty `image` string and
`:38` any `parent`; `protocols` is not validated at all. `tools/gen-fleet/gen-fleet.mjs:28,44,56`
interpolates them raw. PoC (validated spec, exit 0) rendered
`image: nginx:alpine\n    privileged: true` and broke out of the quoted
`HP_PROTOCOLS` scalar to inject arbitrary env. Threat chain: probe banners /
briefs influence the LLM harness that authors the spec (`tools/gen-fleet/console.mjs:236`),
so a hostile probed host can prompt-inject a spec that defeats the
"deterministic render from a validated spec" boundary
(`gen-fleet.mjs:1-4`). Fix: strict patterns (image-ref regex, parent
iface token, `protocols` validated against the known-protocol list like
`src/config.js:57-58`), reject control chars/newlines in every string field,
and quote scalars (`JSON.stringify`) in the renderer. Apply the same
render-time quoting in `gen-proxy.mjs` as defense in depth (its validators are
currently anchored and sound — see Verified good).

### H4. IMAP: unbounded literal retention → unauthenticated memory exhaustion
`src/net/imap.js:513-541` (`readLogical`) caps each literal at 2 MiB (`:529`) but
retains **all** literals of a logical line in `literals[]` with no count/total cap;
`Reader._onData` (`:188`) concatenates without bound and resets the idle timer on
activity (`:582`). A pre-auth client can stream endless `{2097152+}` literals
(`LITERAL+` is advertised, `:434`) into one command and OOM the 512 MiB container
(`compose.yml:25`), killing all listeners. Related: `readLine` (`:205-217`)
returns an over-long line unchecked when a newline is already buffered, and the
tokenizer recurses on `(` nesting (`:264-268`) with no depth cap.
Fix: cap literals per command (count and cumulative bytes ≤ `maxLiteral`),
enforce `lineMax` on the found-line path too, cap `Reader.buffer`, add a
nesting-depth limit to `tokenize`/`flattenValues`.

---

## MEDIUM

### M1. Root compose publishes the dashboard on `${HP_BIND}`; login has no rate limit
`compose.yml:39` binds host `9091` via `HP_BIND`; `.env.example:36-37` advises
`HP_BIND=0.0.0.0` for dedicated-VM mode, exposing the dashboard off-loopback.
`Dockerfile:17-18` also sets `DASH_HOST=0.0.0.0`. The Host allowlist
(`src/dashboard.js:25`) stops browser DNS-rebinding, not direct clients; auth is
the token cookie, and `POST /login` (`src/dashboard.js:37-45`) has no attempt
throttling. The token itself is strong (192-bit, hash-only storage,
`src/access.js:18,21`), so this is exposure/hygiene, contradicting the stated
invariant (`deploy/examples/frontdoor/README.md:17`, which pins loopback).
Fix: hardcode `127.0.0.1:9091` in root compose like the frontdoor override and
gen-proxy bundle; add a simple login attempt delay/lockout.

### M2. Probe/crawl SSRF guard is TOCTOU-vulnerable (DNS rebinding)
`tools/gen-fleet/probe.mjs:139-169` resolves and validates, then connects **by
hostname** (`:243`, `:268`, UDP `:513`), which re-resolves. A TTL-0 name can
answer public-first/private-second and reach LAN addresses despite the private-IP
refusals (literal encodings and `::ffff:` forms were verified refused; raw HTTP
probe follows no redirects — good). Same shape in `tools/gen-world/crawl.mjs:32-60`
(manual redirects re-check the name but `fetch` re-resolves; body read unbounded
at `:56` before the 60 kB slice at `:144`).
Fix: resolve once, connect to the validated IP (TLS `servername` + Host header
from the original name; UDP `send` to the IP); stream-cap crawl bodies.

### M3. Secret redaction is fail-open in places; raw usernames reach telemetry
Many modules return the raw string when the censor is missing or throws:
`src/net/imap.js:444`, `src/net/tds.js:772`, `src/net/mysql.js:2079` ("keep raw"),
`src/net/ident.js:163`, `src/net/ldap.js:492`, `src/net/wireguard.js:866`.
Separately, TDS (`src/net/tds.js:1028,1042,1073`) and PostgreSQL
(`src/net/postgresql.js:975,1258,1349`) emit **raw usernames** into telemetry
events, where SSH/MySQL/Redis mask them (`censorText(user, …, login=true)`).
MySQL/PostgreSQL capture files deliberately store crackable material (salt +
scramble/response: `src/net/mysql.js:2266-2268`, `src/net/postgresql.js:1258`) —
acceptable only because capture files are `0600` and off by default, but
inconsistent with the mark-only convention elsewhere.
Fix: fail closed (placeholder/`[hidden:…]` hash) when censoring throws; run
usernames through `censorText(…, true)` in TDS/PG events; prefer marks over
scramble+salt in capture, or document capture sensitivity next to `TRAP_CAPTURE`.

### M4. Monkey-patch residuals (mechanism works; lifetime/ordering caveats)
Independently verified: HTTP servers created **during** the install window are
correctly excluded (`src/proxyproto.js:182`); uninstall restores
`net.createServer` and `Server.prototype` (PoC). Residuals:
(a) servers patched before uninstall keep stripping forever (`:507-508`, verified)
— surprising if `startApp` is re-run in-process with the feature off;
(b) a throwing connection handler stops later handlers (`:305-310`), unlike
EventEmitter semantics; (c) install failure is fail-open with only a
`console.error` (`src/app.js:126`) — listeners start unpatched without an
operator-visible signal; (d) the 2 s peek delays server-first greetings and
defers module admission (see H1). Prototype patching itself is contained
(instance wrappers per server, refcounted uninstall `:492-508`), but it is a
large blast radius for this codebase: any future `tls.createServer` listener
(`tls.Server` is **not** an `HttpServer`) would be patched unintentionally.
Fix: document (a)–(c) at the call site; on uninstall, note/assert patched
servers; consider an explicit per-server wrapper instead of prototype patching
for the named-import styles.

### M5. Entrypoint IPv6 isolation can fail open rule-by-rule
`docker/entrypoint.sh:12-14` gives each ip6tables rule `|| true`: if the ACCEPT
rules succeed but the final DROP fails, IPv6 egress is open (IPv4 path is
correctly fail-closed via `set -e`). Process has no outbound code paths, so this
is defense-in-depth only. Also `:16-18` `chown -R` follows `TRAP_DATA_DIR`
blindly (operator env; pointing it at `/app` would make code writable).
Fix: make the DROP rule failure fatal when `ip6tables` exists; confine
`TRAP_DATA_DIR` expectations (document `/data`).

---

## LOW

- **L1. Stale generated bundle on disk.** `tools/honeypot-proxy/out/` (gitignored)
  predates the current renderer — verified diff: no `limit_req`/upgrade `map`,
  decoy Host not rewritten to maze www, weaker timeouts, no `TRAP_TRUST_PROXY`.
  Fix: regenerate before use or delete `out/`; add a freshness assertion to
  `test/honeypot-proxy.test.js`.
- **L2. gen-world `--llm` redirect surface.** `tools/gen-world/generate.mjs:50-61`
  uses default redirect following with a Bearer key (fetch strips `Authorization`
  cross-origin, but the endpoint is operator-supplied) and allows plaintext HTTP
  with `GENWORLD_LLM_ALLOW_HTTP=1` (`:47`). Output is validated before writing
  (`:76-83`) — good. Fix: `redirect: 'manual'` + re-validate, matching crawl.mjs.
- **L3. Generator consoles shell out.** `tools/gen-fleet/console.mjs:77` spawns
  the harness with `shell: true` on Windows; `--model` is charset-validated
  (`:165`) and argv prompts are fixed strings, but the brief path/paths embedded
  in the prompt file (`:236`) are unvalidated. `where ${name}` exec (`:40,47`)
  only interpolates template file values. Local-operator tools; keep model
  validation, avoid shell interpolation of paths.
- **L4. gen-world crawl robustness.** Unbounded `res.text()` (`crawl.mjs:56`);
  `String.fromCodePoint` on attacker-controlled entities can throw uncaught
  (`:88-89`); `isPrivateHost` IPv6 coverage is partial (`:19-22`, misses
  multicast/documentation/expanded v4-mapped). Dev-only tool, operator-seeded.
- **L5. Data-dir permissions rely on creation-time modes.** Files are `0600`
  (`src/telemetry.js:453,513,547`, `src/capture.js:14,77`, `src/config.js:133`,
  `src/access.js:21`), but `src/telemetry.js:450` mkdirs without mode/`chmod`
  and `src/capture.js:34` `0700` is ignored when the dir pre-exists. Fix:
  `chmod 0700` on load like the file chmod.
- **L6. Smoke image runs as root with offensive tooling.**
  `tools/smoke/Dockerfile:15-33,43` (nmap, tcpdump, samba, wireguard-tools, no
  `USER`). Test-only contexts with ephemeral ports, but nothing stops reuse.
  Fix: `USER node`. Base images/`apk` are unpinned everywhere (`Dockerfile:1,5`)
  — pin digests for reproducibility.
- **L7. Dashboard login throttling** — see M1 (token entropy makes this low alone).
- **L8. Junk artifact:** remove empty `deploy/examples/frontdoor/nginx.conf;C/`.

---

## Verified good (evidence)

- **No outbound connections in `src/net/*`.** Grep for `connect`/`fetch`/
  `request`/`createConnection` across all 24 modules: only listener creation
  (`createServer`/`createSocket().bind`) and replies to the initiating peer
  (WireGuard/TFTP/DNS/SNMP send to `rinfo`). FTP active mode refused
  (`src/net/ftp.js:1080`), PASV is inbound-only. Container adds iptables
  OUTPUT DROP + `cap_drop: [ALL]` (entrypoint-only caps), `read_only`,
  `no-new-privileges`, mem/pid limits (`compose.yml:15-26`).
- **Parser caps (server-side).** MQTT remaining-length ≤1 MiB rejected pre-wait
  (`mqtt.js:531`), LDAP BER depth 24 / len ≤64 KiB / buffer ≤256 KiB
  (`ldap.js:163,168,852`), DNS pointer jumps ≤16 / TCP len ≤4096
  (`dns.js:90,926`), SNMP iterative TLV, packet ≤4096, varbinds ≤100
  (`snmp.js:169,483,660`), SSH packet checked before body wait + string caps +
  256 KiB buffer (`ssh.js:434,627`), PG frame ≤64 KiB (`postgresql.js:1416`),
  MySQL inbound ≤64 KiB (`mysql.js:2195`), SMB frame ≤64 KiB (`smb.js:2280`),
  Redis header/bulk/pending caps (`redis.js:358-403`), memcached item/key caps.
  ZIP bombs are **served only**; server generation is fixed-cost
  (depth 6 × branch 3, ≤256 KiB inner, cache ≤8: `src/zipbait.js:231-258`) and
  nothing extracts archives server-side.
- **Accept-any auth is decoy-only.** LDAP simple bind (`ldap.js:671`), MQTT
  CONNACK (`mqtt.js:304`), NNTP AUTHINFO (`nntp.js:545-562`) reach only in-memory
  synthesized data/sinks (payloads hashed, never retained: `mqtt.js:332`,
  `nntp.js:586-590`); those modules import no filesystem or outbound clients.
- **Secret handling mostly mark-only.** Passwords/PG-MySQL scrambles, SNMP
  communities (`snmp.js:503`), WireGuard static keys (`wireguard.js:870-877`)
  and inner payloads (never retained, `:1072`) reach events only as keyed
  `[hidden:…]` marks; censor covers keys/JWT/cards/IBANs/private keys
  (`src/capture.js:100-309`). Exceptions are M3.
- **Dashboard/token.** Hash-only token file `0600` re-read per request, HMAC
  cookie `HttpOnly; SameSite=Strict` (`src/access.js:29-41`); token printed only
  on a TTY (`src/main.js:14`); dashboard Host allowlist + Origin/Content-Type
  POST guard + CSP (`src/dashboard.js:19-32`).
- **gen-proxy validation is sound.** Anchored domain/upstream/cert regexes,
  dashboard port never routable, real→`app`/decoy→`honeypot` enforcement,
  overwrite guard + atomic temp-rename writes (`validate-routes.mjs:10-11,43-44,92-99`,
  `gen-proxy.mjs:360-369`). Bundle segmentation (app⊥honeypot networks) holds
  in the renderer (`gen-proxy.mjs:216,266-275`).
- **`TRAP_ALLOW` semantics are consistent** (bypass counting/rate-limit, never a
  deny gate — LDAP comment `ldap.js:506-510` states it correctly); the risk is
  only identity spoofing via XFF/PROXY (H1/H2), not the list parsing
  (`src/config.js:10-18` is strict).

## Fix order

H4 (one-line caps) → H2 (one-line publish change) → H1 (trusted-peer gate before
shipping the feature) → H3 (validator regexes) → M1/M2 → M3 → rest.
