# Test-suite audit (READ-ONLY)

- Window: 2027-01-01T14:11:58-03:00 (start) to ~14:16-03:00; HEAD `a4acfe4`.
- `git status` at start: 20 modified (src/app,config,contentstore,dashboard.client,net/{ftp,gopher,imap,ldap,smb,stats},services,telemetry; test/contentstore,net-wiring) + untracked `src/proxyproto.js`, `test/{net-replay,proxyproto}.test.js`, 3 audit docs. Other agents edited source/tests concurrently throughout (41 dirty entries by end; e.g. the gen-fleet injection test appeared mid-audit). Verdicts are as-of the files read; line refs may drift.
- Counts: anchored `^\s*(test|it)\(` = 738 declarations; runner counts loop-generated tests (edge/proxy/hospital/shop run ×2 env variants) = 746. LOC = `wc -l` at start (gen-fleet refreshed).
- Scope: 65 files in `test/*.test.js`, 19,390 LOC. No repo file edited except this report; scratch/log under `%TEMP%\opencode\`.

## Full-suite run (win32 host, node v24.10.0)

`node --test test/` fails immediately on win32 (`Cannot find module '...\test'`, treats dir as entry) — ran equivalent `timeout 900 node --test test/*.test.js`, 105.8 s:

| Result | Count |
|---|---|
| tests / pass | 746 / 743 |
| fail | 2 — `gen-fleet.test.js` console-loop, `gen-world.test.js` console-loop stub-ok |
| skipped | 1 — ssh real-OpenSSH client (win32: SSH_ASKPASS/setsid unavailable, ssh.test.js:839-844) |
| cancelled / todo | 0 / 0 |

The 2 failures are **concurrent-edit flakes, confirmed**: both consoles abort ("harness modified files outside …") because other agents touched repo files (tools/smoke/README.md; src/net/postgresql.js,tds.js) during the stub run. Rerun alone: `node --test test/gen-fleet.test.js test/gen-world.test.js` → 26/26 pass. Structurally flaky: the stub-harness tests diff the whole tree before/after a 2–10 s child run, so *any* concurrent edit (or editor save) fails them. Fix: copy the tool tree to tmp and diff there, or snapshot only harness-writable paths.

## Cross-cutting findings

### Boilerplate overlap (same assertion shape, per-protocol)
- `descriptor shape` first test: 16 files (dns,finger,ftp,gopher,ident,ldap,memcached,mqtt,nntp,pop3,postgresql,proxy-decoy,redis,smb,smtp,snmp,ssh,tds,telnet,tftp,whois). Unique per module (name/port/transport) but could be one table-driven contract test over `NET_MODULES`.
- `close is idempotent and drain exists`: memcached:277, mqtt:305, snmp:291, pop3:395, whois:359, ftp:524 (stronger: drain drops sessions), tds:346, telnet:347 inline.
- `same secret → same bytes` restart determinism: dns:579, ident:203, ldap:477, mysql:813, postgresql:590, redis:733, tds:922, telnet:266, tftp:450, gopher:109. Each pins a different derivation (salt/banner/version) — keep, but cheapest to table-drive.
- `tarpit scales with cfg.delayMs`: finger:223, gopher:251, ident:221, whois:297+319, proxy-decoy:560. Lower-bound elapsed asserts are load-safe; finger/whois use the recording-hook form (good), whois:319/proxy-decoy:560 pay real 120–800 ms.
- `stays quick <250ms` wall-clock perf test duplicated verbatim: code:21, inner:19, layers:24 (identical helper + inputs shape).

### Overlap pairs (same behaviour asserted in 2+ files)
- **code + inner + layers + escapes + headers** (unit part): all call `techniquesOf()`/`tracesOf()` (learn.js/traces.js) with the same `of()` helper; escapes/layers/inner overlap on double-encoding. Merge into one techniques file; keep distinct payload tables.
- **edge + malformed**: both pin "no Node answer leaks, 400 page is nginx's, counted" over raw sockets (edge:12, malformed main test), plus near-identical `raw()` helper copied into allow/edge/headers/malformed/traversal.
- **trap + says**: 429/503 generation paths (trap rate-limit test vs says held-connection 503).
- **trap + cost**: token counting (trap:134) vs money conversion (cost) — cost's unique part is only the € mapping.
- **trap + tools**: diagnosis labelling (trap "diagnosis tells agent/script/wordlist apart") vs UA→label table.
- **audit + review + compact**: world-coherence invariants (same person/computer/dates everywhere) asserted from different entry points; each has unique slices, boundaries fuzzy.
- **mailstore + pop3/imap**: cross-protocol byte equality re-derives what pop3/imap tests already check singly; the *equality* is the unique value.
- **hospital + shop**: same crawl-≤500-pages profile pattern, different trade vocabularies — acceptable duplication.
- **mysql + postgresql + tds**: TLS-cert-deterministic + login-inside-TLS shape ×3 (three separate cert builders, so per-module coverage is justified).
- **config + net-wiring**: strict-switch tables (TRAP_* vs HP_PROXY_PROTOCOL) — analogous, not duplicated assertions.

### Brittle / mirror tests (expected value computed by the code under test, or string snapshots)
- **Censor-mark mirror** `[hidden:${world.hex(10,'censor',v)}]`: postgresql:330, smtp:279/301, telnet:186/224, ssh:533/607, proxy-decoy:78 (`markOf`). Pins mark *format*, not just non-leakage; a format change that still hides secrets fails 6 files. Prefer `/^\[hidden:[0-9a-f]{10}\]$/` + `!includes(secret)` (mqtt:203 already does this).
- **Contentstore oracle**: ftp:552, smb:1552, gopher:292 compute `store.render(slug,sid)` and compare wire bytes to it — pins *wiring/sid*, not content correctness (contentstore.test.js pins rendering itself). Acceptable but label it wiring-only; ftp also mirrors sid derivation (`world.hex(8,'sid','127.0.0.1')`) which breaks silently if sid derivation changes in lockstep.
- **Static source scans**: ldap:232 (no `net`/`fs` tokens in ldap.js), proxy-decoy:174 (egress scan), trap:398ff ("service makes no outgoing connections" reads every src/*.js), trap:165 + cost:33 (regex over dashboard.client.js). String scans have false positives/negatives and churn with refactors; ldap/proxy-decoy already have behavioural canary tests (loopback-canary) that carry the invariant better.
- **Snapshot trivia**: tools.test.js (UA→short label table), trap token-range/format regexes, gen-world `harnesses.json` length==18, net-wiring `HP_PROTOCOLS=all` length==24 — pin counts/labels, not behaviour; cheap but pure churn on legitimate additions.
- **Would pass if behaviour broke**: gen-fleet/gen-world "renderFleet is deterministic" compares render-to-render (catches nondeterminism only); several `assert.match(..., /frontend:/)` render checks would pass with wrong ports/bindings (see gap g).

### Flaky risks (from code evidence)
- **Known capture flake, explained**: capture.test.js:138 `no input is slow` asserts `process.cpuUsage()` <700 ms per input, ×2 censors (`each()` over compact+full worlds), single-shot (no best-of). cpuUsage excludes other test *processes*, but includes GC/pause and any in-process contention; on a throttled/loaded core a pathological-but-linear input can exceed 700 ms. The neighbouring test (capture:146) does it right: best-of-3, relative ratio vs plain input. Fix `no input is slow` the same way (best-of-3 + ratio, or ≥2 s absolute). It passed in this run.
- Wall-clock `<250ms` "stays quick" (code/inner/layers): `performance.now()` under parallel file load (node --test runs files in parallel) — the classic load flake; make relative/best-of.
- Upper-bound elapsed asserts: whois:89 `<2000`, proxy-decoy:591 `<1500`, trap:868 `<3000`, tds:449 `<4000` — safe-ish margins but load-sensitive.
- Fixed sleeps as synchronisation: shutdown.test.js (close at 40 ms into a ~215 ms tarpit — 175 ms race margin), says.test.js (100 ms hold then expect 503), ldap:436, postgresql:164/266/307, redis:617/627, mysql:802/921. Poll-with-deadline helpers elsewhere (smtp:137, ssh:279) are the robust pattern already used in-repo.
- `freePort()` TOCTOU (bind 0 → close → rebind): adapt:13, compact:14, puzzles:19, trap:22 — under parallel files another process can take the port between close and rebind; prefer port 0 wherever the API allows.
- gen-fleet/gen-world console loops: tree-diff guard vs concurrent edits (observed failing, above) + each stub test spawns many node processes (2–5 s/test).
- Port usage otherwise exemplary: ephemeral port 0 + 127.0.0.1 everywhere; no fixed-port binds found.

## Per-file verdicts

| File | tests / LOC | Uniquely pins | Verdict |
|---|---|---|---|
| adapt.test.js | 10 / 220 | Adapt/firewall learning, lead generation caps | KEEP |
| allow.test.js | 2 / 27 | TRAP_ALLOW CIDR parsing + allowlisted scanner uncounted (security) | KEEP |
| audit.test.js | 32 / 318 | Cross-surface coherence + flood counting + log perms | KEEP (overlaps review/compact) |
| bypass.test.js | 2 / 24 | Header-bypass detection shown-not-blocked | KEEP |
| callback.test.js | 1 / 25 | Callback-domain operator linking (spoof-resistant) | KEEP |
| capture.test.js | 13 / 159 | Secret redaction everywhere incl. escapes/JSON-in-JSON | FIX perf flake (see above) |
| code.test.js | 4 / 28 | Code-injection/deserialization techniques | MERGE → techniques file w/ inner,layers,escapes |
| compact.test.js | 24 / 341 | TRAP_COMPACT world/token/header invariants | KEEP |
| config.test.js | 3 / 23 | Strict env switches, epoch, numeric ports | KEEP |
| contentstore.test.js | 14 / 341 | Doc catalogue/render/corpus loading + HTTP flag | KEEP |
| cost.test.js | 2 / 38 | Tokens→€ and busy-time (unique); reads dashboard.client.js source | FIX brittle source regex |
| dns.test.js | 20 / 659 | Wire DNS: AXFR refusal, ANY truncation, amplification guard | KEEP |
| edge.test.js | 0* / 28 | Node-leak-free errors, counted, compact+full | MERGE w/ malformed |
| escapes.test.js | 2 / 27 | Broken-escape tolerance in technique/trace extraction | MERGE → techniques file |
| finger.test.js | 17 / 243 | Finger wire behaviour, rate limit, fake-ctx tolerance | KEEP |
| forwarded.test.js | 1 / 19 | XFF port stripping for session grouping (spoof-adjacent) | KEEP |
| ftp.test.js | 24 / 611 | FTP wire, PASV, bait token, restricted dirs, contentstore RETR | KEEP (mirror-oracle noted) |
| gen-fleet-probe.test.js | 5 / 116 | Probe refuses loopback/private literals (SSRF guard) | KEEP |
| gen-fleet.test.js | 8 / 144 | Fleet validation incl. YAML-injection, render, CLI | FIX console-loop tree-diff flake |
| gen-world.test.js | 18 / 276 | Corpus validation, crawl robots/private refusal, CLI | FIX console-loop tree-diff flake |
| gopher.test.js | 14 / 308 | Gopher menus, traversal, contentstore docs menu | KEEP |
| headers.test.js | 1 / 30 | Log4Shell in any header (unit + wire) | MERGE → techniques file |
| honeypot-proxy.test.js | 13 / 218 | Proxy spec validation, cert-injection regression, render | KEEP (exemplar) |
| hospital.test.js | 3* / 72 | Hospital profile voice/time/coherence | KEEP |
| ident.test.js | 15 / 248 | Ident wire, INVALID-PORT, rate limit | KEEP |
| imap.test.js | 9 / 414 | IMAP commands, STARTTLS handshake, APPEND capture | KEEP — gaps c,d,j |
| inner.test.js | 3 / 26 | SSRF inner-address recognition in all disguises | MERGE → techniques file |
| layers.test.js | 3 / 31 | Double-escaped attack recognition | MERGE → techniques file |
| ldap.test.js | 19 / 486 | BER wire, filters, no-StartTLS honesty | FIX static source-scan test |
| log.test.js | 20 / 416 | Crash-torn log/capture repair, run markers, byte limits | KEEP |
| mailstore.test.js | 8 / 304 | POP3==IMAP==HTTP-archive byte equality | KEEP |
| malformed.test.js | 2 / 31 | Broken HTTP gets nginx 400 page, compact+full | MERGE w/ edge |
| memcached.test.js | 12 / 283 | Memcached text protocol semantics | KEEP |
| mqtt.test.js | 11 / 312 | MQTT QoS flows, malformed closes | KEEP |
| mysql.test.js | 20 / 943 | MySQL auth scrambles, TLS upgrade, prepared stmts | KEEP |
| net-replay.test.js | 3 / 90 | Dashboard counters rebuilt from log on restart | KEEP (new in audit window) |
| net-stats.test.js | 12 / 164 | Net-stat counting, caps, listener sanitisation | KEEP |
| net-wiring.test.js | 6 / 111 | Listener wiring, HP_PROTOCOLS dedupe/collisions, trust defaults | KEEP (covers e) |
| nntp.test.js | 11 / 403 | NNTP commands, POST capture-discard | KEEP |
| pop3.test.js | 17 / 408 | POP3 auth/APOP, STLS only with material | KEEP |
| postgresql.test.js | 17 / 624 | PG wire, MD5/cleartext auth, TLS upgrade | FIX mirror mark (330) |
| proxy-decoy.test.js | 18 / 612 | SOCKS/HTTP proxy refusal, canary, staged stalls | FIX mirror markOf; static scan |
| proxy.test.js | 0* / 21 | Absolute-form open-proxy probing classification | MERGE w/ edge/malformed wire file |
| proxyproto.test.js | 13 / 294 | PROXY v1/v2 parse, trust gate, pipelining | KEEP (covers a; new in window) |
| puzzles.test.js | 10 / 208 | Bait solvability chains verified independently | KEEP |
| redis.test.js | 18 / 785 | RESP2/3 wire, MULTI, dangerous commands never dial out | KEEP |
| review.test.js | 24 / 241 | Generated-world temporal/economic coherence | KEEP (overlaps audit/compact) |
| says.test.js | 2 / 28 | Status-line ↔ error-page title coherence | KEEP |
| shop.test.js | 3* / 82 | Shop profile voice/time/coherence | KEEP |
| shutdown.test.js | 1 / 30 | In-flight request keeps log+capture through close | FIX 40 ms sleep race |
| smb.test.js | 25 / 1575 | SMB2/NTLMSSP wire crypto, shares, pipes | KEEP |
| smtp.test.js | 8 / 490 | SMTP auth/TLS gating, DATA caps, cert determinism | FIX mirror marks (minor) |
| snmp.test.js | 12 / 303 | SNMP v1/v2c BER, amplification cap | KEEP |
| ssh.test.js | 26 / 912 | SSH transport crypto, auth variants, real OpenSSH (gated) | KEEP |
| tds.test.js | 32 / 969 | TDS PreLogin/Login7/RPC, encryption modes | KEEP |
| telnet.test.js | 10 / 349 | Telnet IAC, login tarpit, fake shell | FIX mirror mark (186,224) |
| tftp.test.js | 17 / 460 | TFTP TID hop, blksize clamps, amplification bucket | KEEP |
| tokenfile.test.js | 2 / 54 | Unreadable dashboard-token stops dashboard only | KEEP |
| tongue.test.js | 8 / 86 | Turkish-locale world coherence | KEEP |
| tools.test.js | 1 / 15 | UA→tool label table | DELETE-CANDIDATE / merge into trap diagnosis |
| trap.test.js | 54 / 959 | Maze HTTP surface, tokens, dashboard auth, operators | FIX src-scan tests; add throttle test (gap f) |
| traversal.test.js | 2 / 40 | Path-traversal labelling (in-site vs escape) | KEEP (mergeable w/ edge) |
| whois.test.js | 15 / 375 | Whois records, rate limit, tarpit routing | KEEP |
| wireguard.test.js | 12 / 841 | WG handshake vs published vectors, cookie path | KEEP (anti-mirror exemplar) |
| zipbait.test.js | 6 / 156 | AE-2 bait verified by independent reader | KEEP (anti-mirror exemplar) |

\* loop-generated (×2 env variants in code, 1 declaration). No file is wholesale worthless; the deletable mass is the duplicated boilerplate listed above (~6 perf tests, ~16 descriptor tests, ~8 close tests, tools.test.js).

## Gaps (ranked; a–j verdicts included)

**1. (d) Censor-throws fail-closed — CONFIRMED GAP, inconsistent implementations, no tests.**
imap.js:498 and ldap.js:490 catch and emit `[hidden:sha256…]`; ident.js:161 (current tree) also fails closed; but ftp.js:378 `censorText` returns the *raw* string when `censor.text` throws (`callW` → undefined → `String(s)`) — a raw username/secret can reach events. No test anywhere injects a throwing censor (grep: zero). Sketch (imap + ftp at minimum, then sweep all net modules): `ctx.censor={text(){throw new Error('x')}}`, login with secret `zzTOP`, assert every emitted event has no `zzTOP`, matches `/^\[hidden:/`, and the session still answers. Decide one policy (fail-closed) and pin it per module.

**2. (c) IMAP cumulative literal cap — CONFIRMED GAP (implementation present, untested).**
imap.js:591 caps per-literal *and* cumulative `literalBytes`, ≤64 literals, pre-auth; handler replies `NO [TOOBIG]` (imap.js:680). imap.test.js only APPENDs one small literal. Sketch: override cap small via cfg (`mailMaxBytes`), send LOGIN with 3×40%-cap `LITERAL+` literals in one command → expect `[TOOBIG]`, no OOM/retention; repeat with 65 tiny literals; assert server still serves a fresh connection.

**3. (f) Dashboard login throttle — CONFIRMED GAP.**
dashboard.js:12-65: failures 1–2 instant, then `(count-2)*1000` ms capped 5 s, 60 s expiry, 1000-entry map, cleared on success. trap.test.js dashboard test fires 5 wrong logins but asserts only 401s (and silently pays the delays). Sketch: measure elapsed of 1st/2nd wrong login (<300 ms), 3rd (≥800 ms), success resets (next wrong fast again); keep total added time ~2 s.

**4. (h) app.close() drain ordering + failed-listener reporting — PARTIAL GAP.**
Unit half covered: net-stats.test.js:115 sanitises `Error('EADDRINUSE')`→string, overview exposes listeners. Integration half missing: no test forces a bind failure through `startApp` (app.js:132-152 keeps configured port + error for dashboard) nor verifies close() drains trap before `closeAllConnections`, races net `drain()` against `drainMs`, and emits nothing after (app.js:153-170; shutdown.test.js covers only the trap-log half). Sketch: occupy telnet port, startApp with HP_PROTOCOLS=telnet → assert `netPorts.telnet==configured`, overview `listeners[]={up:false,error:/…/}`; open a telnet session, `close()` with small drainMs → resolves <2 s, port refuses, no telemetry after.

**5. (j) Mail TLS material identity — PARTIAL GAP.**
Per-module honesty is tested: smtp omits STARTTLS when `tlsOk` false, imap omits when `tlsCred` null, pop3 advertises STLS only with ctx material (pop3:113,353), ldap never advertises StartTLS, ftp refuses AUTH TLS 522. Untested: imap.js:98 claims SMTP/IMAP/POP3 present the *same* certificate (shared `tls-key`/`tls-serial` labels) — no cross-protocol fingerprint comparison exists; imap cert restart-determinism untested (smtp:432 tests its own). Sketch: via startApp (smtp+imap+pop3), `tls.connect` each STARTTLS/STLS, assert equal `fingerprint256`, CN=`mail.<domain>`; restart, assert unchanged.

**6. (g) Frontdoor compose 8088 loopback pin — CONFIRMED GAP.**
`deploy/examples/frontdoor/compose.override.yml:13` hard-pins `"127.0.0.1:8088:8088"` (frontend-only ingress; publishing would bypass vhost masking/XFF trust). Zero tests reference frontdoor/that file (gen-fleet render test checks nginx `proxy_pass …:8088` only). Sketch: read the override, assert the 8088 and 9091 lines start `127.0.0.1:` and no `${HP_BIND…}:8088` form appears; assert `TRAP_TRUST_PROXY: "1"` present.

**7. (i) Contentstore corpus via FTP/SMB listings — PARTIAL GAP.**
Covered: FTP RETR/SIZE of store docs (ftp:543), SMB CREATE/READ of README (smb:1540), Gopher menu+RETR incl. slug titles (gopher:287). Not covered: FTP `LIST/NLST/MLSD` of the docs dir and SMB `QUERY_DIRECTORY` exposing store slugs/sizes — the listing is where size/slug oracles and corpus reachability would leak. Sketch: with TRAP_CONTENTSTORE=1, LIST docs/ → every store slug present, MLSD size == `Buffer.byteLength(store.render(slug,sid))`; SMB QUERY_DIRECTORY on a share → README/bait entries with matching sizes.

**8. (b) gen-fleet YAML injection — NOW COVERED (added during this audit), one residual.**
gen-fleet.test.js:22 rejects `image: 'nginx:alpine\n privileged:true'`, bad protocols, `parent:'eth 0'`; validator anchors IMAGE/IFACE (validate-fleet.mjs:11-13,41,59) and render now `JSON.stringify`s protocols (gen-fleet.mjs:28). Residual: protocols case is just `'bogus'`, not a quote/newline payload, and no render-level assert that a quote-bearing protocols value cannot break out. Sketch: add protocols=`ssh",\n privileged: "x` → validator error mentioning `.protocols:`; renderFleet on a *valid* quoted-safe spec → compose parses (string check: no unquoted `HP_PROTOCOLS:` line).

**9. (a) PROXY-protocol trust gate — COVERED (new this window), minor residuals.**
proxyproto.test.js:275 untrusted peer: header stripped, claimed IP ignored (`trustedPeers.has()=false`); :253 trusted loopback honoured through startApp; net-wiring pins default trust (loopback/private yes, public no, `''`=nobody). Residuals: `::ffff:`-mapped peer, throwing trust checker (peerTrusted catch→false, proxyproto.js:44), and an end-to-end untrusted case via cfg (`HP_PROXY_TRUST` to a non-loopback range is untestable on loopback — unit level is the right place).

**10. (e) HP_PROTOCOLS duplicate / http-proxy collision — COVERED.**
net-wiring.test.js: `ssh,ssh,telnet` dedupes; `proxy-decoy` with `HP_HTTP_PROXY_PORT=22` and `=1080` (socks alias) both throw `/collide/`; `all` = 24 protocols with `ports['proxy-decoy']==ports.socks`. Closed — no action beyond keeping the alias assertion when protocols are added (the ==24 count will churn).

### Additional gaps found
- **gen console tree-guard self-flake** (above): the guard that protects the repo makes the tests fail under concurrent work — and under `node --test` parallelism with any future dirty-tree CI. Fix by running the stub in a copied tmp tree.
- **No tarpit-hook call-contract test at app level**: per-module delay tests exist, but nothing asserts startApp's shared tarpit is what net modules receive (only observable via effects). Low risk.
- **win32-only holes**: real-OpenSSH e2e skipped (ssh:843), dashboard-token `0600` mode assert skipped on win32 (trap) — both documented in-test; acceptable, note for Linux CI.
