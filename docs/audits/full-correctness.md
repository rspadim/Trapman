# Full correctness / interop audit (2027-01-01, disk state incl. uncommitted work)

Scope: docs-vs-code drift, TRAP_CONTENTSTORE cross-surface coherence, wire-format
spot checks, startApp lifecycle, HP_* config surface. Read-only audit; scratch
scripts ran from Temp and imported the repo in-process (repo files untouched).

Tests run on host node (this pass): contentstore, mailstore, ftp, gopher, smb,
config, nntp, ldap, mqtt, mysql, pop3, ssh, postgresql, redis, snmp, dns, tftp,
shutdown, net-wiring, net-stats, proxyproto, net-replay —
**306 pass / 0 fail / 1 skipped** (gated OpenSSH-client test, win32).

## Mid-edit state of src/app.js (flag)

The working tree has uncommitted changes: `src/app.js`, `src/config.js`,
`src/net/stats.js`, `src/telemetry.js`, `src/dashboard.client.js`,
`src/proxyproto.js` (new, 513 lines), `test/proxyproto.test.js` +
`test/net-replay.test.js` (new). The app.js diff looks **coherently landed**,
not half-applied: PROXY-protocol install brackets the listener loop with
uninstall in `finally` (app.js:118-140), netStats is created before Telemetry
and fed by `onReplay` (app.js:64-69), dashboard text matches the new replay
semantics, and the new tests pass. Two smells: (a) `installProxyProtocol` is
statically imported (app.js:12) although the comment at app.js:121-123 claims
a dynamic import so the patch target is unneeded when off — the import itself
also pulls `node:http`'s Server class into the app graph via proxyproto.js:2;
(b) `ctx.proxyProtocol` (app.js:106) is consumed by **no** net module (grep:
only app.js/config.js) — stripping depends entirely on handlers being
registered on servers *during* `start()`, while the patch is installed.

## Findings, severity-ordered

### High — SMB3.1.1 encryption-capabilities context is still malformed (smoke F1 remnant)

`src/net/smb.js:1161-1167` allocates 6 bytes for a context it describes as
"AES-128-GCM + AES-128-CCM": CipherCount=2, then only one cipher id (1) at
offset 4. MS-SMB2 expects CipherCount cipher ids inside DataLength; a parser
reading 2 ciphers consumes the next context header/padding as cipher #2.
This is the mutated remnant of smoke-matrix F1 ("advertises zero ciphers",
docs/audits/smoke-matrix.md) — count was fixed 0→2, payload was not.
`src/net/smb.js:1175` also always writes StructureSize=65, including
pre-3.1.1 dialects whose struct is 64 bytes. Fix: `Buffer.alloc(8)`, write
ids 2 and 1; emit StructureSize 64 when chosen < 0x0311. Repro: negotiate
SMB3.1.1 offering context 0x0002; dump the response context bytes.
(Positive: F1 suspect #1 is fixed — Type2 now sets TARGET_INFO|0x00800000,
smb.js:93-94,402.)

### Medium-high — Corpus slot placeholders leak raw into titles everywhere

`src/contentstore.js:73,147` keeps corpus titles verbatim; `renderCorpus`
(src/contentstore.js:245) prints `entry.title` as line 1 without `fillText`.
fillSlot is applied to the body only. Empirical (scratch, live app):
Gopher menu and doc line 1 show `Onboarding batch {{batch_id}}: mentor
sign-offs…` — a template artefact no real server emits, visible to any
visitor. Fix: run `fillText(entry.title, slug, sid)` in renderCorpus and in
`docs()`/`titleOf` (titleOf has no sid — either fill with sid='' or strip
placeholders there; Gopher menu at gopher.js:249-253 uses titleOf).

### Medium — "Byte-identical across surfaces" holds only per surface-specific filename

contentstore.js:1-5 promises byte-identical text for the same (world, slug,
sid). True only if you already know each surface's filename for the slug:
HTTP serves `/docs/<slug>.txt` (services.js:592-605); FTP serves a fixed
built-in file set where `addFile` stamps `docSlug` only for `/docs/*.txt`
present at build (ftp.js:198-199) — the HTTP name
`/docs/backup-instructions.txt` is a 550 on FTP, whose name is
`backup-token.txt`; Gopher accepts both `docs/<slug>.txt` and legacy names
(gopher.js:275-278); SMB maps *every* text entry through
`docForPath(share, path)` (smb.js:640) with per-share bait filenames.
Worse, `docForPath` keyword/hash fallback only ever returns built-in slugs
(contentstore.js:160-181): corpus docs are unreachable via FTP and SMB
entirely, and hash-fallback files (e.g. FTP `/docs/about.txt` →
roster-notes, scratch-verified) map differently per share/surface because
share+path feed the hash. Wire bytes also differ by encoding: FTP TYPE I ==
store.render byte-for-byte (scratch-verified, SIZE agrees), TYPE A is CRLF
(ftp.js:789-791) while SIZE still reports the LF length; Gopher strips the
trailing LF and re-terminates CRLF (gopher.js:278) — same text, not same
bytes. Tests mask this by comparing each surface against
`render(docForPath(<that surface's args>))`. Fix: pick one canonical
filename set per surface (or document the mapping as the contract), and
either let FTP/SMB expose corpus slugs or stop claiming corpus coherence.

### Medium — Gopher menu lists the same document twice under different selectors

Legacy DOCS (gopher.js:23-29) map via docForPath: index.txt → archive-index
and notices.txt → archive-index (contentstore.js:174,177). Scratch fetch of
the live menu shows two `Archive index` items; both selectors render
identical bytes. A fingerprint (real menus don't duplicate) and wasted
selector space. Fix: dedupe in docsMenu (gopher.js:243-256) by slug the way
the extra-slug loop already dedupes for appends.

### Medium — Flaky-download attempt counters are global, not per-session

HTTP: `docAttempts` in services.js (per slug, all sids) decides the 503s;
FTP: `retrAttempts` per path (ftp.js:799-802), also global. One visitor's
failures shift another visitor's deterministic outcomes — a fresh sid can
get a 503/451 on its first try because a stranger exhausted attempts, and
the same sid sees different flakiness on HTTP vs FTP for the "same" doc.
Fix: key both maps by (sid, slug/path).

### Medium-low — Config: duplicate protocol name throws a false port collision

`HP_PROTOCOLS=ssh,ssh` → `HP_SSH_PORT and HP_SSH_PORT collide on 22`
(scratch-verified; src/config.js:92-98 — dedupe is missing; `all,ssh` works
only because 'all' short-circuits at config.js:88). Fix: `[...new Set(protoList)]`
before the collision loop. Related gaps, same loop: the collision check only
tests `netPorts[p]` for enabled names, so for `proxy-decoy` it checks the
SOCKS port but never `HP_HTTP_PROXY_PORT` — `HP_PROTOCOLS=proxy-decoy,ssh`
with HP_HTTP_PROXY_PORT=22=HP_SSH_PORT configures clean, then the whole
proxy-decoy module fails at runtime (proxy-decoy binds socks, then http
fails; it does clean up the socks listener, proxy-decoy.js:1122-1131, so no
leak — but both sub-listeners die for a config error). Fix: also collision-
check `httpProxy` (and TRAP_PORT/DASH_PORT) when proxy-decoy is enabled.
Also: HP_POSTGRESQL_PORT='' shadows HP_PGSQL_PORT (config.js:68 picks the
key by `!== undefined`, then number() defaults '') — scratch-verified
pg=5432 despite HP_PGSQL_PORT=15432; and invalid HP_<disabled>_PORT values
still throw at boot (config.js:60-84 parses all). Error text uses
`HP_PROXY-DECOY_PORT` (hyphen) for the alias — cosmetic.

### Medium-low — Failed listener reports port 0 in dashboard stats

On bind failure app.js catches per-module (app.js:131-136) but never sets
`netPorts[d.name]`; the setListeners map (app.js:141) then reports
`port: 0, up: false, error: 'failed to start'` — the configured (occupied)
port and the EADDRINUSE reason are lost (reason only in console.error;
scratch-verified: netPorts.ssh === undefined after a forced EADDRINUSE, all
other listeners stayed up). Fix: set `netPorts[d.name] = cfg.net.ports[d.name]`
in the catch and pass `error: e.message` through. The catch-and-continue
isolation itself is correct.

### Low — close() destroys HTTP connections before draining them

app.js:142-145 closes trap/dash and calls `closeAllConnections()` *before*
`await trap.drain()` — the drain cannot protect in-flight requests, contrary
to its comment. Net listeners are better behaved (drain race vs drainMs,
app.js:148-153). Measured with all 24 on ephemeral ports: boot 1.4s, idle
close 22ms, TCP+UDP ports rebindable immediately after close (scratch).
Fix: drain first, then closeAllConnections as the deadline fallback.

### Low — Docs drift bundle

- README Settings table (README.md:276-303) documents **neither**
  TRAP_CONTENTSTORE nor any HP_* knob, although the Dockerfile defaults
  `TRAP_CONTENTSTORE=1` + `HP_PROTOCOLS=all`. Operators cannot discover the
  net surface or the HTTP /docs route + its 503 flakiness from README.
  .env.example likewise lacks HP_PROTOCOLS/TRAP_CONTENTSTORE/HP_PROXY_PROTOCOL.
- README.md:313 preamble ("wrong credential is rejected") is contradicted by
  its own table rows for LDAP (any-bind, :335), MQTT (accept-always, :336),
  NNTP (accept-any, :329) — rows are accurate vs code (ldap.js:671-674 simple
  binds always succeed; mqtt CONNECT always CONNACK 0x20/0x0000; nntp.js:545),
  preamble is not.
- LDAP row overclaims slightly: SASL binds are rejected result 8
  (ldap.js:676-679), and a failed bind still sets boundDn. `ldapsearch -x`
  (simple) is unaffected.
- FTP row (README.md:328) omits STOR >1MiB → 552 (ftp.js:863); flaky-451 and
  the 25% deny subset match code (ftp.js:288,799-814). POP3 '+' continuations
  are correct ('+ VXNlcm5hbWU6' / '+ UGFzc3dvcmQ6', pop3.js:494,497; bare
  '+ ' for AUTH PLAIN, :487). MySQL row matches code: AuthMoreData [0x01,0x03]
  only when caching_sha2 verifies (mysql.js:2289), wrong → 1045 directly;
  minor: fast-auth success precedes the unknown-database 1049 check.
- WireGuard row says "black-hole tunnel… unknown keys get silence" — code
  also sends ambient ICMP echo (default on, wireguard.js:923) and answers
  inner DNS to 10.77.0.1 (wireguard.js:1555); README never mentions either.
- tools/smoke/README.md:3 says "all 20 net listeners" (now 24; table lists
  19 protocols, missing memcached/mqtt/snmp/wireguard) and its "Latest
  results" still shows smb/mysql FAIL (F1/F2) — F1 is partially fixed (see
  High), so the table is stale in both directions.
- Dockerfile comment "native ports (not implemented yet in phases 1-3)" is
  stale; all 24 are implemented.

## Wire-format spot checks (beyond the smoke matrix)

- **SSH kex honesty: good.** Server KEXINIT advertises only implemented
  algorithms (ssh.js:18,29-31: curve25519 ×2, AES-GCM/CTR, HMAC-SHA2;
  ext-info-s pseudo-algorithm is RFC 8308-correct). Two nits: for GCM the
  MAC fallback invents `hmac-sha2-256` the client never offered (ssh.js:718 —
  harmless under AEAD); SERVER_SIG_ALGS (ssh.js:28) lists rsa/ecdsa/sk-*
  although only the ed25519 decoy can succeed — queries for any blob get
  PK_OK (ssh.js:968-972), so the list is "processable", not "accepted".
- **SMB contexts:** preauth (count1/alg1/salt) and signing (count1/alg0)
  shapes are correct; encryption caps and StructureSize are the High above.
  Contexts are echoed only for 0x0311 and only if offered — netname never
  echoed back (smb.js:1147-1173), which matches MS-SMB2.
- **MySQL sequence across TLS upgrade: correct.** outSeq continues (login
  at seq 2 inside TLS, replies from 3; mysql.js:2396-2397, comment :2340);
  AuthSwitch expected-seq bookkeeping checks out (mysql.js:2428-2434).
- **PostgreSQL flush semantics: correct.** 'H' flushes outbox without
  ReadyForQuery; 'S' flushes with it (postgresql.js:1382-1387,1089-1099);
  extended errors set skipToSync until Sync. Flush always incurs one
  tarpit delay even for a pure Flush — timing-only fingerprint.
- **Redis HELLO: correct.** RESP3 → map (`%…` with empty set for modules),
  RESP2 → flat alternating array (redis.js:1426-1435); version/protocol
  negotiation errors match Redis strings.
- **MQTT QoS 2 inbound: correct but stateless** (mqtt.js:336,352-362):
  PUBLISH→PUBREC, PUBREL→PUBCOMP. No packet-id dedup set, so a DUP
  retransmit is re-logged as a fresh publish; outbound QoS flows are never
  originated (SUBACK grants QoS 0), so PUBREC/PUBCOMP receipts are ignored.
- **SNMP BER counters: correct.** uintContent prepends 0x00 when the top bit
  is set (snmp.js:112-121) — Gauge32 4294967295 and Counter32 encode as
  5-byte values parsers accept; TimeTicks drift is monotonic.
- **DNS TC/truncation:** TC bit and whole-record picking are right
  (dns.js:536-552), but the no-EDNS UDP limit is `min(512, max(256,
  4*reqLen))` (dns.js:526) — a ~33-byte query truncates above ≈256 bytes
  where real servers allow 512; a cheap fingerprint. EDNS version >0 is
  logged and ignored (dns.js:132) instead of BADVERS. ANY/UDP forces an
  empty TC response (dns.js:440) — acceptable modern behaviour.
- **TFTP blksize:** clamp 512..1468 with OACK counter-offer (tftp.js:91-92,
  366-367). Sub-512 offers are countered at 512 — legal negotiation (client
  follows OACK), though the test enshrines it as "clamped"; a client with a
  literal 256-byte buffer that ignores OACK would break. Real PXE clients
  follow OACK.
- **WireGuard cookie path: sound** (unit-level). Recompute-verify over
  current+previous 120s buckets (wireguard.js:1149-1158), bucket secret
  derived deterministically per bucket (1142-1144), mac2 over the first
  132 bytes; zero-mac2 under load earns a cookie reply (1223-1237). No
  stored secret table, expiry behaves across boundaries.

## Lifecycle (scratch, single process, all ports ephemeral)

boot 1.4s / 24 listeners; close 22ms idle (proxy-mode close 4ms); ssh/ftp TCP
and wireguard UDP ports rebindable immediately after close; forced
EADDRINUSE on ssh leaves the other 23 listeners up (app.js:131-136 catch)
but loses the port in stats (finding above); with HP_PROXY_PROTOCOL=1,
`net.createServer` is identity-restored after startApp returns, a plain
(no-header) SSH client still gets its banner through the peek path, and a
fresh server created after close is unpatched (listenerCount normal).
Caveat: patching only covers servers created/registered during start()
(finding in Mid-edit state). Fire-and-forget `server.on('error',…)` in
several module listenOne paths (e.g. proxy-decoy.js:1114) means *post-bind*
listener errors after startup are swallowed silently.

## Config surface summary

loadConfig is strict in the right places: unknown HP_PROTOCOLS names throw
with the known list (config.js:89; note `socks`/`proxy-http` are *not* valid
names — `proxy-decoy` is, and app.js's netPorts key 'proxy-http' invites the
guess), TRAP_* switches reject 'true'/'yes', HP_PROXY_PROTOCOL accepts only
unset/''/'0'/'1' (config.js:101 — stricter than SWITCHES, which also allow
false/no/off; inconsistent but tested and deliberate), port ranges validated
for every HP_<PROTO>_PORT including disabled protocols. Bugs: duplicate-name
false collision, httpProxy-port collision blind spot, HP_POSTGRESQL_PORT=''
shadowing — all in the config finding above.
