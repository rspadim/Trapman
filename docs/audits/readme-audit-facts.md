# README factual-correctness audit (working tree, read-only)

Scope: `README.md` on disk (uncommitted; `git diff README.md` is only mermaid
restyling — HEAD `ae2bf6b` already carries the fork text, so this audits the
whole file). Every claim below was checked against code/config in this repo.
`npm test` was re-run for this audit (win32, node v24): **755 tests, 754 pass,
1 skipped, 0 fail** (~90 s). No source or README file was edited.

Verdict: **0 High, 3 Medium, 8 Low** findings. Everything else sampled
(quick start, all 24 native ports, settings defaults, proxy/front-door
numbers, tool claims, smoke/suspect counts, Dockerfile defaults) verifies.

## Medium

### M1 — TDS is accept-mostly, not decoy-only (README:125-129, 156)
Claim: credentials protocols reject anything but a planted decoy, with only
"three documented accept-any decoys (LDAP, MQTT, NNTP)"; TDS row says world
`db` credentials accept, seeded deny-set rejects.
Evidence: `src/net/tds.js:7` "auth is deterministic accept-mostly with a seed
deny-set"; `src/net/tds.js:1023-1030` — any non-empty SQL-auth login is
accepted unless `chance(0.25,'tds-deny',user,passwordMark)` hits (world-token
`checkCred` short-circuits to accept first). SSPI/integrated are refused.
Fix: add TDS as a fourth accept-mostly exception in :128-129 and rewrite :156
to "Any non-empty SQL login accepted except a 25% seeded deny (`18456`);
SSPI/integrated refused; world `db` token also accepts."

### M2 — DNS: out-of-zone is REFUSED, not NXDOMAIN (README:83, 163)
Claim: "`NXDOMAIN` elsewhere".
Evidence: `src/net/dns.js:447` out-of-zone → rcode 5 REFUSED; `:450`
in-zone unknown → rcode 3 NXDOMAIN (reverse misses also NXDOMAIN, `:439`);
AXFR/IXFR refused+logged verified (`:429-432`, `:848`).
Fix: "`NXDOMAIN` for unknown in-zone names, `REFUSED` outside the zone".

### M3 — NNTP is not served "over the shared documents" (README:82)
Claim: NNTP = "News server over the shared documents".
Evidence: `src/net/nntp.js:2-3` articles/groups "rendered on demand from
ctx.world only"; `:21` local article templates; `:360` `renderArticle`.
NNTP has no contentstore import/use (unlike ftp `src/net/ftp.js:5`, smb
`src/net/smb.js:38`, gopher `src/net/gopher.js:9`).
Fix: "Fictional newsgroups rendered from the shared world".

## Low

### L1 — Test total is 755, not 754 (README:452-454)
Evidence: this audit's run — `tests 755 / pass 754 / skipped 1 / fail 0`;
`docs/audits/test-suite-audit.md:5,14` is stale (746 at an older HEAD).
Fix: "`npm test` — 755 tests (754 pass, 1 win32-only skip: real OpenSSH)".

### L2 — "Byte-identical" documents are CRLF-translated on FTP/Gopher wires (README:113-115)
Evidence: same `render(slug,sid)` bytes, but FTP defaults to TYPE A
(`src/net/ftp.js:538`) and converts LF→CRLF (`:815`; TYPE I stays raw), and
Gopher strips the trailing LF (`src/net/gopher.js:282`) and emits CRLF lines
(`:465`). HTTP/SMB serve the raw bytes (`src/services.js:34`,
`src/net/smb.js:650`).
Fix: "serve identical document content per session (FTP ASCII mode and
Gopher transliterate line endings to CRLF on the wire)".

### L3 — HP_PROXY_TRUST default also trusts link-local + ULA (README:185-186, 323)
Evidence: `src/config.js:117` default =
`127/8, 10/8, 172.16/12, 192.168/16, 169.254/16, ::1/128, fd00::/8, fe80::/10`;
`:118-119` unset=default, `''`=nobody (that part is correct).
Fix: "default loopback + private + link-local/ULA ranges (`src/config.js:117`)".

### L4 — Suspect-net's 99 checks are not all cross-protocol (README:109-110)
Evidence: 99 = total wire checks (`docs/audits/suspect-net.md:4`: 95 PASS /
4 WARN / 0 FAIL); many are single-protocol (e.g. `scripts/suspect-net.mjs:334`
SSH signature, `:451` DNS timing); cross-protocol ones exist (`:1722`
smtp==imap cert).
Fix: "checks 99 wire-level properties, including cross-protocol consistencies".

### L5 — "New run … without touching the log" appends a marker (README:289)
Evidence: `src/telemetry.js:578-580,591` `startRun` writes a run-marker JSON
line via `writeRunMark` (`:538`); comment `:565-566` "counts only when its
mark is in the log". Existing events are not deleted/rewritten.
Fix: ""New run" zeroes the numbers, appending only a run-marker line".

### L6 — Front door catches unmapped hosts, not unmapped ports (README:180-181)
Evidence: per-port `default_server` for unknown hosts (`tools/honeypot-proxy/
gen-proxy.mjs:151-164`); frontend publishes only route/stream ports
(`:191-195,214-215`), decoy ports only if listed (`:262-264`).
Fix: "decoy subdomains, unmapped hosts and listed decoy ports land on the
honeypot".

### L7 — MySQL wrong password is tarpitted before 1045, not "directly" (README:154)
Evidence: `src/net/mysql.js:2297` `await authTarpitSleep()` before the 1045
at `:2300`; fallback sleep 400–1000 ms at `:2110`. (`dummy_fallback_auth` →
native switch at `:2326` is correct.)
Fix: "wrong → `1045` after the auth tarpit".

### L8 — Bare run needs privileged-port permission on Linux (README:54) — OS-dependent
Evidence: fixed native ports include <1024 (`src/config.js:60-86`); Docker
solves it with `net.ipv4.ip_unprivileged_port_start=0` (`compose.yml:21-22`),
bare runs have no sysctl and a failed bind only logs + flags the listener
(`src/app.js:142,152`). Unverifiable as non-root-Linux from this win32 host.
Fix (optional): note "on Linux, bind <1024 needs root/CAP_NET_BIND_SERVICE
or high `HP_<PROTO>_PORT` values".

## Verified (evidence)

- **Quick start**: clone URL = fork remote `rspadim/Trapman`
  (`git remote -v`); token service `honeypot` (`compose.yml:10`), `src/token.js`
  shipped in image (`Dockerfile:8,30`); ports 2222/1445/15353/15180 match
  `compose.yml` HP_PORT_* defaults; `sim`/`suspect`/`start`/`test`/`token`
  scripts exist (`package.json:10-14`); no `HP_PROTOCOLS` → no listeners
  (`src/config.js:89-90`); `docker compose --profile tools run --rm dev npm test`
  matches the `dev` service/profile (`compose.yml`).
- **24 listeners**: `KNOWN_NET` has 24 names (`src/config.js:57-58`); table
  native ports = config defaults (`:59-87`) = module `defaultPort`s and
  compose container ports. Bold claims: SMB `Restricted` → ACCESS_DENIED
  (`src/net/smb.js:1358,1717`); FTP flaky files abort 451
  (`src/net/ftp.js:226,247,832-845`), uploads >1 MiB (cap `:24`) refused 552
  (`:887-893`); WireGuard Noise_IKpsk2 (`src/net/wireguard.js:80,1328`),
  fake peer ICMP (`:1534-1557`), inner DNS (`:1562-1621`), tunnel dropped
  (`:1482-1483`); proxy-decoy never dials (`src/net/proxy-decoy.js:14-16`);
  SNMP non-`public` dropped silently (`src/net/snmp.js:522-527`).
- **Interconnect**: one sid — HTTP `src/trap.js:127`, listeners via
  `sidFor` = `world.hex(8,'sid',clientKey(ip))` (`src/app.js:109`); same
  telemetry/censor via `emitFor` (`src/app.js:92-97`). Mail cert: app builds
  one `mailTls` (`src/app.js:99-105`) used by POP3 (`src/net/pop3.js:113-115`);
  SMTP (`src/net/smtp.js:341,423`) and IMAP (`src/net/imap.js:135-178,484`)
  rebuild it deterministically from the same host/company/epoch inputs;
  wire-verified smtp==imap (`scripts/suspect-net.mjs:1722`). Contentstore
  gating/identity per L2 (`src/app.js:60`, `src/contentstore.js:39-52` tests).
  Dashboard replay: `src/app.js:62-68` → `src/telemetry.js:460-463` →
  `src/net/stats.js:152`. Bait chains: AE-2 (`src/zipbait.js:1,78`), nested
  corrupt-tail bomb (`:231-245`, used `src/net/smb.js:702`,
  `src/net/ftp.js:238`); planted WG keys complete handshake
  (`src/net/wireguard.js:44-50,1294`).
- **Credentials sampled**: SSH decoy pw/key/KI + MaxAuthTries disconnect
  (`src/net/ssh.js:930,966-978,995,887-889`); Telnet 25% deny / ×3 close
  (`src/net/telnet.js:196,37,770-771`); SMTP pre-TLS AUTH 538
  (`src/net/smtp.js:604-615`), relay denied unauthenticated (`:888`);
  POP3 `MAX_ATTEMPTS=3` (`src/net/pop3.js:16`); FTP anon + deny subset +
  530×3→421 (`src/net/ftp.js:281,308-310,345,980-983`); SMB guest→IPC$ only
  (`src/net/smb.js:1058,1273`); MySQL caching_sha2/native + TLS upgrade
  (`src/net/mysql.js:2281-2286,2228-2230`); PG one method/world, candidates
  incl. common+token (`src/net/postgresql.js:15,450,1226-1267`); Redis
  default/ACL/world-token, WRONGPASS/NOAUTH (`src/net/redis.js:1056-1095,
  1377,2439-2441`); LDAP any simple bind, SASL refused
  (`src/net/ldap.js:667-677`); MQTT CONNECT accepted, publish logged+dropped
  (`src/net/mqtt.js:304,318-344`); NNTP AUTHINFO v1 any non-empty pw
  (`src/net/nntp.js:545`); route-only rows (whois `src/net/whois.js:335`,
  finger `src/net/finger.js:477`, TFTP ERROR 1 `src/net/tftp.js:35`,
  ident garbage ERROR `src/net/ident.js:28-40`, gopher restricted falls
  through to error `src/net/gopher.js:429-430`).
- **Proxies**: decoy never relays (above). Front door: real routes unlimited
  + WS (`tools/honeypot-proxy/gen-proxy.mjs:59,74`), decoy `10r/s` burst=20
  (`:129,74`) and `limit_conn 5` (`:157,172`); timeouts real 5s/300s/300s
  (`:17-24`), decoy 10s/300s/300s + 120s body timeout/1m cap (`:25-31`);
  HTTP/2 on TLS routes only (`:171`); dashboard pinned loopback (`:260`).
  PROXY protocol: 500 ms peek default (`src/proxyproto.js:30,508`; app passes
  no timeout, `src/app.js:127`), trust gate (`src/proxyproto.js:307`,
  `src/config.js:117-120` — see L3).
- **Settings**: every row matches `src/config.js` — domain/host/port/scheme/
  dash (`:34-38,130-132`), allow/rate/burst/maxActive/delay/log/capture
  (`:134-139`), adapt/compact/firewall/contentstore (`:140-141`), trust-proxy
  = last XFF entry (`src/trap.js:85-91`), epoch (`:39`), asnFile (`:142`),
  company/profile/portal/policy lists (`:44-52`, `src/profiles.js:151`),
  token prefix (`:44`), HP_PROTOCOLS/ports/proxy/drain/idle (`:59-126`).
- **Tools**: gen-world validates fictional TLDs/brands/secrets
  (`tools/gen-world/validate.mjs:11,71,83,85`), 18 harness templates
  (`tools/gen-world/harnesses.json`), crawl refuses private hosts by default
  + 512 KiB body cap (`tools/gen-world/crawl.mjs:74,87,245`); gen-fleet probe
  refuses private/reserved by default and pins the validated IP
  (`tools/gen-fleet/probe.mjs:149-164,564-572`), anchored image/parent/
  protocol validation (`tools/gen-fleet/validate-fleet.mjs:12,13,45,59`),
  protocols JSON-stringified (`tools/gen-fleet/gen-fleet.mjs:28`);
  honeypot-proxy renders `routes.example.json` specs (`tools/honeypot-proxy/`);
  smoke drives 21 protocols with real binaries (`tools/smoke/README.md`
  client table + "Latest results" 21 pass/0 fail/0 skip).
- **Testing numbers**: suspect-net 99 = 95 PASS + 4 WARN
  (`docs/audits/suspect-net.md:4`); smoke 21/21 = tool README latest run
  (the 18/2 in `docs/audits/smoke-matrix.md` is historical, pre-fix);
  `npm test` per L1.
- **Docker**: `TRAP_COMPACT=1`, `TRAP_CONTENTSTORE=1`, `HP_PROTOCOLS=all`
  (`Dockerfile:17-22`); tools excluded from image/`.dockerignore:6`;
  egress DROP (`docker/entrypoint.sh:7-9`), `dns: 127.0.0.1`, read-only
  rootfs in `compose.yml`.

## Not verified

- External links (upstream issue #98, video/news/forum URLs, advisory link):
  not fetched in this offline audit. Local `feat/*` branches for all 24
  protocols + `feat/wiring` do exist.
- POP3's STARTTLS fingerprint equality is by construction (same builder +
  inputs, above); the wire suite only fingerprint-checks smtp==imap
  (`scripts/suspect-net.mjs:1722`). No live boot probe was run for it.
- Bare-run privileged ports on non-root Linux (see L8); maze prose inherited
  from upstream (host counts, service kinds, wildcard rule) was spot-checked
  only via the unchanged HEAD text, not re-derived.
