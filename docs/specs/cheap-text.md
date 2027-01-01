# Cheap/classic text protocols — spec (phase 1 Telnet/DNS + phase 4 quick wins)

Scope: Telnet 23, DNS 53, FTP 21, NNTP 119, Whois 43, Finger 79, Gopher 70, Ident 113, TFTP 69/UDP. Principles from
PLAN.md §1/§5/§7 are normative here: Node 24 stdlib only, no outbound traffic, no execution/relay, world derived only from
the secret (`src/seed.js`: `hex/int/pick/chance/same` over HMAC- SHA256 — same secret, same answer after restart),
passwords only as keyed-HMAC marks (the `makeCensor` redaction path in `src/capture.js`), append-only `events.jsonl` via
`Telemetry.record`, per-IP rate/tarpit caps.

## 0. Shared plumbing (build once, reuse everywhere)

New modules under `src/net/<protocol>.js`, each exporting `{ name, defaultPort, transport, start(ctx) }` with `ctx = {
cfg, world, seed, emit, tarpit, register, clientKey }` (PLAN §3). On top of that, one helper — `src/net/session.js` —
because 7 of the 9 are TCP (4 of them one-request) and 2 are UDP:

- `serveLines(ctx, proto, onLine)`: accept socket, mint `sid` (`randomUUID`, as in `src/trap.js`), derive `clientKey(ip)`
  `/64` for IPv6 (reuse `src/trap.js:clientKey`), 64 KB line-buffer cap (PLAN §7), split on CRLF/LF, idle timeout, max
  lines/session, `tarpit.after(ms, fn)` bounded delay (cfg `delayMs` + per-proto jitter from `seed.int`, never unbounded),
  token-bucket allowance per `clientKey` (same idea/budget as `cfg.rate`/ `cfg.burst` in `src/config.js`). Returns via
  `emit` a `{ts, rid, sid, ip, proto, port, transport, conn}` base on every event.
- `serveOnce(ctx, proto, handler)` for Whois/Finger/Ident/Gopher: read first line (cap 1 KB), delay, write reply (dripped
  line-by-line if `drip:true`), half-close. Gopher/Finger answers can be slow-dripped; that is the tarpit.
- `serveUdp(ctx, proto, handler)` for DNS/TFTP: `dgram` socket, per-source rate bucket, malformed-packet counter + truncated
  raw capture (mirrors the `capture.record` malformed path in `src/trap.js`), session map with idle expiry `unref`ed.
  Never reply more bytes than the budget allows.
- `src/net/auth.js`: shared credential check. User pool = invented people from the world (`world.person(n)` → `{name, login,
  email, team}`); a decoy password per login is derived by `seed` (weak-password pool style), compared with `seed.same` on
  HMAC digests — never stored, never logged in clear. Accept/deny is a pure function of (user, password-digest): a seeded
  subset of users always denies, others accept only their decoy password. Acceptance opens only the fake layer
  (shell/catalogues below), never a prize.
- `src/net/catalog.js`: generated text shared by Telnet `cat`, FTP files, NNTP articles, Gopher files, Finger `.plan`:
  about/company text, contact cards, doc index — all from `world`/`seed` (themes, cities, teams), capped sizes, dates from
  `world.date`/`cfg.epoch` so they never contradict HTTP.
- Persona (coherence, the #1 fingerprint risk): one legacy multi-service Unix host — the classic inetd set
  (Telnet/FTP/NNTP/Finger/Gopher/Ident/ Whois + authoritative DNS) is self-consistent. Machine name = `srv.<world.base>`
  style derived via `world.hostName`/`seed`; domain = `world.base` (`cfg.domain`); users = `world.person/one`; versions
  picked once per secret (`seed.pick([...], 'banner', proto)`) and reused in every banner, `SYST`, Finger `System:` line
  and group postings.
- Env/ports (PLAN §8/§11 pattern): `HP_PORT_TELNET|DNS|FTP|NNTP|WHOIS|FINGER|GOPHER|IDENT|TFTP`, host-side loopback high
  ports by default (e.g. 23023→23, 15353/udp+tcp→53, 21021→21, 11119→119, 43043→43, 79079→79, 70070→70, 11113→113,
  69069/udp→69; verify against Windows excluded ranges before fixing). Native ports/`HP_BIND=0.0.0.0` only in LAN mode on
  a dedicated VM/VLAN.

Common event extension on the §0 base (all fields optional, capped strings): `user`, `pass: <hmac-mark>`, `credOk: bool`,
`cmd`/`query`, `bytesIn/Out`, `outcome` (`ok|denied|timeout|too-big|malformed|refused`), `durationMs`. Per-protocol fields
are listed in each section. UDP events mint one `sid` per (clientKey, srcPort, 60 s window) so DNS/TFTP correlate with TCP
visits from the same clientKey in `Telemetry.apply`.

Giveaways to avoid globally: uniform zero latency, identical TTLs/dates everywhere, version strings disagreeing between
banners, users in Finger absent from FTP/Telnet, 512-byte-capped line handling, unbounded buffers.

## 1. Telnet — 23/TCP (~300 LOC, 1–1.5 d) · phase 1

Handshake/fingerprint: send a small, fixed, era-plausible negotiation on connect, then the login prompt: `IAC WILL ECHO`,
`IAC WILL SUPPRESS-GO-AHEAD`, `IAC DO BINARY`, `IAC DO TIMING-MARK` refused, each `WILL/DO` answered once (right/wrong per
option table, not blanket-agree — blanket-agree is a known honeypot tell). Banner before login, staged: `\r\n<machine>
(Linux x.y.z) (ttyS0)\r\n\r\n<machine> login: ` (version from the shared persona pick). Strip/handle IAC (255) sequences,
`SB ... SE` subnegotiation (NAWS, TTYTYPE, ENVIRON, LINEMODE) — parse and log options offered, never act beyond window
size. Password input: stop echo (already WILL ECHO semantics), read line CR-NUL/CRLF tolerant.

Commands: credential capture at `login:`/`Password:` (see §0 auth). On success, a deliberately tiny fake shell — honest
subset only: `whoami`, `hostname`, `id`, `pwd`, `uname -a`, `ls`/`cat` over the §0 catalogue, `echo`, `exit`/`logout`;
everything else `sh: <cmd>: not found` after the tarpit delay. No pipes/redirection/execution semantics at all: a line
containing `;`, `|`, `` ` ``, `$(` is answered `not found` and logged whole.

Tarpit: 300–900 ms before prompt, 1.5–4 s after a failed password (`Login incorrect` ×3 then close), drip MOTD. Never a
real shell (PLAN §7).

Event fields: `proto:telnet, user, pass, credOk, iacOpts:[...], attemptedCmd (truncated 200), shellLines n`. Fingerprint
giveaways: negotiation order, echo behaviour during password, `NAWS` ignored, prompt shape, CR handling.

Test: Node raw client asserting exact IAC bytes, echo-off at password, seeded-good vs bad credential outcome, 3-strike
close; smoke with the real `telnet` client where available. ~35% extra LOC in tests.

## 2. DNS — 53/UDP+TCP (~400 LOC, 1.5–2 d) · phase 1

Zone model (authoritative only, derived, never stored): zone = `world.base`. Names that exist = apex + every name
`world.resolve(name)` accepts today (aliases in `src/world.js` `ALIASES/CANON`: `www, api, git, ci, store, metrics,
config, netbox, sso, mail, pay, vpn, db` + validated `role-env-<nonce><check>` labels the HTTP maze recognises) + infra
names `ns1, ns2, srv`. Anything else in-zone → NXDOMAIN; out-of-zone → REFUSED. Answers (TTL 3600 zone/300 hosts, IPs
private and `seed`-derived per label, e.g. 10.x.y.z / fd00::/8 — invented, never a real routable third party):

- `SOA` apex: `ns1.<base> hostmaster.<base> <serial> 7200 3600 1209600 3600`, serial = epoch-date derived (`YYYYMMDDnn` from
  `cfg.epoch` via `seed.int`).
- `NS` apex → `ns1/ns2.<base>` (with A/AAAA glue answers appended).
- `MX` apex → `10 mail.<base>`. `TXT` apex → SPF `v=spf1 mx -all`, DMARC at `_dmarc` (`p=none;
  rua=mailto:hostmaster@<base>`), one seeded verification string that doubles as a honeytoken clue. No DKIM key material,
  ever.
- `A`/`AAAA` per existing name; aliases as `CNAME` to the canonical name (`gitlab→git`, `www→apex` when no portal name
  configured).
- `PTR` only for our IPs (`in-addr.arpa`/`ip6.arpa`) → hostname; else NXDOMAIN.
- Existing name, wrong type (e.g. `TXT` on `api`) → NODATA: NOERROR, empty answer, SOA in authority. `SRV`/`CAA`: answer
  just `_http._tcp` if asked, else NODATA. `_dmarc`/`_spf` handled as above.

Wire behaviour: parse header/question with strict bounds checks (qdcount must be 1; name-compression pointers in questions
→ FORMERR/drop). Echo question verbatim, copy ID/RD, set AA=1 for in-zone, RA=0 always — we never recurse (passive).
Opcode ≠ 0 → NOTIMP. EDNS0: parse OPT, advertise 1232–4096, ignore options/DO bit, echo no extended RCODE. UDP too long →
TC=1 truncated answer; retry expected over TCP (same handler behind the 2-byte length prefix, max 4096-byte message). Name
compression: pointers in answer owner names only. Malformed packet → drop + counter, no reply.

AXFR/IXFR (type 252/251, UDP or TCP) → REFUSED after tarpit delay, empty answer, event `axfr:true`; single-question AXFR
over UDP also REFUSED. Never enumerate the zone. `ANY` (255) → truncated TC answer (modern authoritative practice),
logged.

Query logging / tunneling hints: log `qname, qtype, qclass, opcode, rd, ednsSize, rcode, nAnswers, transport`. Tunnel
score per query, logged only (as flags, hints never decoded/acted on): label ≥ 20 chars or name ≥ 80, ≥ 10 labels,
base32/base16-looking labels with Shannon entropy heuristics, TXT/NULL/private-type queries with long names, > 100 unique
qnames/min from one clientKey (rolling counter in the UDP session map). Repeated identical queries from one IP collapse
into one event with `more:n` (PLAN's untold-bucket pattern) to bound log volume under scans.

UDP notes: §0 `serveUdp` + per-IP token bucket (e.g. 20/s burst 40 — tune via cfg) and response-size sanity (never answer
larger than ~4× request without EDNS; `ANY` truncated). Spoofed-source amplification is a hard cap: rate bucket + TC
truncation + drop-on-overflow, no exceptions.

Giveaways: RA=0 + AA always, stable serial, uniform TTLs, no DNSSEC (unsigned small zone is plausible), instant NXDOMAIN
timing (add jitter), A-record subnet pattern across labels must be seeded-coherent (`seed.int` per label, same /16).

Test: `dig @host <name> A/AAAA/TXT/MX/NS/SOA`, NXDOMAIN name, out-of-zone REFUSED, `dig +tcp`, `dig axfr` (refused),
EDNS/`+bufsize`, TC on big TXT; Node raw `dgram` client for malformed/ANY/IXFR/pointer cases asserting rcode + emitted
event fields. ~40% test LOC.

## 3. FTP — 21/TCP (~350 LOC, 1.5 d) · phase 4

Banner: `220 <machine> FTP server (vsFTPd 3.0.3) ready.` (persona pick may select 2–3 era strings, but `FEAT` must match
reality — advertise only what is implemented: `MDTM`, `UTF8`, `TVFS` off if unsupported). Greeting delayed 300–800 ms.
Honest subset: `USER, PASS, ACCT` (530), `SYST` (matching persona), `FEAT`, `TYPE I/A, MODE S, OPTS UTF8 ON`, `PWD, CWD,
CDUP`, `LIST, NLST, RETR`, `SIZE, MDTM`, `NOOP, QUIT`, `PASV/EPSV` (below), `STOR` (sink: count bytes, discard, cap 1 MB,
then `226`), `DELE/MKD/RMD/ RNFR` → `550 Permission denied.` (read-only server story). `AUTH TLS` → `522` style refusal
(no TLS configured), `PBSZ/PROT` refused. Unknown → `500 Unknown command.`

Data channel: passive only. Per-session listener on ephemeral ports in a small range (40000–40019 inside the container;
compose publishes the range loopback in LAN mode). `PORT` (active) → never connect (passive principle + egress DROP) →
`425` after logging the requested host:port as intelligence. vsFTPd-style: ask `PASS` for any user (no user-enumeration
oracle), failed → 1–3 s delay, `530 Login incorrect.`, 3 strikes → `421`. Credential capture points `USER` then `PASS`
(event emitted at PASS, user-only event at USER — spraying is signal). Anonymous `anonymous`/`ftp` accepted read-only,
e-mail logged as `user`. Accepted decoy (see §0) lands in a fake home with one catalogue file (clue/honeytoken), never a
goal.

Giveaways: FEAT/behaviour mismatch, `LIST` date/size coherence with `SIZE/ MDTM` per file (`seed`-fixed per name), PASV
port predictability, delay= 0 on failure, `230` for unknown users. Event fields: `proto:ftp, user, pass, credOk, anon,
cmd, arg (path truncated), dataBytes, pasvPort, portReq` on refused active-mode.

Test: `curl ftp://user:pass@host/path`, `ftp` client (`ls/get`), Node raw for USER/PASS/anon/refused-PORT sequences
asserting codes + events. Passive IP advertisement through Docker publishing is the known wrinkle: advertise the
listener's local address; harnesses rewrite it (tests), LAN mode with the published range works — decide before phase 4
starts.

## 4. NNTP — 119/TCP (~200 LOC, 1 d) · phase 4

Banner: `200 <machine> InterNetNews (INN 2.6.1) ready (read/search).` Commands: `MODE READER, CAPABILITIES, DATE, GROUP
<g>, ARTICLE/HEAD/BODY/ STAT <n|msgid>, XOVER, LIST [ACTIVE], NEWGROUPS, NEWSGROUPS <ranges>, POST, AUTHINFO USER/PASS,
QUIT, HELP`. Groups: seeded fixed list mixing the fictional company hierarchy (`<base-lite>.support`, `.announce`) and a
few classic hierarchies (`comp.*`, `misc.*`); `first/last/count` arithmetic kept consistent (`count = last−first+1`,
article numbers only inside range). Articles: catalogue-generated, headers `From:` = `world.person` e-mail, `Message-ID:`
seeded at this host, `Date:` past and coherent; bodies capped (≤ 8 KB), `POST` accepted into the void (sink, logged
capped/redacted, `240` + fake-id) or refused 441 if seeded so — pick one story, keep it. AUTHINFO captured like FTP PASS
(often unused by scanners — still log). Unknown group → `411`, unknown article → `423/430`, bad command → `500`.

Tarpit: 200–500 ms/command jitter, article drip optional. Giveaways: count/range mismatch, Message-ID domain ≠ banner
host, future dates, instant GROUP for nonexistent hierarchies. Events: `proto:nntp, cmd, group, articleRef, user, pass,
credOk, postedBytes`.

Test: Node raw dialogue (GROUP→ARTICLE→XOVER→bad group), `curl nntp://host/<group>` smoke where available.

## 5. Whois — 43/TCP (~100 LOC, 0.5 d) · phase 4, near-free

One-request (`serveOnce`): no banner, read ≤ 256 B query line, delay 0.5–2 s, drip answer, close. Query forms: bare
domain, `domain <name>`, dotted IP, person handle/login, leading `-` flags stripped and logged. Answers in one consistent
registry style (persona pick: Verisign-thin-like):

- Our domain/subname → `Domain Name:`, seeded `Registry Domain ID`, fictional `Registrar:`, creation/updated/expiry from
  `cfg.epoch`+`seed.int` (expiry > updated > creation enforced), `Name Server:` ns1/ns2, `DNSSEC: unsigned`, registrant
  org = company, contacts from `world.person`.
- Our IPs (the seeded DNS subnet) → netblock block: `NetName` seeded, `Organization`, `abuse@<domain>` contact. Else `No
  match for "…".` (no external lookup ever — §1 passive).

Events: `proto:whois, query (raw, capped 256), kind: domain|ip|person| unknown, found`. Giveaways: impossible dates, real
registrar brands (fictional only), referral lines pointing off-host (omit). Test: Node raw send/close asserting no-banner
+ close; `whois -h host <domain>` smoke.

## 6. Finger — 79/TCP (~90 LOC, 0.5 d) · phase 4, near-free

One-request (`serveOnce`), RFC 1288 subset. Query: `` (user list), `<user>`, `<user>/W`, `<user>@<host>` (host part
logged, answered locally — never forwarded). Reply (tab-aligned, era format):

``` Login: <login> Name: <name> Directory: /home/<login> Shell: /bin/sh Last login: <date> on ttyS0 ... Office: ... Home
Phone: (seeded fake, /W only) <.plan contents from catalogue, capped> ```

Empty query → classic short list (≤ 20 `Login Name Tty Idle` lines + system header `System: <persona> Uptime …` consistent
with banners). Unknown user → `User <x> does not exist.` (or `login incorrect` style — pick one). Users = the world person
pool, same logins as Telnet/FTP. Delay 0.3–1 s, drip lines. Events: `proto:finger, queryUser, hostArg, verbose (/W),
found`. Giveaways: `idle` static per user across calls is fine (seeded), block `Login:` case/spacing drift, shell list
coherence. Test: Node raw (empty/user/unknown//W), `finger user@host` smoke.

## 7. Gopher — 70/TCP (~150 LOC, 0.75 d) · phase 4

One-request (`serveOnce`), RFC 1436. Request line = selector (≤ 255 B); `selector<TAB>host<TAB>port` fields parsed/logged,
answered locally only. Empty selector → root menu. Item format `<type><display>\t<selector>\t <host>\t<port>\r\n`,
directory terminated by a lone `.` line, text files end at close. Types used honestly: `1` directory, `0` text (catalogue
files: about, contacts, doc index, one honeytoken doc), `i` info lines, `7` search (second line = query; substring-match
the catalogue, return a menu or `3No matches`), `3` errors. No `h` URL items pointing anywhere real — if used, host is our
own invented hostname only. Never proxy/fetch.

Tarpit: 300–800 ms before first byte, menu lines dripped. Events: `proto:gopher, selector, searchQuery, itemType, found`.
Giveaways: type char wrong for content, selector case-mangling, missing `.` terminator, error format drift, menu order
randomness between calls (seed the order). Test: Node raw (root, file, search, bad selector), `curl
gopher://host:70/1/...` smoke (curl still ships a gopher client).

## 8. Ident — 113/TCP (~70 LOC, 0.25 d) · phase 4, near-free

One-request (`serveOnce`). Query `<localPort>,<remotePort>\r\n` (from the asker's view). Reply `<lp>,<rp> : IDENT : UNIX :
<login>\r\n` where login = `world.person(seed.int(pool, 'ident', lp, rp, clientKey))` — stable per port-pair, drawn from
the same pool as Telnet/FTP. Malformed → `<q> : ERROR : INVALID-PORT` / `MISC` per RFC 1413 syntax. We can also see the
real pair on this socket (`socket.localPort/remotePort`); log whether the query matched it — scanners probing liveness vs.
real ident queries differ here, and it is pure intelligence either way.

Delay 0.2–0.6 s then close. Events: `proto:ident, lp, rp, userId, matched: bool, malformed`. Giveaways: same user for
every pair, answering for out-of-range ports as if real, `UNIX` vs OS banner mismatch (persona is Unix — consistent).
Test: Node raw (well-formed pair, reversed pair, garbage) asserting reply syntax + stability across two identical queries.

## 9. TFTP — 69/UDP (~230 LOC, 1–1.5 d) · phase 4

RFC 1350 + 2347 options subset (`blksize` 512–1468, `timeout`, `tsize`; unknown options ignored with OACK echoing accepted
set only). Opcodes: 1 RRQ, 2 WRQ, 3 DATA, 4 ACK, 5 ERROR, 6 OACK; others → ERROR 4. Listener on 69 receives RRQ/WRQ, then
a fresh ephemeral `dgram` socket is the TID — replies (and for RRQ, all DATA) come from that port; client must follow it.
Per-transfer state: block counter, expected ACK, retries (≤ 5, `timeout` s each), idle expiry. Modes: `octet`, `netascii`
(CRLF folding on the wire — get it right or it fingerprints), `mail` → ERROR 0/4.

Honest subset: RRQ only for seeded allowed names (`pxelinux.cfg/default`, `config.txt`, `firmware.bin` — generated octet
bytes from `seed.hex`, size capped ≤ 64 KB, one catalogue clue file); everything else ERROR 1 (File not found). No
directory listing exists in TFTP — guessable names are the (intended) enumeration surface; log every filename. WRQ: accept
into a sink for an `incoming/`-prefixed name, ACK per block with 100–500 ms delay, count bytes, discard (never write to
disk); `../` or absolute paths → ERROR 2 (Access violation). ERROR text/numbers standard.

UDP-amplification guard (load-bearing): we send only in response to a matching ACK with the right block number
(protocol-inherent pacing), per-clientKey byte+packet budget, ≤ 8 concurrent transfers/IP, drop after 5 unACKed retries. A
spoofed RRQ therefore yields at most one 512 B block per retry window from one TID. Events: `proto:tftp, op, filename,
mode, blksize, blocks, bytes, outcome/errorCode, tidPort`.

Giveaways: TID never changes if lazy (implement the ephemeral hop), retry timing uniform = instant, ERROR numbers
off-spec, netascii LF-only. Test: Node raw `dgram` RRQ→ACK walk for a known file, unknown file ERROR 1, WRQ sink ACKs,
oversized blksize clamp; `curl tftp://host/config.txt` smoke.

## 10. Recommended order & effort

| # | Build | Why first / depends on | Code LOC* |
|---|---|---|---|
| 1 | §0 session/auth/catalog/serveUdp | unblocks all; validate caps + redaction | ~250 |
| 2 | Whois, Finger, Ident | near-free on `serveOnce`; proves event/log path | ~260 total |
| 3 | Telnet | phase-1 gate; IAC parser + auth reused by FTP/NNTP | ~300 |
| 4 | DNS | independent wire parser; `serveUdp` reused by TFTP; parallel with 3 | ~400 |
| 5 | FTP | reuses auth; passive-data decision needed first | ~350 |
| 6 | Gopher, NNTP | share catalogue content with Finger/Telnet | ~350 total |
| 7 | TFTP | last: TID state machine + amplification care | ~230 |

*Code only; budget +35–40% for the per-proto Node raw-client tests (§10 of PLAN: hand-written Buffer client + real-client
smoke). Total ≈ 2 100 LOC code + tests, roughly 8–11 focused days. Cheap-text value per LOC is highest at steps 2–3
(scanner presence: 43/79/113 probes and 23 logins are seen on every Internet background-radiation sweep).

Per-protocol acceptance (all): real client completes the dialogue, seeded good/bad credential or NXDOMAIN/ERROR paths
match, events land redacted, same secret → same bytes after restart, buffers/rate caps hold under a flood loop in tests,
zero outbound syscalls/connections (container egress DROP remains the backstop, PLAN §8).

## Summary

Decision: one legacy Unix persona; shared line/one-request session plumbing first, then Telnet, DNS, FTP, content
protocols, TFTP last. All text from the secret-seeded world, credentials only as keyed-HMAC marks, no outbound or relay
behaviour, per-IP rate limits on every reply path. Biggest risks: FTP passive-data addressing through Docker port
publishing, DNS/TFTP UDP amplification and spoofing, Telnet negotiation edge cases fingerprinting the shim, and
version/feature incoherence across banners. Mitigate with raw-protocol tests per module and strict byte, session and
response-rate caps.
