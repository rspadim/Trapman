# Spec: open-proxy decoy (SOCKS4/5, HTTP CONNECT) + infra extras feasibility

Status: design only. Phase 4, tier 2 (PLAN.md §5). Persona: a misconfigured
old proxy (DeleGate 9.9 style) on a host that was never meant to be one.

## 1. Scope and placement

- Listeners (container ports): SOCKS `1080/tcp` (v4+v5 sniffed on one socket),
  HTTP proxy `3128/tcp`, second HTTP proxy `8080/tcp`. Host-side publishing
  follows PLAN.md §8/§11: loopback + high ports by default via `HP_PORT_SOCKS`,
  `HP_PORT_PROXY3128`, `HP_PORT_PROXY8080`; container defaults are the natives.
- One module `src/net/proxy.js`, exporting the PLAN.md §3 shape adapted for
  three ports: `start(ctx)` registers all listeners and returns one aggregate
  close function. `ctx` (PLAN §3, not yet implemented — `src/net/` is empty today;
  fall back to the `listen()` helper pattern in `src/app.js:16`): `cfg`, `world`,
  `telemetry.record`, `capture.record`, `makeCensor(world)` (`src/capture.js:265`),
  tarpit/limit helpers. Reuse existing plumbing: `clientKey()` IPv6-/64 session
  unit (`src/trap.js:26`), `cfg.allow`/`delayMs`/`maxActive` (`src/config.js:62`),
  sid derivation via `world.hex(8,'sid',key)`.
- Relationship to the maze: `src/trap.js:187` already tags absolute-form
  `GET http://elsewhere/` on the *web* ports as technique `Open proxy probing`
  (`elsewhere()`, `src/trap.js:40`). It cannot see SOCKS targets, CONNECT
  authorities, or proxy credentials. The decoy covers those on its own ports
  and reuses the same technique label so telemetry aggregates one story.
- 8080 here is a *proxy* port only; it must not shadow the maze (80/8088).

## 2. Core policy (all listeners)

1. **Never connect anywhere.** No `net.connect`, no `dgram` send, no DNS resolution of requested targets (string ops only), no `http.request`/fetch. This is code-enforced, not firewall-enforced: the container iptables rule allows loopback (PLAN.md §8), so a request naming `127.0.0.1:<port>` could only be stopped by this discipline. Imports: `net.createServer`, timers, `crypto` (HMAC marks only).
2. **Accept, log, stall in stages, fail plausibly.** There is no success path
   in v1 (see §7): a granted tunnel would invite arbitrary payload whose
   behaviour we cannot fake for an unknown target. Failure after a staged
   delay looks like "open proxy, dead/flaky upstream" and provokes retries —
   each retry is more intel (new targets, credential reuse).
3. **Log before any reply** that depends on the request: target host:port and
   offered credentials are captured at parse time, so a client that vanishes
   mid-stall still leaves a full event.
4. **Tarpit pacing** (scaled by `cfg.delayMs`, per-sid deterministic jitter via
   `world.int(..., 'speed', sid)` like `src/trap.js:193`; new knobs
   `HP_PROXY_STALL_MS` default ~6000, validated like `config.js:20`):
   | stage | delay after request complete |
   |---|---|
   | first request for (sid,target) | 0.8–2.5 s, then failure reply |
   | repeat of same (sid,target) | 3–8 s, then failure (rotated code) |
   | credential-bearing request | +1–4 s (looks like an auth/upstream lookup) |
   | malformed/short greeting | 150–600 ms, then close (no error bytes) |
   Hard caps regardless: greeting 15 s, request 30 s, total stall ≤ 90 s,
   header/request buffer 16 KB, per-session discard of surplus bytes 64 KB
   (PLAN.md §7), per-IP concurrent share like `src/trap.js:261`, global
   `maxActive`. Slow-drip bytes are counted and dropped, never answered.
5. **Failure code choice is deterministic** from `HMAC(secret, sid|target)`
   plus repeat count — same target from same sid fails the same way first,
   differently on repeats (refused → unreachable), mimicking a dying proxy.

## 3. SOCKS5 (RFC 1928/1929) — listener 1080, first byte `0x05`

Greeting: `VER=0x05 NMETHODS=[0x00 no-auth, 0x02 user/pass, 0x01 GSSAPI...]`.
Reply `05 METHOD`:
- client offers `0x00` → pick `0x00` (an open proxy does not demand auth).
- offers only `0x02` → pick `0x02`, run RFC 1929: `01 ULEN UNAME PLEN PASS`
  (len-prefixed, ≤255). Log both (HMAC marks, §6), reply `01 00` — credentials
  are *accepted*, then §2 pacing applies. Accepting anything is the point:
  refusal teaches the client nothing and ends the session's intel.
- offers only `0x01`/others → reply `05 FF`, close (DeleGate-like shrug).
- `VER != 5` on this branch → silent close after short delay.

Request: `VER CMD=0x01 RSV ATYP ADDR PORT(BE)`. `CMD 0x02 BIND` and
`0x03 UDP ASSOCIATE` → after logging, stall 0.5–1.5 s, reply
`REP=0x07 command not supported` (BIND.ADDR `0.0.0.0:0`), close. UDP associate
is refused, never emulated: no UDP socket is opened, no relay address exists;
a fake success would also force us to field UDP datagrams forever. (Refusal
is a mild tell — §7.)
Address forms, all logged verbatim, none resolved:
- `ATYP=0x01` IPv4: 4 bytes → dotted quad.
- `ATYP=0x03` domain: 1-byte length + bytes (`socks5h` path — highest intel:
  the client hands us names it wants, incl. internal/unresolvable ones).
  Normalise only for the log key: lowercase, strip trailing dot, strip `[]`.
- `ATYP=0x04` IPv6: 16 bytes → canonical text via `net.isIP` round-trip.
- unknown ATYP / truncated → log `malformed`, close; a proxy that answers
  garbage with garbage bytes ends more sessions than it should.

CONNECT failure reply (after §2 stall, `VER=0x05 RSV=0 ATYP=0x01 0.0.0.0:0`): first try `REP=0x05 connection refused`, repeat `REP=0x04 host unreachable`, third+ `REP=0x03 network unreachable`. Pipelined payload bytes after the request (TLS ClientHello etc.) are counted and discarded silently. Success `REP=0x00` is never sent in v1.

## 4. SOCKS4 / 4a (listener 1080, first byte `0x04`)

Request: `VN=0x04 CD=0x01 DSTPORT(BE16) DSTIP(4) USERID\0`. Reply is always
8 bytes `0x00 STATUS 0.0.0.0:0` after the §2 stall: first `STATUS=0x5B (91)
rejected/failed`, repeats `0x5C (92) cannot connect`. `CD != 1` (BIND=2) →
`0x5F`? — no: log and close silently; 4a BIND is rarer than garbage.
SOCKS4a: `DSTIP = 0.0.0.x, x != 0` → a NUL-terminated hostname follows USERID;
log hostname as target (plus the sentinel IP in `targetIpRaw`). USERID logged
like a username (§6). Anything else on byte 1 at 1080 → malformed event, close.

## 5. HTTP proxy (listeners 3128/8080) — raw TCP, hand-parsed

Hand parser (not `node:http`): gives raw-header capture parity with
`src/trap.js:278` `clientError` handling and a byte cap (16 KB, headers
timeout 10 s). Dispatch on request line:
- `CONNECT authority HTTP/1.1` — authority-form `host:port` (IPv6 `[v6]:port`
  supported). Default persona: no auth. After §2 stall →
  `HTTP/1.1 502 Bad Gateway\r\n` + persona body (§7) + `Connection: close`.
- Auth-challenge variant (deterministic per sid, ~1 in 3 sids, see §7): first
  CONNECT for that sid → `407 Proxy Authentication Required` +
  `Proxy-Authenticate: Basic realm="<world domain>"` + `Proxy-Connection: close`.
  Retry carrying `Proxy-Authorization: Basic base64(user:pass)`: decode, log
  via censor marks, longer stall, then `403 Forbidden` (ACL denies destination)
  or the 502 above. Digest/NTLM proxy auth: not implemented; a client offering
  only those gets 407 again with Basic (and upgrades nothing). This two-step
  is the credential-extraction path — the single highest-value HTTP behaviour.
- Absolute-form `GET/POST/HEAD http://host[:port]/path` (plain proxying):
  log `Open proxy probing`, stall, `502` — never fetch. Relative-form `GET /`
  (someone port-scanned us as a web server): persona 404, body minimal; this
  keeps mass-scanner noise from looking like a proxy at all.
- Header shape (both variants): `Server:` per persona, `Date:` (real clock,
  like `src/trap.js:51`), `Content-Length` exact, `Connection: close`. No
  `Via`, no `X-Cache-*` — claiming Squid cache headers we cannot sustain is a
  bigger tell than omitting them (§7).

## 6. Events — making this high-intel data

One `events.jsonl` line per completed/stalled/aborted negotiation via `telemetry.record(ev)` (same channel as `src/trap.js:227`), plus optional censored full capture when `TRAP_CAPTURE=1`. On top of shared `rid, ts, sid, ip`: `proto:'proxy'`, `listenerPort`, `via` (`socks5|socks5-auth|socks4|socks4a|http-connect|http-proxy`), `targetHost` (as-sent; normalised as key only), `targetPort`, `targetIp`, `atyp` (`ipv4|domain|ipv6`), `cmd` (`connect|udp-associate|bind`), `reply` (`rep:5|407|502|403|91...`), `authOffered`, `user`/`passMark`/`userid` (keyed-HMAC marks via censor — reuse stays visible, plaintext never reaches `events.jsonl`), `targetClass` (port→service guess: 22 ssh, 25 smtp, 445 smb, 80/443 web, 53 dns, 6379 redis, 3306/5432 db, 27017 mongo), `targetScope` (`public|private|loopback|linklocal` — **a request for `10/8`, `127/8`, `169.254.169.254`, `::1`, or a bare internal hostname is an SSRF/internal-recon signal and the most valuable field we emit**), `repeat` (count for (sid,target)), `stageMs{greet,req,stall}`, `bytesIn`, `techniques:['Open proxy probing']`, `malformed` when applicable. Dashboard: per-listener counters, top targets, internal-address flag.

## 7. Fingerprint giveaways and persona

One persona per deployment, derived from the secret exactly like versions in
PLAN.md §6, identical across 1080/3128/8080 (a Squid HTTP proxy that speaks
DeleGate SOCKS errors is incoherent on sight): (a) *generic-old-proxy* —
terse text errors, no `Server:` on SOCKS (binary anyway), plain `502` HTTP;
(b) *DeleGate-9.9-style* — HTTP error pages carry a `DeleGate/9.9` credit line
and blander SOCKS failure timing. Persona (a) default; never emit a real
product version we cannot sustain.
Known tells, accepted and mitigated where cheap:
- **Live-target cross-check**: we fail for targets that are actually up. Mitigate
  only via pacing variance (failure arrives like a timeout for some targets,
  refused for others, per §2 hash) — cannot be eliminated without relaying.
  This is risk #1.
- Never-success: a checker probing 20 targets gets 20 failures. Real dying
  proxies do exactly this; persistent scanners still return (retries logged).
- Method selection: picking `0x00` when offered `[0x00,0x02]` is what an open
  proxy does; picking `0x02` when offered only that, then accepting any
  password, is coherent.
- UDP-associate refusal and silent-close-on-garbage are minor tells; both are
  cheaper than faking a relay or a parser.
- Timing uniformity: per-sid jitter (§2) prevents a metronome signature;
  delays must not correlate with reply size.

## 8. Test plan (`test/proxy.test.js`, raw Buffer client per PLAN.md §10)

Byte-exact unit tests: SOCKS5 greeting variants (no-auth, auth-only,
gssapi-only→`FF`, bad VER), auth accept + event fields, CONNECT with
ATYP ipv4/domain/ipv6, BIND/UDP→`REP=7`, SOCKS4 + 4a hostname, SOCKS4 91→92,
HTTP CONNECT no-auth→502 shape, 407→Basic→403 path, absolute-form GET→
`Open proxy probing`, header overflow/truncation→malformed-only events.
Real-client smoke (dev container only): `curl --proxy socks5h://127.0.0.1:11080
http://example.test:81/` (fails after stall, exit ≠ 0, event has
`targetHost=example.test` via domain form), `curl -x http://127.0.0.1:13128
https://example.test/` (407 then 403 with `--proxy-user`), one raw python
socket script for SOCKS4a. Assertions: password plaintext appears in neither
`events.jsonl` nor uncensored capture; same sid+target repeats increment
`repeat` and rotate the failure code.
**Negative egress tests (load-bearing):** (1) static: test greps
`src/net/proxy.js` for forbidden tokens (`connect(`, `createConnection`,
`createSocket`, `lookup`, `fetch`, `request(`) — must be absent; (2) loopback
canary: run the same listener with a canary TCP server bound to
`127.0.0.1:<free>` (loopback is firewall-*allowed*, so only code discipline
protects it), request SOCKS5/CONNECT to that exact canary address, assert zero
canary connections and zero canary bytes; (3) same canary on a LAN address in
the Docker run, assert nothing arrives. (2) is the one that matters.

## 9. Infra extras — feasibility (one paragraph each)

**LDAP (389).** Needs a minimal BER reader/writer (TLV, short+long lengths;
reuse the SNMP BER code if SNMP lands first). Minimal subset: `BindRequest`
(simple auth: log DN + HMAC-marked password, answer success; anonymous bind
accepted; SASL → `unavailable` 49), `SearchRequest` returning canned
`rootDSE` (`namingContexts=dc=<world domain>`) plus a few `dc=`/user entries
from the world, `Unbind` close. No StartTLS (reply extensions-not-available)
and no referrals. No crypto beyond HMAC marks. Clients (`ldapsearch`) are
forgiving about entry content but strict about BER framing, so the parser
caps (64 KB/message, depth cap) are the real work. ~350–500 LOC, 2–3 days.

**SNMP (161/UDP).** BER again; v1/v2c only — the community string *is* the
credential and gets logged. `GetRequest`/`GetNextRequest` against a static
OID→value table built from the world (`sysDescr`, `sysObjectID`, `sysUpTime`
from boot time, `ifTable` rows), `GetBulk` approximated by iterated GetNext;
`SetRequest` → `noAccess` error. SNMPv3 (USM MD5/SHA + AES privacy) is
deferred: Node `crypto` has the primitives, but the user-table/time-sync
state machine is a project on its own; v3-only scanners get silence.
UDP hygiene: answer only well-formed ≤512 B requests, reply size ≤ request
size (no amplification surface, and we are the amplification target if lax),
per-IP token bucket. ~250–400 LOC, 1.5–2 days (`snmpwalk` smoke test).

**Memcached (11211).** Easiest infra extra: text protocol (`version`,
`stats` with world-derived plausible counters/slab sizes, `set`/`add`/`get`/
`delete`/`incr` against a bounded in-memory Map shared per world, `flush_all`
fake-ok). No crypto, no TLS. The binary protocol and meta-commands
(`mg`/`ms`) are deferred — text covers scanners and `nc` probes, which is
the intel that matters (keys touched, attempted writes). Cap item size and
total keys; never persist. ~250–350 LOC, 1–2 days.

**MongoDB (27017).** Heaviest of the set. Needs a BSON subset codec
(doc/array/string/int32/int64/bool/null/binary/ObjectId) plus OP_MSG
framing. Minimal subset: `hello`/`isMaster` reply (`maxWireVersion` matched
to a plausible server generation, `ok:1`), `ping`, `buildInfo` canned,
`find`/`aggregate` → empty first batch with `cursor.id=0`; legacy OP_QUERY
`isMaster` for old drivers. Auth: advertise **no** SASL mechanisms in
`hello` so credential-less drivers/`mongosh` connect unauthenticated —
SCRAM-SHA-256 is deliberately skipped because a fake server cannot produce a
valid server-signature without knowing the client's password (accept-any
SCRAM fails client-side verification; doing it properly means deriving
StoredKey from a password we must somehow accept first — a later tier).
~500–700 LOC, 3–5 days; driver strictness is the risk, not the wire format.

**MQTT (1883).** Binary but small: fixed header + varint remaining length,
`CONNECT` (protocol levels 4 and 3.1/5 with properties skipped; log clientId,
username, HMAC-marked password, will topic) → `CONNACK` success (session
present 0, rc 0; MQTT5: 2-byte props length 0, assigned client id only if
clientId was empty). `PUBLISH` QoS 0/1 → `PUBACK` (record topic + payload
hash/length only; nothing is ever forwarded or delivered anywhere),
`SUBSCRIBE` → `SUBACK` granted QoS 1 (subscriptions live in memory only),
`PINGREQ`→`PINGRESP`, `DISCONNECT`. No crypto on 1883 (TLS is a different
port/persona, out of scope). ~200–300 LOC, 1–2 days (`mosquitto_pub/sub`
smoke in dev container).

**VNC/RFB (5900).** RFB 3.8: send `RFB 003.008\n`, offer security types
`[1 (None)]` only in tier 1 (some viewers then connect without a password
prompt; scanners accept the banner+types grab), `SecurityResult` ok,
`ServerInit` (world-derived 1024×768, 32bpp true-colour). Then consume
`SetPixelFormat`/`SetEncodings`/`FramebufferUpdateRequest` and answer with
throttled updates: either zero-rectangle updates (blank but protocol-clean)
or one Raw rectangle of a generated pattern (≤800×600×4 B per update, rate
capped — a full-screen dump per request is a self-DoS). Tier 2 adds VNC-auth
(type 2): DES-ECB with bit-reversed password bytes — Node's OpenSSL 3 builds
usually lack DES, so this means ~150 LOC of pure-JS DES for the credential
intel (the offered response per challenge). Tier 1: ~200–300 LOC, 1.5–2 days,
raw-socket test client (no viewer in CI).

## 10. Estimates and recommended order

| item | LOC (src+test) | effort | why this order |
|---|---|---|---|
| Proxy decoy (§§2–8) | ~650–900 | 2–4 d | unique intel (targets incl. internal, creds) per LOC; tier-2 head |
| Memcached | ~350–500 | 1–2 d | cheapest infra win, validates harness patterns |
| MQTT | ~300–450 | 1–2 d | small binary parser, credential + topic intel |
| SNMP | ~350–550 | 1.5–2 d | BER shared with LDAP; UDP discipline practice |
| LDAP | ~500–700 | 2–3 d | reuses BER; stricter clients (ldapsearch) |
| VNC tier 1 (+tier 2 DES) | ~300–450 (+200) | 1.5–2 d (+1 d) | banner intel cheap; auth intel needs DES |
| MongoDB | ~700–1000 | 3–5 d | BSON + driver strictness; unauth-only subset |

Recommended: proxy → Memcached → MQTT → SNMP → LDAP → VNC-1 → MongoDB.
(SNMP before LDAP so BER is written once against the simpler protocol;
VNC tier 2 only if tier-1 scanner traffic proves auth attempts are missed.)

## Summary (key decisions and biggest risks)

Decisions: one never-relays module for SOCKS4/5 + HTTP CONNECT on 1080/3128/8080 — accept and log target and credentials, stall in deterministic stages, fail with rotating codes; no success path, UDP associate, or TLS. One secret-derived persona across ports (generic default, DeleGate-style optional). Events reuse `Open proxy probing` with HMAC-marked credentials; internal/loopback targets are the top signal. Infra order: proxy, Memcached, MQTT, SNMP, LDAP, VNC-1, MongoDB (unauth-only, no SCRAM). Risks: (1) live targets fail — cross-checkable, pacing variance only mitigates; (2) egress discipline is code-only where loopback is allowed, so the canary test is load-bearing; (3) MongoDB/VNC-auth crypto scope creep.
