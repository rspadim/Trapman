# Spec — mail trio listeners: SMTP (25/587), POP3 (110), IMAP (143)

Phases 1–2 (PLAN.md §4, §9): SMTP + POP3 in phase 1, IMAP in phase 2. One fictional host, `mail.<domain>`, is Postfix + Dovecot — the canonical stack, same hostname/version in every banner. No relaying, no outbound traffic, no stored world: mailboxes are pure functions of the secret (`src/seed.js`), rendered on demand.

Files (new): `src/net/smtp.js`, `src/net/pop3.js`, `src/net/imap.js`, plus shared `src/net/mailstore.js`, `src/net/simtls.js`, `src/net/mailsession.js` (line/literal reader, SASL decoding, tarpit delays). Each exports `{ name, defaultPort, transport:'tcp', start(ctx) }` per PLAN.md §3; `ctx` supplies `config`, `world`, `events.emit`, tarpit helpers, censor.

## 1. Shared design

### 1.1 Message store (faked, deterministic)

Step 0 (prerequisite, behavior-preserving): extract mailbox rendering out of the closures in `src/estate.js:175-281` into `src/net/mailstore.js`, used by both the HTTP mail archive and the trio — duplicating it would silently diverge. Interface: `resolveLogin(login) -> { box, person } | null`, `count(box, now)`, `at(box, i, now) -> { date, from, to, subject, body }` (0-based from oldest, as `src/mailbag.js:51` and `estate.js` `mailHead/mailBody`).

- Compact (`world.vary`, TRAP_COMPACT=1): `makeMailbag(world).box('mail', me, now)` (`src/mailbag.js:10`); body = `AFFAIRS[topic].lines[k]` from `src/letters.js` (5-line affairs, threads paired reversibly), rendered via `vary.mail(...)` as in `estate.js:214 letter()`; subject gets `Re: ` after the first message (`estate.js:220`).
- Plain: `count = world.size(900, 260, 'mail','box',box)` (`estate.js:29,179`), `mailBody` topic templates (`estate.js:180-198`).
- `label` always `'mail'`; staff via `world.member('mail', n, 'mail','user',n)` (`estate.js:27`) so logins/emails match the HTTP archive and IDP directory. `now = max(Date.now(), world.epoch)` (same clamp as `estate.js:220 nowOf`).
- Canonical rendering (single place, so size/UIDL/UID are stable across protocols): `From/To/Subject/Date/Message-ID/MIME-Version/Content-Type`, CRLF, `Date` RFC5322 `+0000`, `Message-ID: <world.hex(24,'msgid',box,i)@mail-host>`, octet size = `Buffer.byteLength(rendered)` cached in a bounded LRU (≤5000).
- Login resolution: strip `@<our domain>` (incl. compact place subdomains), lowercase. Plain mode: logins end in the person number (`world.js:238`) — parse and verify. Compact: logins carry no number (`variety.js:105`) — lazily build a cached login→box map over `1..heads('mail')` (few thousand, once). Unknown → `null`.
- Submitted mail (SMTP DATA, IMAP APPEND) is captured and dropped, never spooled into the store (phases 1–2): claiming `250 queued` then black-holing is standard, and the determinism invariant (same secret → same mailbox) matters more. Known giveaway, §6.

### 1.2 Credential policy (identical for all three)

No passwords are stored; verdict is a pure function of `(login, password)`:

| Case | Verdict |
|---|---|
| `password == decoyPw(login)` and login resolves | accept, open that mailbox |
| `world.isToken(password)` and token verifies (`checkCred`/`tokens.whose`) | accept if login resolves; event carries `issuer` (session linking, as HTTP tokens do) |
| anything else, incl. unknown login | reject, after the same delay distribution |

`decoyPw(login)`: secret-derived pick from a small weak-word list + derived year/suffix (`world.pick(WEAK,'mailpw-w',login) + world.pick(['','1','2024','2025','!'],'mailpw-s',login)`), case-sensitive exact match only. The attacker cannot compute it (HMAC under the secret); rate limits make brute force slow (§1.4). Accepted = "never a prize" (PLAN.md §1): the fake mailbox, whose letters may carry the next honeytoken (`estate.js:195-218`).

### 1.3 STARTTLS decision: real TLS, secret-derived cert

Decision: **real STARTTLS via Node `tls`**, shared `simtls.js`; no implicit TLS (465/993/995 deferred). Rejected alternative — advertise STARTTLS then stall/fail: phase-1 acceptance requires real clients to finish the dialogue (PLAN.md §9), and modern clients (`smtplib.starttls()`, `curl --ssl-reqd`, Thunderbird autoconfig) abort on a stalled handshake and never reach AUTH/DATA. Failing STARTTLS is a louder fingerprint than any cert quirk.

- Cert: ECDSA P-256, deterministic from secret. Private scalar = `HMAC(secret,'tls-key','mail')` clamped, built as JWK → `createPrivateKey`. Minimal hand-built X.509 v3 DER (~150 LOC, zero dependencies): serial from `world.hex`, issuer = subject = `CN=mail.<domain>, O=<world.company>`, SAN `DNS:mail.<domain>`, KU digitalSignature, EKU serverAuth, SKI/AKI from pubkey hash, validity anchored on world epoch (`epoch-365d` … `epoch+730d`) so it is valid at the fictional "now" and stable across restarts. If building fails: omit STARTTLS from EHLO/CAPA/CAPABILITY entirely (degraded but coherent), never advertise-and-stall.
- Upgrade: on STARTTLS accept, reply ready, then wrap the same socket: `new tls.TLSSocket(sock, { isServer:true, key, cert, minVersion:'TLSv1.2' })`. Handshake timeout 10 s, concurrent handshakes capped; plaintext bytes after the ready reply (not a ClientHello) → close, as Postfix does. After upgrade reset session state per RFC (SMTP §2, POP3 §3, IMAP §4).
- Posture: POP3/IMAP accept plaintext auth pre-TLS (fictional Dovecot with `disable_plaintext_auth=no` — old but common). SMTP 587 and port 25 require STARTTLS before AUTH is *advertised*; a pre-TLS AUTH attempt is decoded, logged (censored), then refused `538 5.7.11 Encryption required…` — capture without accept.

### 1.4 Session plumbing, tarpit, limits

One line reader per connection: CRLF (tolerate bare LF), line cap 1000 B (SMTP) / 8192 B (POP3/IMAP), session buffer ceiling 64 KB (PLAN.md §7), literal mode for IMAP APPEND. Idle timeout 120 s, absolute 600 s, ≤500 commands/session, ≤3 auth attempts then close. State resets on RSET/STARTTLS as the RFCs require.

Tarpit points (ctx helpers, base `cfg.delayMs`): greeting delay 0.2–1.5 s; auth verdict delay 0.8–2.5 s uniform, *identical on success and failure* (timing oracle otherwise); SMTP DATA terminator delay 0.5–2 s and read-trickle during DATA; IMAP IDLE holds until DONE/timeout. Per-IP token bucket reuses `cfg.rate/burst` (`trap.js:76 allowance` pattern). New env knobs follow `HP_*` (PLAN.md §11): `HP_PORT_SMTP=25`, `HP_PORT_SUBMIT=587`, `HP_PORT_POP3=110`, `HP_PORT_IMAP=143` (container ports), `HP_MAIL_MAX_BYTES=2097152`, `HP_MAIL_IDLE_MS=120000`.

### 1.5 Events and redaction

One `events.jsonl` line per command, shaped to stay compatible with `telemetry.record`/`Stats.apply` (`telemetry.js:480`, `trap.js:227`): every event has `ts, rid, sid, ip, proto, host:'mail', method:<CMD>, path:<string>, status:<number>, bytes:<number>`. `sid = world.hex(8,'net-sid',clientKey(ip))` — same IP, same sid across protocols. `status`: SMTP reply code as-is; POP3 `+OK`→200, `-ERR`→500; IMAP `OK`→200, `NO`→500, `BAD`→400. `bytes`: response octets (as HTTP events count body bytes). `path`: `/` for session, `/mailbox/<box>` after login, `/msg/<seq-or-uid>` for RETR/FETCH.

Per-protocol fields (strings censored, sliced ≤300): `cmd` (raw verb + arg shape, no secrets), `user` (normalized login), `passMark` (`[hidden:…]` from `makeCensor(world).text(pw)` in `capture.js:265` — same password, same mark, so reuse stays visible; our own tokens stay readable and also set `auth:true, issuer:<sid>`), `authOk`, `tls:'plain'|'starttls'|'failed'`, `attempt` (1..3). SMTP adds `mailFrom`, `rcpts[]`, `dataBytes`, `dataSha256`, `subject` (header only); POP3 adds `msg`, `octets`; IMAP adds `tag`, `mailbox|'INBOX'`, `uids[]`, `search` (query terms censored). Full capture (`TRAP_CAPTURE=1`) goes through `capture.record` joined by `rid`, body via `censor.body` (8 KB cut, sha256; `capture.js:303`) — never plaintext passwords in either file. Flood control: coalesce repeated NOOP/FETCH beyond 20/min/IP like `trap.js:219 missed()`.

## 2. SMTP — `src/net/smtp.js`, ports 25 (inbound) + 587 (submission)

**Greeting.** Delayed, single line: `220 mail.<domain> ESMTP Postfix (Debian/GNU/Linux) 3.9.3` — version (and the Debian suffix, present iff `world.chance(0.5,'smtp-debian')`) picked deterministically: `world.pick(['3.7.10','3.8.4','3.9.3','3.10.0'],'smtp-version')`. Same host string in EHLO 250, message-ids and the TLS SAN.

**Loop.** `EHLO/HELO`, `MAIL FROM:`, `RCPT TO:`, `DATA`, `RSET`, `NOOP`, `QUIT`, `VRFY`/`EXPN` → `502 5.5.2` (Postfix default disables VRFY), `HELP` → 214, unknown → `500 5.5.2 Error: bad syntax`. MAIL before EHLO accepted (Postfix only warns); RCPT before MAIL and DATA before RCPT → `503 5.5.1`. Pipelined lines processed in order from the reader buffer. `MAIL` params: honor `SIZE=` (>cap → `552 5.3.4`), ignore `BODY=8BITMIME`/`RET=`/`ENVID=`.

EHLO (pre-TLS): `250-mail…`, `250-PIPELINING`, `250-SIZE 2097152`, `250-STARTTLS`, `250-ENHANCEDSTATUSCODES`, `250 DSN`. Post-TLS add `250-AUTH PLAIN LOGIN` (25: advertised; 587: required, below). No CHUNKING/BDAT in v1.

**STARTTLS.** `220 2.0.0 Ready to start TLS` → §1.3 upgrade → discard any mail transaction, require fresh EHLO (RFC 3207; Postfix enforces).

**AUTH.** `AUTH PLAIN [b64]` / `AUTH PLAIN` + `334 ` continuation; `AUTH LOGIN` → `334 VXNlcm5hbWU6` → `334 UGFzc3dvcmQ6` (exact `Username:`/`Password:`). Decode `\0authzid\0user\0pass`; `authzid` must be empty or equal user. Verdicts: `235 2.7.0 Authentication successful`, `535 5.7.8 Error: authentication failed`. Pre-TLS AUTH → decode+capture, then `538 5.7.11 Encryption required…` (§1.3).

**Policy (never relay).** Port 587: MAIL before AUTH → `503 5.5.1 Error: authentication required`. Port 25 unauthenticated: RCPT at our domain → `250 2.1.5 Ok`; external RCPT → `554 5.7.1 Relay access denied`. Authenticated (either port): any RCPT accepted. `<>` sender accepted. DATA: dot-unstuff, terminator `<CRLF>.<CRLF>`, stream-hash, retain ≤8 KB redacted for capture; >cap or line >1000 → `552`/`500`, discard rest. Success: `250 2.0.0 Ok: queued as <12 hex>` (queue id from hash of content+ts bucket).

**Tarpit.** Greeting delay, auth delay, DATA read-trickle + terminator delay (§1.4).

**Giveaways.** AUTH advertised pre-TLS on 25 (must not happen); accepting external RCPT unauthenticated (open relay — must not); queue-id format; `250` text wording (Postfix phrases copied); advertised SIZE ≠ enforced cap; TLS cert (§1.3).

## 3. POP3 — `src/net/pop3.js`, port 110

**Greeting.** `+OK Dovecot ready.` (real Dovecot leaks no version here; if `world.chance(0.5,'pop3-capa-banner')`: `+OK [CAPA] Dovecot ready.`).

**Loop.** AUTHORIZATION: `CAPA`, `USER`, `PASS`, `APOP`, `AUTH PLAIN|LOGIN`, `STLS`, `QUIT`. TRANSACTION: `STAT`, `LIST [n]`, `UIDL [n]`, `RETR n`, `TOP n m`, `DELE n`, `NOOP`, `RSET`, `QUIT`. `CAPA` (auth state): `TOP`, `USER`, `SASL PLAIN LOGIN`, `EXPIRE NEVER`, `STLS`, `UIDL`, `IMPLEMENTATION Dovecot <ver>` (ver from `world.pick(['2.3.21','2.4.1'],'dovecot-version')`, shared with IMAP). Wrong-state commands → `-ERR Authentication failed` / `-ERR Command not valid in this state` (Dovecot wording).

**STARTTLS.** `STLS` → `+OK Begin TLS negotiation …` → §1.3 upgrade → state resets to AUTHORIZATION, offered USER forgotten (RFC 2595).

**AUTH.** `USER`→`+OK`; `PASS` verdict `+OK Logged in.` / `-ERR [AUTH] Authentication failed`. `APOP <challenge>`: challenge `<hex@host>` random per session (`crypto.randomBytes`, not world-derived); verify `md5(challenge+decoyPw)` or token — the one place the derived password is used as a shared secret, never stored. SASL AUTH PLAIN/LOGIN as §2. ≤3 attempts then `-ERR` + close.

**Store.** After login: `STAT` → `+OK <count> <sum octets>` from §1.1 sizes; `LIST`/`UIDL` numbered oldest-first (seq 1 = oldest, matching `estate.js` ids); `RETR n` → `+OK <octets> octets`, dot-stuffed rendered message, `.`; `TOP n 0` = headers only. UIDL = `world.hex(16,'uidl',box,i)`, stable. `DELE` marks session-local tombstones (quit commits nothing — documented giveaway, §6); `RSET` clears them. Unknown seq → `-ERR No such message`.

**Tarpit.** Greeting + auth delays; `RETR` lines trickled in small writes.

**Giveaways.** CAPA advertising unimplemented codes; STAT total ≠ Σ LIST sizes (must use §1.1 cache); DELE not persisting across sessions; APOP challenge domain ≠ greeting host.

## 4. IMAP — `src/net/imap.js`, port 143 (phase 2)

**Greeting.** `* OK [CAPABILITY IMAP4rev1 STARTTLS CHILDREN IDLE LOGIN-REFERRALS AUTH=PLAIN AUTH=LOGIN] Dovecot ready.` Advertise only the implemented subset — honesty beats a long real-Dovecot list.

**Loop.** Tagged commands (`<tag> <cmd> …`), untagged `* …` replies. Implemented: `CAPABILITY`, `NOOP`, `LOGOUT`, `LOGIN`, `AUTHENTICATE PLAIN|LOGIN` (SASL continuations), `STARTTLS`, `LIST`, `LSUB` (= LIST), `SELECT`/`EXAMINE`, `STATUS`, `CHECK`, `CLOSE`, `EXPUNGE`, `STORE`, `FETCH`, `SEARCH`, `APPEND`, `IDLE`, `ID` (replies `* ID ("name" "Dovecot" "version" "<ver>")`), `UNSELECT`. Anything else → `<tag> BAD Unknown command`. After STARTTLS: capability reissued, login forgotten.

**SELECT INBOX** untagged block: `FLAGS (\Answered \Flagged \Deleted \Seen \Draft)`, `OK [PERMANENTFLAGS …]`, `<count> EXISTS`, `<count> RECENT` (deterministic: `world.int(4,'recent',box)` at SELECT time-of-day bucket), `OK [UNSEEN <n>]`, `OK [UIDVALIDITY <v>]` (`1700000000 + world.int(1e8,'uidvalidity')`), `OK [UIDNEXT <count+1>]`, then `<tag> OK [READ-WRITE] SELECT completed` (EXAMINE → READ-ONLY). UIDs = seq index (from oldest, stable). Initial `\Seen` per message: `world.chance(0.6,'seen',box,i)` — deterministic across sessions; session `STORE` toggles an in-memory overlay only (giveaway, §6).

**FETCH subset.** Items: `FLAGS`, `INTERNALDATE` (from msg date), `RFC822.SIZE`, `UID`, `ENVELOPE` (built from head; addresses `(name NIL login host)`), `BODY[]`/`BODY.PEEK[]` (PEEK does not set \Seen; BODY[] does), `BODY[HEADER]`, `BODY[TEXT]`, `BODY[HEADER.FIELDS (FROM TO SUBJECT DATE)]`. Literal responses `{<octets>}` + raw octets. `curl`/`imaplib` default fetches must succeed.

**SEARCH subset.** `ALL`, `SEEN`/`UNSEEN`, `FROM|SUBJECT|BODY|TEXT <word>` (case-insensitive substring over rendered head/body), `1:*`, `BEFORE/AFTER <dd-Mon-yyyy>` on date. Reply `* SEARCH <uids…>`. Unknown key → `BAD`, never a wrong-but-plausible empty result for supported keys.

**LIST/STATUS/APPEND.** `LIST "" "*"` → `INBOX`, `Sent`, `Trash` (hier `.`, `\HasNoChildren`); only INBOX has messages, others `EXISTS 0`. `STATUS INBOX (MESSAGES UNSEEN UIDNEXT UIDVALIDITY)`. `APPEND INBOX {n}` + literal → capture like SMTP DATA, reply OK, do not store (§1.1).

**AUTH.** `LOGIN user pass` (quoted-string/atom parse) and `AUTHENTICATE` per §1.2. Verdicts: `<tag> OK [CAPABILITY …] Logged in`, `<tag> NO [AUTHENTICATIONFAILED] Authentication failed`.

**Tarpit.** Auth delay; IDLE held open until DONE or idle timeout (a natural sink); SEARCH over a large box is naturally slow — no extra delay there.

**Giveaways.** Capability list ≠ implemented set; UIDVALIDITY changing per session; EXISTS/UIDNEXT incoherence after APPEND claims; ENVELOPE address form; `\Recent` moving between SELECTs in the same minute; greeting capability ≠ CAPABILITY reply.

## 5. Implementation order and effort

Shared hostname/versions come from `world` once (`mailstore` + a `mailBanner(world)` helper), so the trio can never disagree with itself.

| Step | Deliverable | ~LOC (prod / test) | Effort |
|---|---|---|---|
| 0 | extract store from `estate.js`; `mailsession` (reader, SASL, tarpit); `simtls` (cert DER + upgrade) | 450 / 150 | 2–3 d |
| 1 | POP3 (validates auth, APOP, store, STLS end-to-end) | 300 / 180 | 2–3 d |
| 2 | SMTP 25+587 (DATA capture, relay/submission policy) | 500 / 220 | 3–5 d |
| 3 | IMAP (tagged parser, SELECT/FETCH/SEARCH subset) | 650 / 280 | 4–6 d |

POP3 first: smallest state machine, exercises every shared piece. SMTP second reuses the SASL/TLS code and adds only transactions + DATA. IMAP last: tagged literals, untagged replies and FETCH/SEARCH subsets are the only genuinely new machinery. Total ≈ 1,900 LOC prod + 830 test, excluding the step-0 extraction move.

## 6. Fingerprint giveaways (accepted, documented)

TLS: self-signed EC cert, Node/OpenSSL cipher order, no OCSP/session-ticket parity with Postfix. Store: DELE/\Seen/STORE session-local; submitted mail black-holed; STAT-or-SEARCH cost on huge compact boxes. Posture: plaintext auth allowed on 110/143 (§1.3). Timing: tarpit delays are uniform-random, not Postfix-shaped. Mitigation is coherence (one hostname/version/cert/store everywhere), not perfection.

## 7. Test plan

Unit/integration (`node --test test/net/{smtp,pop3,imap}.test.js`, hand-written Buffer clients, container only per PLAN.md §10): greeting bytes + version stability (same secret → identical banners, cert fingerprint, mailbox count/subjects after restart); EHLO/CAPA/CAPABILITY exact text; AUTH PLAIN/LOGIN capture incl. marks and `issuer` on token reuse; accept/reject matrix (§1.2) incl. unknown login and timing-parity; DATA dot-stuffing, oversize, 587-requires-auth, 25 relay refusal; POP3 STAT=ΣLIST, RETR/TOP/DELE+RSET, APOP good/bad; IMAP SELECT block, FETCH items (`BODY[]`, `PEEK` \Seen difference), SEARCH keys, literals; STARTTLS upgrade for all three (plaintext-after-ready rejected, state reset); redaction (no plaintext password in events/capture, same pw → same mark); limits (3 auth attempts, line too long, idle).

Real-client smoke (high host ports 25025/2587/1110/1143, loopback, inside `dev`): `openssl s_client -starttls smtp -connect 127.0.0.1:25025` (likewise `pop3`, `imap`); `curl -u user:pass --ssl-reqd pop3://127.0.0.1:1110/1`; `curl -u user:pass --ssl-reqd smtp://127.0.0.1:2587 --mail-from a@x --mail-rcpt b@y -T msg.eml`; `curl -u user:pass imap://127.0.0.1:1143/INBOX -X 'FETCH 1 BODY[]'`; plus one Python stdlib pass (`smtplib`+`starttls`, `poplib`+`stls`, `imaplib`+`starttls`, unverified context) — the exact stack of a scripted agent.

## 8. Summary

Real STARTTLS with a secret-derived self-signed cert for all three protocols; one extracted deterministic store behind SMTP 25/587, POP3 and IMAP, reusing Trapman letters/mailbag rendering; identical accept policy — derived decoy password or valid world token, uniform tarpit delay on every verdict; POP3 first, then SMTP, then IMAP. Biggest risks: hand-rolled X.509 DER and TLS-upgrade edge cases, login→mailbox resolution in compact mode, and coherence fingerprints (cert, session-local flags) that a thorough scanner can correlate across the trio.
