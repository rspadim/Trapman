# PostgreSQL honeypot listener — spec (port 5432, phase 2)

Status: design only. Target module `src/net/postgresql.js`, container port 5432 (host 15432 by default, already in `compose.yml`), TCP only, Node 24 stdlib only.

## 1. Contract, scope, non-goals

- Export per PLAN §3: `{ name: 'postgresql', defaultPort: 5432, transport: 'tcp', start(ctx) }`, `start` returns an async close function. `ctx` supplies `config`, `world` (incl. the `seed` helpers `hex/int/pick/chance/same` from `src/seed.js:5-17` and `person/date/system/isToken` from `src/world.js:236-262`), an event sink (`events.emit(...)` or `telemetry.append(line)`), a tarpit delay helper, a credential censor (the `[hidden:<world.hex(10,'censor',v)>]` mark of `src/capture.js:266`), and a session-id source. Port comes from the registrar/env, never JSON.
- Safety invariants (PLAN §1, §7): listen only (`net.createServer`), never `connect`/DNS/fetch; never execute SQL, files, or `COPY ... TO PROGRAM`; no persistence; every answer is a pure function of the secret-derived identity below plus the logged input.
- Non-goals for v1: TLS (`S`), SCRAM, GSSAPI negotiation, `COPY` data transfer, replication protocol, `LISTEN/NOTIFY` delivery, binary result formats, cursors/portals suspension.

## 2. Per-world identity (derived once at `start`, reused everywhere)

All from `seed`, computed once so every surface agrees (this is the main anti-fingerprint rule):

| Field | Derivation |
|---|---|
| `serverVersion` | `seed.pick(['13.18','14.11','15.6','16.4','17.2'], 'pg', 'version')`; `server_version_num` = major*10000+minor |
| `versionString` | `PostgreSQL <v> on <platform>, compiled by gcc ..., 64-bit`, platform `seed.pick`ed (Debian/Ubuntu/RHEL templates, x86_64/aarch64) |
| `authMethod` | `seed.pick(['md5','md5','cleartext'], 'pg', 'auth-method')` — once per world, never per user/connection (see §3.3) |
| `timeZone` | `seed.pick(['UTC','UTC','Europe/Warsaw','Europe/Berlin'], 'pg', 'tz')` |
| `pidBase` | `1000 + seed.int(60000, 'pg', 'pid-base')`; per-connection pid increments from there |
| databases | `['postgres','template1', <requested>, seed-picked app names via world.system('db', i)]` |
| tables | 6–10 names: subset of `users,customers,orders,products,invoices,employees,sessions,audit_log` plus `<world.system('db',i)>_events`-style names, each with a fake table OID |

GUC map (single source for ParameterStatus, `SHOW`, `current_setting()`, `pg_settings`): `server_version, server_version_num, server_encoding=UTF8, client_encoding=<startup|UTF8>, application_name=<startup|''>, default_transaction_read_only=off, in_hot_standby=off, integer_datetimes=on, is_superuser=off, session_authorization=<user>, DateStyle=ISO, MDY, IntervalStyle=postgres, TimeZone=<tz>, standard_conforming_strings=on, search_path="$user", public, port=5432, max_connections=<seed 50/100/200>, shared_buffers=<seed 128MB/256MB>`. Each entry also carries `unit/category/short_desc/source` for `SHOW ALL` / `pg_settings` rows.

## 3. Connection state machine

`PRESTART → STARTUP → AUTH → READY ⇄ QUERY/EXTENDED → (Terminate|EOF|timeout)`. All regular messages (after startup) are: 1 type byte + Int32BE length (includes the 4 length bytes, excludes type) + payload. Frontend messages have no type byte during PRESTART/STARTUP.

### 3.1 Pre-startup messages (loop, max 4, then close)

Read 8 bytes: Int32BE total length, Int32BE code.

| Code | Meaning | Reply | Then |
|---|---|---|---|
| 80877103 | SSLRequest (len 8) | single byte `N` | stay in PRESTART |
| 80877104 | GSSENCRequest (len 8) | single byte `N` | stay in PRESTART |
| 80877102 | CancelRequest (len 16: pid, secret) | nothing, close socket | log `cancel` (pid, whether secret matches a live backend) |
| 196608 | StartupMessage (protocol 3.0) | §3.3 | AUTH |

`N` for SSL means no TLS ever (never construct certificates or a TLS server). Consequences are intended: `sslmode=prefer` (libpq default) proceeds in plaintext; `sslmode=require` fails with libpq's own "server does not support SSL" error — log the attempt either way. Same for `gssencmode=require`. Emit an event on each SSL/GSS probe (the client may disconnect after `N`).

### 3.2 StartupMessage

Length-prefixed (reject length < 8 or > 16384, missing NULs, or no terminator: log `framing-error`, close silently). Body is `key\0value\0…\0`. Capture `user` (required; absent → ErrorResponse FATAL/28000 `no user name specified in startup packet`, close), `database` (default = user), `application_name`, `client_encoding`, `DateStyle`, `TimeZone`, `fallback_application_name`, `replication`, `options`, `_pq_.*` (JDBC). Unknown keys are logged (client fingerprinting). `replication` present → log `replication-attempt`, FATAL/55000, close (v1 has no walsender). Cap user/database/application_name at 63 chars (NAMEDATALEN-1) for echoes. Accept any user/database strings — do not validate existence (see §10 for the fingerprint cost).

### 3.3 Authentication: cleartext vs MD5 — decision

Offer exactly one method per world (`identity.authMethod`, §2); never mix per user or connection (a real `pg_hba.conf` line applies uniformly to host connections).

- **CleartextPassword**: send `R` + Int32(3). Client replies PasswordMessage `p` `<password>\0`. Capture: plaintext only long enough to compute the censor mark and the accept test; never stored (§9). Wins: maximal intel, and the mark is identical to the same password offered to Redis/MySQL/SSH, so cross-service reuse stays correlatable (PLAN §6–7). Costs: weakest plausibility on a modern server.
- **MD5Password**: send `R` + Int32(5) + 4-byte salt, `salt = Buffer.from(seed.hex(8,'pg','salt',user,database,counter),'hex')` (deterministic per secret+user+db+connection counter). Client replies `p` with `md5` + `md5hex(md5hex(password||user) || salt)` (inner hex is ASCII, salt is raw bytes). Capture: the response string plus `saltHex` (hash material, capture-file only, §9); it is offline-crackable against wordlists/other-service plaintexts, but yields no plaintext and no cross-service mark.
- **Rejected for v1**: `AuthenticationSASL`/SCRAM-SHA-256 (PG ≥14 default). It needs a stored-key model (we would have to invent the expected password per user and verify the client proof against it), roughly doubles the auth code, and is deferred until the legacy-method fingerprint proves costly (§10).

Acceptance (both methods): accept iff the credential matches `decoyFor(user,database)` = `seed.pick(candidates,'pg','decoy-password',user,database)` where candidates mix `user`, `database`, `user+'123'`, `database+'123'`, `password`, `postgres`, `admin`, `changeme`, or is in a small COMMON set, or (cleartext only, plaintext available) `world.isToken(pw)`. For MD5, compute the expected response per candidate with `node:crypto` `createHash('md5')` and compare with `seed.same` (timing-safe). Empty password always rejects. Delay before answering (tarpit, longer for auth). Reject → ErrorResponse FATAL/28P01 `password authentication failed for user "<user>"`, then close.

### 3.4 Successful authentication sequence (one write, in this order)

1. `R` AuthenticationOk: Int32(0).
2. `S` ParameterStatus × the §2 REPORT set, in this order: `server_version, server_encoding, client_encoding, application_name, default_transaction_read_only, in_hot_standby, integer_datetimes, is_superuser, session_authorization, DateStyle, IntervalStyle, TimeZone, standard_conforming_strings`. Values echo startup params where applicable (`'ISO, MDY'` etc.).
3. `K` BackendKeyData: Int32BE pid, Int32BE secret where `secret = seed.int(2147483647,'pg','backend-secret',pid,counter) || 1` (non-zero; only used to recognise CancelRequests, §3.1).
4. `Z` ReadyForQuery: byte `I` (idle). `T` in transaction, `E` failed transaction (§4).

## 4. Simple Query flow (`Q`)

Client `Q` + query cstring. **There are no ParseComplete/BindComplete in simple flow**; the cycle is:

```
Q → [T RowDescription → D DataRow ×n → C CommandComplete] → Z 'I'|'T'|'E'
Q (empty / comment-only) → I EmptyQueryResponse → Z
Q (error) → E ErrorResponse → Z        (fatal pre-auth errors: E, then close, no Z)
```

Split a multi-statement `Q` on top-level `;` (respect `'...'` with `''` escapes, `--`/`/* */` comments, `$tag$…$tag$` dollar quotes; cap 20 statements, log truncation). Process in order inside one implicit transaction: one result per statement, a single `Z` at the end; an error aborts the rest. Update `session.txn`: `BEGIN`→`T`, `COMMIT`/`ROLLBACK`→`I`, error while `T`→`E` (then only `COMMIT`/`ROLLBACK` accepted, others → 25P02), error while `I`→ stays `I`. `$n` placeholders in simple `Q` → ErrorResponse 42P02 (real servers reject them here). More than one statement is logged as one query event with a `statements` count.

## 5. Extended query protocol — minimal subset (decided)

Implemented: `P` Parse, `D` Describe, `B` Bind, `E` Execute, `S` Sync, `H` Flush, `C` Close. This covers `pg` (node-postgres), JDBC, pgx and psql `\bind`, which all use Parse/Bind/Describe/ Execute/Sync. Responses are **queued in an outbox and only written on `H` (no `Z`) or `S` (then `Z`)** — sending ParseComplete eagerly would break pipelined drivers.

- `P`: stmt-name\0, query\0, Int16 param-type count + OIDs. Store `{sql, paramTypes}` by name (unnamed `''` overwritten; cap 32 statements/session). Named redefinition → queued Error 42P06. Queue `1` ParseComplete.
- `D` + `S`: missing stmt → Error 26000. Else queue `t` ParameterDescription (count = specified types, or inferred max `$n` with OID 705/unknown) then `T` RowDescription or `n` NoData.
- `D` + `P`: missing portal → Error 34000. Else queue `T` or `n` from the bound statement.
- `B`: portal\0, stmt\0, format codes, params (Int32 len, -1 = null, bytes), result formats. Decode text-format (0) params to strings (binary: keep length + truncated hex; log both, censored). Missing stmt → Error 26000 instead of `2`. Queue `2` BindComplete. Store bound result-format request as a logged flag — v1 always answers in text format (§10).
- `E`: portal\0, Int32 maxRows (ignored; return all rows, capped — no `s` PortalSuspended). Queue `D`×n + `C`. Missing portal → Error 34000.
- `S`: flush outbox, queue `Z` with current txn status, clear error-skip state.
- `H`: flush outbox only.
- `C` + `S`/`P`: delete statement/portal, queue `3` CloseComplete; missing → 26000/34000.
- Error handling mid-batch: append the ErrorResponse at the failure point, drop all later messages until `S`, then flush + `Z` (status `E` if in explicit txn, else `I`). Typical successful cycle for `pg`: `P B D(portal) E S → 1 2 T D… C Z` in a single client write — parser must handle that.
- Not implemented: `F` FunctionCall, Copy (`d`/`c`/`f` inbound, `G`/`H`/`W` outbound) → queued Error 0A000 `feature not supported` (real COPY would start a copy subprotocol; documented giveaway). Unknown frontend byte → log, FATAL-close (fuzzing), unless inside an extended batch (then error+skip to `S`).

Execution reuses the §6 classifier: `classify(sql, params, session) → {columns:[{name,oid,tableOid}], rows:[[string|null]], tag}` and both `Q` and `E` serialise that result identically.

## 6. Query classifier and fake answers (never executed)

Normalize for matching only: strip comments, collapse whitespace, lowercase keywords; keep the original (truncated to 2000 chars, censored) for the log. Recognised shapes, in priority order:

| Shape | Answer |
|---|---|
| `SELECT version()` | `T`{`version`,oid 25}, 1 row = `identity.versionString`, `C SELECT 1` |
| `SELECT current_database()` | 1 row = requested database, oid 19 (name) |
| `SELECT current_user/session_user/current_role` | 1 row = startup user, oid 19 |
| `SELECT current_setting('x')` / `SHOW x` | 1 col named `x`, row from GUC map (§2); unknown → Error 42704. `SHOW ALL` → `pg_settings`-shaped rows from the map |
| `SELECT now()/transaction_timestamp()/statement_timestamp()/clock_timestamp()` | 1 row, oid 1114, session-start time formatted in `identity.timeZone` via `Intl` (frozen per session, like a transaction timestamp). `current_date` → oid 1082 in tz |
| `SELECT <int>` | oid 23, col `?column?`; `SELECT '<str>'`/`SELECT $1…` (extended) → oid 25 substituted param text |
| `SELECT pg_sleep(n)` | 1 void row (oid 2278, empty), tag `SELECT 1`, plus tarpit delay ∝ n (capped) — the timing/blind probe is logged |
| catalog queries (`pg_class`, `pg_attribute`, `information_schema.*`, `pg_database`, `pg_roles`, `pg_user`, `pg_settings`) | generic catalog emulator below |
| `SELECT … FROM <known table>` / `TABLE <t>` / `VALUES …` / other `SELECT`/`WITH` | columns from the select-list parser (`*` expanded from a small schema map for known tables: id/name/email/created_at…), deterministic fake rows (§6.1), `SELECT n`, honour `LIMIT n` (cap 50 rows) |
| `INSERT/UPDATE/DELETE` | no rows, `C INSERT 0 <1-3>` / `UPDATE <0-5>` / `DELETE <0-5>` (seeded by db+table+query) |
| `CREATE/DROP/ALTER TABLE|INDEX|…`, `TRUNCATE`, `GRANT/REVOKE`, `VACUUM…` | `C` = first two keywords uppercased (`CREATE TABLE`, `DROP TABLE`…), always succeeds (documented giveaway) |
| `BEGIN/START TRANSACTION`, `COMMIT`, `ROLLBACK`, `SAVEPOINT x`, `RELEASE` | tags `BEGIN`/`COMMIT`/`ROLLBACK`/`SAVEPOINT`/`RELEASE`; drive `session.txn` (§4) |
| `SET [SESSION] name =|TO value`, `RESET name|ALL`, `DISCARD ALL` | update session GUC overrides; emit `S` ParameterStatus for REPORT-set changes; unknown dotted names (`custom.x`) accepted, unknown bare names → 42704. `C SET`/`RESET` |
| `LISTEN`, `CHECKPOINT`, `EXPLAIN <select>` | tag only; `EXPLAIN` returns 1–2 generic `Seq Scan` plan rows (oid 25) |
| `COPY …`, `pg_read_file(…)`, `dblink(…)`, `lo_import/lo_export`, `CREATE EXTENSION`, `… TO PROGRAM` | classified `dangerous`, logged high-severity, answered Error 42501 (non-superuser) or 0A000 — never executed |
| empty / `;` / comment-only | `I` EmptyQueryResponse |
| other SELECT-like | generic `?column?` result, 0 rows (keep agents moving, never a syntax error) |
| unrecognised leading keyword | Error 42601 syntax error (position omitted) |

`psql` meta-commands (`\dt`, `\l`, `\d t`, `\du`) never reach us as backslash commands: psql translates them locally into `pg_catalog`/`information_schema` queries (e.g. `\dt` selects `nspname AS "Schema", relname AS "Name", … AS "Type", pg_get_userbyid(…) AS "Owner" FROM pg_class …`). The catalog emulator therefore: parses the select list (top-level commas, `AS "alias"` or trailing identifier), maps column names to generators (`schema/nspname→public`, `name/relname/tablename→identity.tables[i]`, `type→table`, `owner→user`, `datname→identity.databases[i]`, `rolname→identity.users[i]`, else `''`/seeded text), and uses fixed row counts per source (`pg_class` = #tables, `pg_database` = #databases, `pg_roles` ≈ 5). Known limitation: complex `\d` column-detail queries return plausible-but-empty rows in v1.

### 6.1 Fake row values (deterministic)

`cellFor(colName, table, rowIdx, session)` keyed by `seed…(db, table, col, rowIdx)` so reconnects repeat identical answers: `id`→seeded integer string, `*_at/date`→`world.date(days,…)` reformatted to PG timestamp text, `name`→`world.person(n).name`, `email`→`.email`, `login/user`→`.login`, `amount/price`→seeded decimal, booleans→`t`/`f`, everything else→seeded short hex/text. Text format only; `null` only where the shape says so (catalog unknowns use `''`, not null).

CommandComplete tags must be byte-exact: `SELECT n` (always plural form with the count), `INSERT 0 n`, `UPDATE n`, `DELETE n`, `SET`, `BEGIN`, … RowDescription: table OID = fake table OID for known-table columns, else 0; type len −1 (25/19/1082/1114), 4 (23), 1 (16); type modifier −1; format 0.

## 7. Backend message shapes

Helpers: `msg(type, …parts)`, `i32(n)`, `i16(n)`, `cstr(s)`, `rowDesc(cols)`, `dataRow(cells)`, `tag(s)`.

- ErrorResponse `E` / NoticeResponse `N`: repeated `Byte code + cstring value`, terminated by one `0x00` byte. Codes used: `S` severity-localized, `V` severity, `C` SQLSTATE, `M` message, `D` detail / `H` hint / `P` position **only where §6 says**, terminator. Omit `F/L/R` (file/line/routine) in v1 — inventing wrong line numbers is worse than omitting them (§10). Non-fatal: `E` + continue loop (+ `Z`). Fatal (auth, startup, CANCEL-adjacent): `E` + socket end.
- `Z` ReadyForQuery byte: `I` idle / `T` in explicit txn / `E` aborted txn (§4).
- `S` ParameterStatus also sent live on `SET`/`RESET` of REPORT GUCs, before the tag's `Z`.
- Never sent in v1: `A` NotificationResponse, `G/H/W` Copy responses, `2`…/`s` portal suspend (except §5 meanings).

`X` Terminate (len 4): close immediately, no reply, log `session-end reason=terminate`. EOF/half-close/timeout: same cleanup, `reason=eof|timeout|framing-error|oversize`.

## 8. Node Buffer implementation notes

- Incremental parser per socket: keep `buf` (array of chunks + length, or `Buffer.concat` — frames are capped at 64 KB so concat cost is fine). Loop: PRESTART needs ≥8 bytes then `length` bytes; regular needs ≥5 then `length−4` payload. Validate every length (`≥4` regular, `≥8` startup) and every cstring (`indexOf(0)` within bounds) via a small `Cursor{u8,i16,i32,cstr}` that throws on overrun → catch → log → close. One TCP chunk may hold many frames (extended batches) or half a frame.
- Serialise per socket: `session.queue = session.queue.then(handle)` — parse eagerly, but handle frames strictly in order and apply the tarpit delay inside the queued task, so pipelined extended batches and delayed replies can never overtake each other. Delay once per top-level unit (auth attempt, one `Q`, one extended batch ending at `S`), injected as 0 in tests.
- Writes: build each flush as one `Buffer.concat` (ParameterStatus burst, extended outbox flush) and `socket.write` once; use `socket.end(buf)` for fatal errors so the peer receives the bytes. If `write()` returns false or `writableLength > 1 MB`, pause/destroy — output is capped anyway (rows ≤ 50, cell ≤ 4 KB, query log ≤ 2000 chars).
- Limits (PLAN §7): frame ≤ 64 KB, statements/session ≤ 500 then close, prepared ≤ 32, idle timeout 60 s (`socket.setTimeout`, reset on data), global/per-IP caps from `ctx`. Track sessions in a `Set`; close function destroys all sockets then `server.close()` (HTTP `closeAllConnections` does not apply).
- Crypto: `createHash('md5')` only (MD5 branch); comparisons via `seed.same`. No `randomBytes` for salt/pid/secret — determinism from the secret is a feature (§2, §3.3). `socket.setNoDelay(true)`.
- Listen failure (port busy) rejects `start`; the registrar logs it and the rest of the maze stays up.

## 9. Telemetry and redaction

One JSONL event per significant step (`ts, proto:'postgresql', sid, ip, …`), capped strings:

- `session`: `{sslRequests, gssRequests, applicationName, clientEncoding, user, database}`
- `auth`: `{method:'cleartext'|'md5', outcome:'accepted'|'rejected', credentialMark, saltHex?}` — `credentialMark` is the censor mark of the presented credential (cleartext pw or md5 response); plaintext never appears in `events.jsonl` or capture. The raw MD5 response + salt are stored **only** in the opt-in capture file as hash material (`method, saltHex, response`), never the mark alone.
- `query`: `{mode:'simple'|'extended', sql (≤2000, censored), statementName?, params:[marks or {len,hexTrunc} for binary], classification, rows, tag, dangerous?}`
- `session-end`: `{reason, bytesIn, bytesOut, queries, durationMs}`

Note: the current `Telemetry.record` is HTTP-shaped (`host/path/status`); the net registrar must adapt these proto events (direct append or a proto-aware sink) rather than forge HTTP fields.

## 10. Fingerprinting giveaways (known, prioritised)

1. **No SCRAM + plaintext transport** — the loudest tell: PG ≥14 defaults to scram-sha-256 over TLS. Mitigation is coherence only: legacy `pg_hba` (`password`/`md5`) on an old, internal listener, `SSLRequest→N`, `GSSENCRequest→N`. `sslmode=require` / `gssencmode=require` clients fail at once.
2. **Version coherence** — `server_version` (ParameterStatus), `SHOW server_version`, `version()`, `server_version_num`, `pg_settings` must all derive from the one §2 pick; a mismatch is trivially scriptable. Same for `standard_conforming_strings=on`, `integer_datetimes=on`, `client_encoding` echo, `TimeZone` vs `now()` formatting, and `port=5432` in `pg_settings` even when host-mapped.
3. **Accept-anything** — any user/database is accepted with a decoy/common password; a real server FATALs on unknown role/database (28000/3D000). Enumeration (`\l` then connecting elsewhere) exposes this.
4. **Always-succeeds DDL, no persistence** — `CREATE TABLE` then `\d` shows nothing; inserts never appear.
5. **ErrorResponse without `F/L/R`** — invisible in psql default verbosity, obvious with `\set VERBOSITY verbose`.
6. **Types/formats** — text OID 25 everywhere except the §6 table; binary result formats requested via Bind are ignored (JDBC `getObject` typing may break); RowDescription table OIDs are fake/0.
7. **Catalog emulation depth** — alias-extractor returns `''` for unmapped columns; `\d` detail queries are thin.
8. **Timing/determinism** — canned answers are uniform (only tarpit jitter varies); the same query on a fresh connection returns byte-identical rows, unlike a live DB with concurrent writers.
9. Backend pid increments arithmetically from a seed base (realistic direction, but restart-replayable).

## 11. Test plan

Raw Buffer client first (`test/postgresql.test.js`, hand-rolled frames, ephemeral port, delay injected 0):

- Framing: startup split across 3 chunks; SSL→`N`→startup; GSS→`N`→SSL→`N`→startup; Cancel→close, no bytes; garbage length / oversize frame / EOF mid-frame → close, no crash, event logged.
- Auth both branches (force `authMethod` via test seed/identity override): cleartext accept + reject; MD5: parse salt from `R5`, compute expected response in the test, accept; wrong response → `E` 28P01 FATAL + close. Assert order/content: `R0`, 13×`S` (values per §2), `K` non-zero pid/secret, `Z I`. Assert no plaintext/md5 in emitted events.
- Simple `Q`: `SELECT version()` (exact §2 string), `current_database()`, `SHOW server_version`, `SHOW bogus` → 42704, empty query → `I`, `BEGIN`→`Z T`, error in txn→`Z E`, `ROLLBACK`→`Z I`, multi-statement `SELECT 1; SELECT 2`, `SET client_encoding`→live `S`, syntax garbage → 42601.
- Extended (mimic `pg`): one write `P B D E S` → bytes `1 2 T D C Z`; `H` flush without `Z`; named-statement reuse; Describe statement → `t`+`T`; Close → `3`; Bind to missing stmt → error, batch skipped to `S`.
- Determinism: two servers, same secret → identical version/auth/salt(counter)/`version()`/rows; `X` Terminate → orderly close event.

Real clients (manual smoke, not shipped deps; skip-if-absent in CI):

- `psql` (PG 16/17 client): `sslmode=prefer` connect, `SELECT version(); SHOW server_version; \dt \l`, `BEGIN;` prompt `*`, wrong password retry, `sslmode=require` fails as documented.
- `pg` npm package (installed only in a scratch dir, never in `package.json`): `query('select version()')`, parameterised `$1`, named prepared statement — the pg wire flow must complete.
- Optional if present: `psycopg` (simple + extended), JDBC (startup `application_name`, binary-format behaviour recorded as known limitation), `nmap --script postgresql-info` as a fingerprint sanity check.
- Dev-only diff: capture a real stock PostgreSQL's startup/auth/ParameterStatus bytes and diff against ours (field-by-field checklist), without adding any runtime dependency.

## 12. Size, effort, implementation order

| Piece | LOC (approx.) |
|---|---|
| `src/net/postgresql.js` — framing/startup/auth (both methods) | 180 |
| — simple-query loop + txn/error machinery | 120 |
| — extended subset (outbox, statements/portals) | 150 |
| — classifier, GUC/catalog fakes, row generator | 200 |
| `test/postgresql.test.js` — raw client + suites above | 420 |
| registrar/app wiring, README line, dashboard counter hook | 60 |
| **Total new** | **≈ 1,130** |

Effort: 2–3 focused days (skeleton+auth+simple Q ≈ 1d; extended + psql/pg smoke ≈ 1d; catalog fakes + hardening/tests ≈ 0.5–1d). SCRAM/TLS/COPY are separate follow-ups (+150–300 LOC each).

Order: (1) server skeleton, frame parser, pre-startup loop, `X`/limits/close, session events; (2) startup parse + cleartext auth + ParameterStatus/`K`/`Z`, psql connects; (3) MD5 branch + decoy acceptance + auth-failure shape; (4) simple `Q`: empty, `version()`, `current_database/user`, `SHOW`/`SET`/`RESET`, txn status, tags, ErrorResponse; (5) extended subset with outbox-until-`Sync`, raw `pg`-flow test; (6) classifier breadth: catalog emulator for `\dt`/`\l`, DML/DDL tags, `pg_sleep`, dangerous-class errors; (7) hardening pass: split/coalesced frames, oversize, idle/session caps, redaction assertions, real-client smoke (`psql`, `pg`), README/compose verification (port already published).

## 13. Summary

Decision: implement libpq-compatible v3 framing with `N` for SSL/GSS, one secret-derived legacy cleartext-or-MD5 auth method per world, decoy/common-password acceptance, full ParameterStatus/BackendKeyData/ReadyForQuery sequence, simple queries plus a queued extended-protocol subset, and deterministic fake/catalog answers. No SCRAM, TLS, COPY, binary formats, execution, or outbound traffic in v1. Biggest risks are fingerprinting from absent SCRAM/TLS and inconsistent version/GUC/type data, JDBC/binary-format incompatibilities, and accepting arbitrary databases or always-succeeding DDL. Mitigate with one coherent world identity, strict OIDs/tags, order-preserving framing, caps, and raw/psql/pg tests before claiming phase-2 acceptance.
