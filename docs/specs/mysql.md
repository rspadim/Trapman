# MySQL honeypot listener — spec (TCP 3306, phase 2)

**Status:** design only, no code yet. Module `src/net/mysql.js`, contract per PLAN.md §3: `export { name:'mysql', defaultPort:3306, transport:'tcp', start(ctx) }`;
  `ctx` carries `config` (env only), secret-derived `world`/`seed`, `events.emit(...)`, capture/redaction and tarpit helpers, and the `listen` registrar. Host
  publish loopback `13306→3306` (PLAN.md §8), container port from `HP_PORT_MYSQL`.
**Deviation from PLAN.md:80:** the matrix row says handshake plugin `mysql_native_password`. This spec uses `caching_sha2_password` in HandshakeV10 (coherent with an
  `8.0.x` server-version string; native auth is disabled by default since 8.0.34 and removed in 8.4) and reaches native auth via AuthSwitchRequest (§3). Recommend
  updating the PLAN row.
Inherited principles: everything derived from the secret (same secret → same world), passive (no outbound traffic, no SQL execution, no `connect` in code), tarpit
delays, zero dependencies (Node 24 stdlib: `net`, `crypto`), telemetry with keyed-HMAC redaction.

## 1. Wire basics

- Framing: 3-byte LE payload length + 1-byte sequence id + payload. Payloads ≥ `0xFFFFFF` split into `0xFFFFFF`-byte packets plus a terminating empty packet on exact
  multiples (replies are small; implement the rule anyway).
- Sequence: HandshakeV10 is seq 0 server→client; client answer seq 1; increments within a phase, wrapping mod 256. Each client command restarts at seq 0. Mismatch →
  log `mysql.protocol`, close (real servers drop).
- Length-encoded ints/strings: <251 in 1 byte; `0xFC`+LE16, `0xFD`+LE24, `0xFE`+LE64; `0xFB` in a text row = NULL. Bounds-check every decode against the buffer; any
  malformed packet or exception → log + `socket.destroy()`, never crash the listener.

## 2. HandshakeV10 (server → client, seq 0)

Layout: protocol `0x0A` · server version NUL-terminated · thread id 4 B LE · auth-plugin-data part 1, 8 B · filler `0x00` · capability flags low 2 B LE · charset 1 B
(`0xFF` utf8mb4_0900_ai_ci) · status flags 2 B LE (`0x0002` AUTOCOMMIT) · capability flags high 2 B LE · auth-data length 1 B (`21`) · reserved 10 B zero · part 2:
12 B salt + `0x00` · plugin name NUL-terminated: `caching_sha2_password`.

- **Version fingerprint:** one value per secret, `seed.pick(['8.0.36','8.0.37','8.0.38','8.0.39','8.0.40','8.0.41','8.0.42','8.0.43'], 'mysql-version')`, reused for
  `@@version`, `VERSION()`, `SHOW VARIABLES LIKE 'version'` (§5); `@@version_comment` = `MySQL Community Server - GPL`.
- **Salt (20 B = 8+12, no `0x00`):** `Buffer.from(seed.hex(40,'mysql-salt',bootNonceHex,connSeq),'hex')`, `0x00` bytes remapped to `0x21`. `connSeq` counts from 1
  per process; `bootNonceHex` is `randomBytes(16)` in memory only, so salts don't repeat across restarts (tests inject a fixed nonce via ctx).
- **Thread id:** `1000 + seed.int(80000,'mysql-connid-base') + connSeq - 1`, 4 B LE.
- **Server capabilities** (≈ `0x003FA20D`): LONG_PASSWORD 0x1, LONG_FLAG 0x4, CONNECT_WITH_DB 0x8, PROTOCOL_41 0x200, TRANSACTIONS 0x2000, SECURE_CONNECTION 0x8000,
  MULTI_STATEMENTS 0x10000, MULTI_RESULTS 0x20000, PS_MULTI_RESULTS 0x40000, PLUGIN_AUTH 0x80000, CONNECT_ATTRS 0x100000, PLUGIN_AUTH_LENENC_CLIENT_DATA 0x200000.
  Deliberately off: SSL (no TLS v1, §8), COMPRESS, DEPRECATE_EOF, OPTIONAL_RESULTSET_METADATA, SESSION_TRACK — result sets always end in EOF packets, OK packets
  carry no session state (fingerprint, §8).
- Sent immediately on connect, optionally after a short tarpit delay.

## 3. Auth: HandshakeResponse41 parse + verification

Parse (require PROTOCOL_41, else close): client flags 4 B LE · max packet 4 B (accepted; session caps rule) · charset 1 B (stored, ignored — we always speak utf8mb4)
· reserved 23 B · username NUL-terminated (cap 128 chars) · auth-response (lenenc if PLUGIN_AUTH_LENENC_CLIENT_DATA, else 1-byte-length) · if CONNECT_WITH_DB:
database NUL-terminated · if PLUGIN_AUTH: plugin name NUL-terminated · if CONNECT_ATTRS: lenenc total + lenenc key/value pairs (capture `_client_name`,
`program_name`, `_os`, `_platform` — good intel).

Verification is against the world decoy password per user (§6), never a stored real hash. Dispatch on response length + account plugin:

- **`mysql_native_password`** (20 B or 0 B): expected = `SHA1(pw) XOR SHA1(salt20 ‖ SHA1(SHA1(pw)))`; `timingSafeEqual` after length check. Empty response ⇔ empty
  password.
- **`caching_sha2_password`** (32 B or 0 B): `s1=SHA256(pw)`, `s2=SHA256(s1)`, scramble = `s1 XOR SHA256(s2 ‖ salt20)`; same comparison.
- **AuthSwitchRequest:** if the account's world plugin is native (§6) but the client sent a 32 B caching scramble, reply `0xFE ‖ 'mysql_native_password' ‖ 0x00 ‖
  salt20 ‖ 0x00`, then parse the next packet as a bare native auth-response. If the client already sent 20 B (or named native in its response), skip the switch.
- **Caching fast path (v1):** match → AuthMoreData `0x01 0x03`, then OK. Mismatch/unknown → still `0x01 0x03`, then ERR 1045 + close. Wire-compatible with real
  `mysql` CLI and mysql2, but `0x03`+ERR never happens on a real server (mismatch → full auth `0x01 0x04` + RSA key exchange) — giveaway §8; full-auth RSA is the v2
  upgrade (boot keypair via `crypto.generateKeyPairSync`, public-key packet `0x01‖PEM`, decrypt + XOR salt).
- Unknown users: run one dummy scramble computation (timing shape), always deny.
- Order after good credentials: unknown requested db → ERR 1049 (not OK); else OK + session db set. Any auth ERR closes the connection.
- **Capture:** username, plugin actually used, auth-response length, switch used, requested db, client attrs. Raw auth-response → full-capture store only;
  `events.jsonl` gets a keyed-HMAC mark (same mark ⇒ same offered credential, reuse stays visible). Event `mysql.auth` result ∈
  `ok|denied|unknown-user|empty-password`.

## 4. OK / ERR packets and error plausibility

- **OK:** `0x00` ‖ affected-rows lenenc ‖ last-insert-id lenenc ‖ status LE16 (AUTOCOMMIT 0x0002, IN_TRANS 0x0001 in tx, MORE_RESULTS 0x0008) ‖ warnings LE16 `0`. No
  session-track payload (never negotiated).
- **ERR:** `0xFF` ‖ code LE16 ‖ `#` ‖ sqlstate(5) ‖ message. Messages copied verbatim from MySQL 8.0; codes used: 1045 `28000` access denied (attempted user@peer-IP,
  `using password: YES|NO` by response length) · 1049 `HY000` unknown database · 1064 `42000` syntax error (`near '<~20 chars>' at line 1`) · 1054 `42S22` unknown
  column · 1146 `42S02` table doesn't exist (`db.table`, session db) · 1051 `42S02` unknown table (DROP) · 1050 `42S01` table exists · 1007 `HY000` database exists ·
  1040 `08004` too many connections (global cap) · 1227 `42000` needs SUPER (SHUTDOWN/GRANT) · 1235 `HY000` not supported yet (COM_FIELD_LIST, COM_STMT_FETCH) · 1243
  `HY000` unknown prepared statement handler · 1290 `HY000` secure-file-priv (LOAD DATA / INTO OUTFILE). Anything else → 1064 or close; never invent codes/messages.

## 5. Commands and fake answers

Dispatch on first byte: `0x01` COM_QUIT → close, no reply · `0x02` COM_INIT_DB (NUL-terminated db: known → OK + set session db, unknown → 1049) · `0x03` COM_QUERY →
below · `0x04` COM_FIELD_LIST → ERR 1235 (drivers don't use it; log payload) · `0x0E` COM_PING → OK · prepared family §5.1 · other → log + ERR 1235, session stays
open · zero-length payload → close + log.

### 5.1 Prepared statements — decision: support minimally (binary protocol)

Rationale: mysql2 `execute()` / ORM-style clients are the most likely modern path after `query()`; erroring on Prepare instantly exposes the fake and loses the
session, while the SQL text (the intel) sits in the Prepare packet either way. Only §5 templates must round-trip; complex SQL still gets a plausible PrepareOK and an
empty OK on EXECUTE.

- **COM_STMT_PREPARE 0x16:** capture+store SQL. Count `?` outside quotes/comments → num-params. Known SELECT template → num-columns from the same classifier as
  COM_QUERY, else 0. Reply PrepareOK `0x00` ‖ stmt-id LE32 (counter from 1) ‖ num-columns LE16 ‖ num-params LE16 ‖ `0x00` ‖ warnings LE16; then param definitions
  (name `?`, VAR_STRING) + EOF if params>0, column definitions + EOF if columns>0 (EOF because DEPRECATE_EOF is off).
- **COM_STMT_EXECUTE 0x17:** stmt-id ‖ flags ‖ iteration-count; if params>0: null-bitmap, bound-flag, types (2 B each) when bound, values. Decode best-effort for
  logging only (lenenc strings; fixed LE for TINY/SHORT/LONG/LONGLONG/DOUBLE; bail to capped raw hex on DATE/TIME — decode failure must never fail the reply).
  Unknown id → ERR 1243. Answer via stored SQL + §5 classifier, rows as **binary rows**. Cursor flag ignored (all rows upfront). P1 option: decoded param feeds a
  `WHERE col = ?` filter.
- **SEND_LONG_DATA 0x18:** append per-(stmt,param), capped; no reply. **CLOSE 0x19:** free, no reply. **RESET 0x1A:** OK. **FETCH 0x1C:** ERR 1235.

### 5.2 COM_QUERY classifier and templates

Nothing is executed; answers come from the deterministic world (§6). Normalize: trim, strip one trailing `;`, collapse whitespace; match keywords case-insensitively,
preserve literal case. Multi-statement only if client set MULTI_STATEMENTS: split naïvely respecting `'..' "…" \`..\`` (backslash escapes on), `--` comments, `/*
*/`; cap 16; MORE_RESULTS on all but the last reply. Without the flag, whole payload = one statement, logged whole.

- **Encoding (text):** column-count lenenc ‖ column definitions ‖ EOF ‖ text rows (lenenc string, `0xFB`=NULL) ‖ EOF. Column definition: lenenc `def`, schema
  (session db or `''`), table/org_table (real table or `''`), name/org_name, fixed-len `0x0C`, charset LE16 (`0xFF`, 63 binary), column-length LE32 (derived display
  width), type 1 B (VAR_STRING 253, LONGLONG 8, LONG 3, SHORT 2, TINY 1, DOUBLE 5), flags LE16 (UNSIGNED 32, BINARY 128, NOT_NULL 1, PK 2), decimals, filler 2 B.
  **EOF packet:** `0xFE` ‖ warnings `0` ‖ status LE16. **Binary rows** (§5.1): `0x00` ‖ null-bitmap `((n+9)/8)`, offset 2 ‖ values fixed/lenenc per column type.
  Template column types must match real MySQL (`COUNT(*)` LONGLONG, `@@version`/`@@autocommit` VAR_STRING).
- **Vars/functions:** empty → OK · `SELECT @@version|VERSION()` → handshake string (column name as written) · `@@version_comment` → GPL string · `@@hostname` → world
  hostname · `@@port` → `'3306'` · `@@character_set_{database,server}` → `'utf8mb4'` · `@@collation_*` → `'utf8mb4_0900_ai_ci'` · `@@autocommit` → session (`'1'`
  default) · `@@sql_mode` → session override or stock 8.0 default · `DATABASE()` → session db or NULL · `USER()/CURRENT_USER()` → `'<user>@<peerIP>'` ·
  `NOW()/CURDATE()/CURRENT_TIMESTAMP` → world-epoch timestamp (never wall clock) · numeric/string literals and trivial arithmetic (`SELECT 1+1`) → literal result,
  column name = expression text · `SLEEP(n)`/`BENCHMARK` → tarpit-sleep `min(n,cap)` (~5 s) then `'0'`.
- **SHOW:** `DATABASES` → `information_schema`, world dbs, `mysql`, `performance_schema`, `sys` · `TABLES [FROM db] [LIKE p]` → world tables (unknown db → 1049) ·
  `COLUMNS FROM t|DESCRIBE|DESC t` → `Field,Type,Null,Key,Default,Extra` (unknown → 1146) · `VARIABLES [LIKE p]` → ~15 derived rows (version, hostname, port,
  max_connections e.g. `151`, charsets, sql_mode, autocommit `ON`, tx_isolation) · `STATUS [LIKE p]` → derived (Uptime seed-int, Threads_connected, Questions,
  Slow_queries `0`) · `GRANTS [FOR 'u'@'h']` → root: `GRANT ALL PRIVILEGES ON *.* ... WITH GRANT OPTION`; app: `SELECT, INSERT, UPDATE, DELETE ON \`<db>\`.*` ·
  `CREATE TABLE t` → `Table`/`Create Table` DDL from schema (`ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`). `LIKE` uses a real matcher (`% _ \`), shared by all SHOW…LIKE.
- **Table selects:** `SELECT ... FROM <world table> [WHERE col = '<lit>'] [LIMIT n|off,cnt]` → schema columns (`*` or listed), world rows, string-equality filter
  only; `COUNT(*)` → LONGLONG count; unknown table → 1146, unknown select-list column → 1054; `ORDER BY` accepted and ignored.
- **Writes/admin:** `INSERT` → OK affected 1, last-id `seed.int(100000,'mysql-ins',normalizedSql)` (same SQL ⇒ same id) · `UPDATE`/`DELETE` → OK affected derived
  0..rowcount · unknown table in writes → 1146 · `CREATE TABLE` → OK/1050 · `CREATE DATABASE` → OK/1007 · `DROP TABLE` → OK/1051 · `TRUNCATE` → OK 0/1146 · `USE db`
  → OK/1049 · `SET @@autocommit|sql_mode|NAMES...` → OK + remember for `@@` readback (other SET → OK) · `BEGIN|START TRANSACTION` → OK + IN_TRANS until
  `COMMIT|ROLLBACK` · `FLUSH PRIVILEGES` → OK · `SHUTDOWN`/`GRANT` → 1227 · `LOAD DATA`/`INTO OUTFILE|DUMPFILE` → 1290 · anything else → 1064 (§4 shape). Log
  `mysql.query` (user, db, capped normalized SQL, template id or `other`, rows returned) before replying.

## 6. Deterministic world surface required

`world.js` has no MySQL view today; §6 is a requirement on the world extension added with the implementation (this spec changes no other file):

- `world.mysqlVersion()` → §2 pick. `world.mysqlAccounts()` → per-login `{login, plugin, password, grants}`: `root` (grants `*.*`) + ~3 app accounts from
  `world.person()`/system names, weak-pool passwords shared with other protocols (honeytoken chaining, PLAN.md §6); plugin via
  `seed.chance(0.7,'mysql-plugin',login)`.
- `world.mysqlDatabases()` → 2–4 seed-derived app dbs (system set added by the listener for SHOW DATABASES).
- `world.mysqlTables(db)` → 2–4 tables/db from pools (`users, orders, products, sessions, audit_log, config, invoices, events, …`); `world.mysqlSchema(db,table)` →
  ordered `{name,type,nullable,key,default,extra}` (e.g. `id BIGINT UNSIGNED PK AI, username VARCHAR(255), email VARCHAR(255), created_at DATETIME, …`). Unknown
  db/table → empty (listener ERRs).
- `world.mysqlRows(db,table)` → 3–8 rows per (db,table,column,rowIdx) from seed picks (`person()` names/emails, `world.date()`, `seed.int`) — same secret ⇒ same rows
  every connection/restart.

## 7. Telemetry, limits, tarpit

Events: `mysql.connect` (peer, connId, version sent, plugin), `mysql.auth` (§3), `mysql.query` (§5.2), `mysql.command` (ping/init_db/quit/field_list/stmt_*; prepared
SQL logged at prepare time), `mysql.protocol` (bad seq/oversize/malformed → close). Limits via ctx (PLAN.md §7): 64 KB max accumulated inbound buffer/session (exceed
→ close; also caps SEND_LONG_DATA), ~500 queries/session, idle timeout, global conn cap → ERR 1040 for the excess. Tarpit: bounded random delay before the auth
result (~0.5–1.5 s staged after `0x01 0x03` where sent), small per-reply jitter; `SLEEP()` is the only attacker-controlled delay and is capped (§5.2).

## 8. Fingerprinting giveaways (accepted v1 → v2)

No TLS (stock 8.0 advertises SSL; `--ssl-mode=REQUIRED` fails client-side; v2 cert story is itself a giveaway risk), no
DEPRECATE_EOF/SESSION_TRACK/OPTIONAL_RESULTSET_METADATA, caching `0x03`+ERR on bad passwords + fast-path on first-ever login (§3), native-plugin accounts under an
`8.0.x` banner, perfectly static data (same rows/Uptime/last-ids per session — inherent to determinism), minimal binary-protocol types/params in prepared rows,
ignored `ORDER BY`, instant classification of exotic SQL (hence §4 verbatim strings). Container TCP/IP fingerprinting is out of scope (PLAN.md §8).

## 9. Node Buffer notes

`net.createServer` (TCP only). Per socket: `chunks[]` + byte total, `Buffer.concat` on drain (64 KB cap), parse loop ≥4 B header → LE24 length → full payload slice;
validate seq per state machine. Writers: `Buffer[]` parts via `lenencInt/lenencStr/u16le/u32le` helpers, one concat per packet, `0xFFFFFF` split if needed, seq bump
per packet; column-definition builder shared by text result sets, param defs, binary rows. Auth: `createHash('sha1'|'sha256')`, `timingSafeEqual` on equal lengths
only, one dummy hash for unknown users; never log raw scrambles outside capture. `await sleep()` between staged packets; destroy on timeout/error; try/catch around
per-packet dispatch; precompile classifier regexes; normalize SQL once, reuse for log + match + seed keys.

## 10. Test plan

In-repo (`node --test test/net/mysql.test.js`, fixed test secret + injected salt nonce) with a hand-written raw Buffer client asserting exact bytes/events:

1. **Handshake:** seq 0, version == world pick, 20 B salt without `0x00`, §2 cap bits set/unset, plugin name, thread id.
2. **Auth:** caching ok (crafted scramble of decoy → `0x01 0x03` + OK bytes), caching denied (ERR 1045 `28000` `using password: YES`, then close), native direct ok,
AuthSwitch flow (`0xFE` packet, same salt → native scramble → OK), unknown user denied, empty-password variants, good-creds + unknown db → 1049. Assert `mysql.auth`
fields; assert events never contain the raw scramble.
3. **Commands:** PING→OK; INIT_DB known/unknown; QUIT→close, no reply; wrong seq → close + `mysql.protocol`; zero-length command → close.
4. **COM_QUERY:** `@@version`/`VERSION()` row == handshake string; `SELECT 1`; `SHOW DATABASES` (world+system); `SHOW TABLES` after USE; `SELECT * … LIMIT 2` (count
+ column defs); `WHERE col='x'`; unknown table → 1146, column → 1054 (bytes+sqlstate); two identical INSERTs → same last-id; garbage → 1064; multi-statement (flag
set) → two result sets, first EOF MORE_RESULTS.
5. **Prepared:** PREPARE known SELECT with `?` → PrepareOK counts + param defs; EXECUTE → binary rows (`0x00` header, bitmap length, lenenc value); unknown id →
1243; CLOSE no reply; FETCH → 1235; `mysql.command` captured the SQL.
6. **Determinism/limits:** same secret ⇒ same version/rows across a simulated restart (new instance, fixed nonce); oversize header → close.

Real-client smoke (manual checklist, not CI — repo stays zero-dep): `mysql -h127.0.0.1 -P13306 -u<decoy> -p<decoypw> -e "SELECT VERSION(); SHOW DATABASES; USE <db>;
SHOW TABLES; SELECT * FROM <t> LIMIT 2;"` succeeds; wrong pw → `ERROR 1045 (28000)`; `mysqladmin ping` answers; optional `mysqldump` stretch (exercises SHOW
CREATE/COLUMNS). **mysql2-style:** dev-only `tools/smoke-mysql2.mjs` (excluded from image + default tests; `npm i --no-save mysql2` in dev container only) covering
`query()` (text decode incl. EOF) and `execute()` (prepare + binary rows) + wrong-password. The §11 raw client mimics mysql2's wire expectations so CI covers the
protocol without the dependency; the script proves a real driver agrees.

## 11. Size, effort, build order

Estimate: codec+lenenc ~70 LOC; handshake+auth ~180; result-set/binary builders ~150; classifier+templates ~250 (largest, most giveaway-sensitive); dispatch+prepared
~170; session/wiring ~80 → **~850–950 LOC** `src/net/mysql.js`, + ~120 LOC world extension (§6), + ~350 LOC tests. Effort **2–4 dev-days** incl. real-client interop
debugging; v2 (RSA full-auth, TLS, DEPRECATE_EOF) +2–3 days. Order, each step behind §10 tests for that step: (1) skeleton + codec + HandshakeV10; (2)
HandshakeResponse41, caching/native verify, AuthSwitch, OK/ERR; (3) PING/INIT_DB/QUIT + seq discipline; (4) result-set builders + core templates (`@@`/VERSION, SHOW
DATABASES/TABLES, SELECT literal/table) + §4 fidelity; (5) remaining templates + multi-statement; (6) prepared + binary rows; (7) limits/tarpit polish, §8 re-check,
real-client smoke, README + PLAN row fix.
