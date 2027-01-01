# Spec: Redis honeypot listener (RESP2/RESP3 + inline)

Status: design only, implementation-ready. Phase 0 (PLAN.md §4/§9): first protocol listener; validates the `src/net/<protocol>.js` shape for later ones.

## 1. Placement, wiring, config

- Module `src/net/redis.js`: `export const redisListener = { name:'redis', defaultPort: 6379, transport:'tcp', start }`; `start(ctx)` registers one `net.createServer`, returns async `close()` (PLAN.md §3 shape).
- Port: container `6379/tcp` (compose publishes host `16379` loopback via `HP_PORT_REDIS`, PLAN.md §8). **No banner ever**: Redis is silent until the client speaks; a banner byte is a tell.
- `ctx` (built in `src/app.js` beside trap/dashboard): `{ cfg, world, telemetry, capture, censor, listen }`, `censor = makeCensor(world)` (`src/capture.js:265`), `listen` = existing helper (`src/app.js:16`). `startApp` awaits redis listen after dashboard, returns `redisPort` beside `port`/`dashPort`; `close()` awaits redis close (stop accepting, destroy sessions) *before* draining `telemetry.writing`/`capture.writing` (`src/app.js:37`), mirroring `trap.drain()`.
- Session identity = maze's: `ip` = remote minus `::ffff:`, `key = clientKey(ip)` (`src/trap.js:26`), `sid = world.hex(8,'sid',key)` (`src/trap.js:127`), so HTTP-issued credentials tie to the same sid here.
- Config (`src/config.js`, `number()` pattern :20, all `HP_REDIS_*` via `.env`): `HP_REDIS_PORT` (internal listen port, default 6379, 0 = ephemeral for tests; *distinct* from compose-side `HP_PORT_REDIS`), `HP_REDIS_MAX_BULK_BYTES` (65536, 1024–1048576), `HP_REDIS_IDLE_MS` (120000), `HP_REDIS_STALL_MS` (30000). Reuse `cfg.host`, `cfg.delayMs`, `cfg.rate`/`burst`, `cfg.maxActive`, `cfg.allow`.

## 2. Safety invariants

- **Never dial out.** No `connect`/`createConnection`/`lookup`/`fetch`/DNS, no filesystem access at all (CONFIG `dir` is a fictional string, §6). Imports: `node:net` (server only), `node:crypto` (`createHash`), timers. SLAVEOF/SYNC targets are parsed and logged, never resolved or contacted (§7).
- Nothing persisted: dataset rebuilt from secret at startup (§4), writes live only in per-session overlay, discarded on close.
- Every parse path capped (§5, §8); a hostile client can waste only its own socket.

## 3. Persona and AUTH policy

One persona per deployment, computed once at `start()` from `world` seed fns (`hex/int/pick/chance/same`, `src/seed.js:5`), identical in HELLO/INFO/CONFIG/DOCS:

- `version = world.pick(['7.2.4','7.2.3','7.0.15'],'redis','version')` (all RESP3 + COMMAND DOCS capable); `gcc_version`, fictional `os` (`Linux 6.x-… x86_64`), `redis_build_id = world.hex(16,'redis','build-id')`, `process_id = 1000+world.int(60000,'redis','pid')`, `master_replid = world.hex(40,'redis','replid')` stored in one `PERSONA` object — never from the real host/process (no `process.pid`, no `os.release()`).
- **Protected mode, always** (rejected alternative: open/no-password world — it forgoes the credential intel that is this listener's point, PLAN.md §4):
  - `defaultPass = world.pick(WEAK,'redis','default-pass')`, WEAK ≈24 common weak passwords (`redis123`, `password`, `admin123`, `redis-pass`, `<company-token>123`, …). A wordlist bot hits it eventually; that hit is the designed escalation. Same secret ⇒ same password after restart.
  - One ACL user: `appUser = pick(['app','svc','worker','sync']) + int(1..3)`, `appPass = world.pick(WEAK,'redis','app-pass')` (different slot).
  - Accepted (timing-safe `world.same`, `src/seed.js:16`): `AUTH <defaultPass>`, `AUTH default <defaultPass>`, `AUTH <appUser> <appPass>`, and a world token as password for user `default`/omitted/`<appUser>` where `world.checkCred('db',pass,ts)` returns an issuer sid (`src/world.js:144`; log `issuer`). Everything else fails.
  - Failure (unknown user ≡ wrong password): `-WRONGPASS invalid username-password pair or user is disabled.`
  - Pre-auth gate: only `AUTH`, `HELLO`, `QUIT`, `RESET`, `CLIENT SETINFO|SETNAME` run; all else (incl. `PING`, `SELECT`) → `-NOAUTH Authentication required.` `HELLO … AUTH …` is atomic (failure ⇒ no protocol switch, no SETNAME). Post-auth the ACL user is unrestricted (real ACL scoping deferred, §10).
  - Every attempt emits an immediate auth event (§9) before the delayed reply.

## 4. Fake dataset and per-session overlay

Built once at `start()`, immutable, shared read-only: `Map<db, Map<key, entry>>`, entry `{type:'string'|'hash'|'list'|'set', v}` — `v` is `Buffer` / `Map<string,Buffer>` (insertion order = HGETALL order) / `Buffer[]` / `Set<string>` latin1. DB0: 48–96 keys, DB1: 8–24, DB2: 0–12 (`world.int(...,'redis','db<n>-size')`), others empty; ≈60% strings, 15% hashes, 15% lists, 10% sets. Templates (all seed-derived, slot keys `'redis','db0',i`; dates anchored to `world.epoch` via `world.date/daysAgo`, never `Date.now()`): strings — `session:{login}:{seal8}` → JSON `{uid,name,email@world.base,team}`, `cache:user:{n}`/`product:{sku}` → JSON records, `config:feature:{name}` → `"on"/"off"`, `counter:{system}:hits` → decimal, `deploy:notes` → clue text naming `world.hostName('mail')` etc.; hashes — `user:{login}` fields `name,email,team,status,created_at,last_seen`, `config:services` host-label→port map; lists — `queue:{system}:jobs`, `audit:{yyyy-mm}` JSON lines with `world.sealId` ids; sets — `roles:{team}`, `tags:product:{n}`. Card-like strings only via `world.bank(last4)` (4 digits, `src/world.js:261`); derived redis passwords never appear in the dataset. Iteration order (KEYS/SCAN/RANDOMKEY, set members) = ascending `world.hex(16,'redis-order',ctx,key)` — stable pseudo-random, not sorted (sorted is a tell). Glob for KEYS/SCAN/CONFIG: `* ? [class] [^class] \escape`, byte-wise latin1.

**Isolation decision: shared immutable base + per-session copy-on-write overlay.** Per connection: `overlay: Map<db,Map<key,entry|null>>` (null = tombstone) + `flushed` set/`flushAll`. Reads: overlay → tombstone → base (flushed DB ⇒ overlay only). Writes deep-clone the base entry into the overlay first. Writes are session-local, invisible to other connections, dropped on close/`RESET`. Deliberate fidelity loss (cross-connection checks can detect it, §10) bought with zero shared mutable state. Caps: 1000 overlay keys, 1 MiB total value bytes/session; beyond → `-OOM command not allowed when used memory > 'maxmemory'.`

## 5. RESP codec and parser

Reply nodes (plain objects, one encoder): `ok()`, `err(msg)`, `int(n)`, `bulk(Buffer|null)`, `arr(items|null)`, `map(pairs)`, `set(items)`, plus RESP3 `bool`/`double`/`push` encoder support (push unused in v1). Per connection protocol: RESP2 null bulk `$-1`, null array `*-1`, map→flat array, set→array, bool→`:1/:0`, double→bulk string; RESP3 null `_`, map `%n`, set `~n`, bool `#t/#f`, double `,<repr>`. Simple/error strings: CR/LF stripped from interpolated user data (unknown-command echo), truncated to 128 chars — always one line.

Parser (`class RespParser { push(chunk) -> {frames: Buffer[][], error?} }`), incremental state machine over a concat buffer; values never decoded to JS strings except key names (latin1):

- First byte `*`: array of bulk strings (element `$` required; `+`/`:` accepted as raw arg; `$-1` element → empty arg; nested `*` → protocol error). Header CRLF required (bare LF = error in RESP framing); payload followed by CRLF exactly.
- Any other first byte: **inline command** — line to `\n` (or `\r\n`), split by Redis `sdssplitargs`: spaces/tabs delimit; double quotes support `\xHH \n \r \t \a \b \\ \"` (unknown escape → the char itself); single quotes support `\' \\` only. Empty line ⇒ no reply, no command counted.
- Incomplete data (header/payload/CRLF split anywhere) ⇒ wait for more. **Pipelining:** drain every complete frame per chunk; dispatch through one promise chain per socket so replies stay ordered.
- Caps → `-ERR Protocol error: …` then destroy (real Redis closes): argc 1–1024, bulk len ≤ `cfg.redisMaxBulkBytes` (error on header, before buffering payload), inline line ≤64 KiB, header line ≤32 bytes, pending buffer ≤256 KiB without a complete frame. Malformed numbers, len <−1, missing CRLF, unbalanced quotes likewise. Partial frame at close: discarded, `malformed:'partial-frame'`.

HELLO: `HELLO [2|3] [AUTH user pass|AUTH pass] [SETNAME name]` (this option order; unknown → `-ERR Syntax error in HELLO option '<x>'`, bad version → `-ERR Unsupported protocol version`). Success (connection id = global counter from 1) in the *new* protocol — RESP2: `*7 [bulk "redis", bulk <version>, int <proto>, int <id>, bulk "standalone", bulk "master", arr[]]`; RESP3: `%7` map, same pairs, `modules` = empty set `~0`. `RESET` replies `+OK` RESP2-encoded, then clears protocol→2, auth, overlay, MULTI queue.

## 6. Command set (exact reply shapes)

Registry entry `{min, max (-1=∞), flags, first,last,step, group, since, summary, complexity, run}` drives arity errors (`-ERR wrong number of arguments for '<lower>' command`), COMMAND/DOCS (§6b). Lookup ASCII-case-insensitive; args are Buffers end-to-end. `OK` = simple `+OK`; `null` = null bulk (RESP2) / `_` (RESP3). RESP3 noted only where it differs.

| command | reply |
|---|---|
| `PING [msg]` / `ECHO msg` | `+PONG` / bulk msg · bulk msg |
| `AUTH` / `SELECT idx` / `QUIT` | §3 / `+OK` (non-int → `-ERR value is not an integer or out of range`; out of 0–15 → `-ERR DB index is out of range`) / `+OK` then flush+end |
| `HELLO` / `RESET` | §5 |
| `CLIENT SETINFO k v`·`SETNAME n`·`GETNAME`·`ID`·`LIST`·`INFO`·`HELP` | `+OK`·`+OK`·bulk-or-null·int id·bulk lines·bulk line·bulk help; unknown sub → `-ERR Unknown subcommand or wrong number of arguments for 'CLIENT'. Try CLIENT HELP.` LIST line: `id= addr=<ip>:<port> laddr=<local> fd= name= age= idle= flags=N db= sub=0 psub=0 ssub=0 multi=-1 watch=0 qbuf=0 … total-in= total-out= events=r cmd=<last\|get> user=<name> resp=<2\|3>` from session counters |
| `INFO [section]` | bulk string (§6a); unknown section ⇒ empty bulk |
| `CONFIG GET pat`·`SET k v`·`RESETSTAT`·`REWRITE` | §6b; SET = session override `+OK`, unknown key → `-ERR Unsupported CONFIG parameter: <k>`; REWRITE → `+OK` (no file) |
| `COMMAND [COUNT\|INFO name…\|DOCS [name…]]` | §6b |
| `TYPE k` | simple `string\|hash\|list\|set\|none` |
| `EXISTS k…` / `TOUCH k…` | int existing count (duplicates count repeatedly, as real) |
| `TTL k` / `PTTL k` | int −2 missing, −1 exists (no fake key expires; `EXPIRE` no-op, below) |
| `GET k` / `GETDEL k` / `GETEX k [EX\|PX\|…]` | bulk-or-null; GETDEL/GETEX materialise deletion in overlay; wrong type → `-WRONGTYPE Operation against a key holding the wrong kind of value` |
| `MGET k…` | array bulk/null (wrong-type ⇒ null element, as real) |
| `STRLEN k` / `GETRANGE k s e` | int / bulk (negative indices wrap+clamp; empty ⇒ empty bulk) |
| `LLEN`·`LINDEX`·`LRANGE k s e` | int · bulk-or-null · array (empty array, not null, when missing/out of range) |
| `HGET`·`HMGET`·`HGETALL`·`HKEYS`·`HVALS`·`HLEN`·`HEXISTS`·`HSTRLEN` | bulk-or-null · array-of-bulk-or-null · **flat array RESP2 / map RESP3** · arrays · ints |
| `SISMEMBER`·`SCARD`·`SMEMBERS` | int 1/0 · int · array RESP2 / **set RESP3** |
| `DBSIZE` | int effective keys in selected DB (base ± this session's overlay) |
| `KEYS pat` | array, all matches (§4 order) |
| `SCAN cursor [MATCH pat] [COUNT n] [TYPE t]` | `[bulk "<cursor>", array-of-keys]`; cursor = decimal offset into filtered §4-ordered list, `"0"` ends; bad cursor → `-ERR invalid cursor`; COUNT clamped 1–1000 (hint simplified, §10) |
| `RANDOMKEY` | bulk-or-null via `world.int` seeded by (sid, per-session counter) |

Writes (overlay §4; wrong type ⇒ WRONGTYPE above):

| command | reply |
|---|---|
| `SET k v [NX\|XX] [GET] [EX\|PX\|EXAT\|PXAT n] [KEEPTTL]` | `+OK`, or null on NX/XX precondition fail (with `GET`: old bulk-or-null); bad option → `-ERR syntax error` |
| `SETNX`·`SETEX`·`PSETEX`·`MSET`·`MSETNX` | int 1/0 · `+OK` · `+OK` · `+OK` · int 1/0 all-or-nothing |
| `SETRANGE k off v` / `APPEND k v` | int new length (zero-pad `\0`; off<0 or off+len>cap → `-ERR offset is out of range` / OOM) |
| `INCR\|INCRBY\|DECR\|DECRBY` / `INCRBYFLOAT` | int / bulk decimal RESP2, `,double` RESP3; non-integer existing → `-ERR value is not an integer or out of range` |
| `DEL`·`UNLINK k…` | int removed (effective view) |
| `HSET k f v…`·`HDEL`·`HINCRBY`·`HINCRBYFLOAT` | int new fields · int removed · int · bulk-or-double |
| `LPUSH\|RPUSH(+X)`·`LPOP\|RPOP [n]`·`LSET`·`LTRIM`·`LREM`·`LINSERT` | int len · bulk (no count) or array (count), null when empty · `+OK` (`-ERR index out of range`) · `+OK` · int · int (−1 pivot missing) |
| `SADD`·`SREM`·`SMOVE` / `SPOP [n]`·`SRANDMEMBER [n]` / `SINTER\|SUNION\|SDIFF k…` | int changed · bulk-or-null or array (seeded pick; SPOP materialises) · array RESP2, set RESP3 |
| `RENAME`·`RENAMENX`·`COPY [REPLACE]` / `MOVE k db` | `+OK`·int 1/0·int 1/0 (session-cloned; missing source `-ERR no such key`) / int 1/0 in overlay |
| `EXPIRE\|PEXPIRE\|EXPIREAT\|PEXPIREAT k t` / `PERSIST k` | int 1/0 existence only — **no timer** (tell, §10); PERSIST ⇒ 0 |
| `FLUSHDB\|FLUSHALL [ASYNC]` | `+OK`, session-scoped only |
| `MULTI`·`EXEC`·`DISCARD`·`WATCH`·`UNWATCH` | `+OK` · array of replies (inline errors, execution continues; never null — WATCH is no-op) · `+OK` · `+OK` · `+OK`; nested MULTI → `-ERR MULTI calls can not be nested`, bare EXEC → `-ERR EXEC without MULTI` |

Any other name (incl. unlisted `XADD`, `FUNCTION`, …): `-ERR unknown command '<as-sent>', with args beginning with: '<a1>' '<a2>' '<a3>'` (args clause omitted when none; token CRLF-stripped/truncated per §5). `EVAL` family: §7.

### 6a. INFO

Bulk string, `\r\n` lines, sections in order; values from `PERSONA` + live listener counters (seeded bases + monotonic in-process totals — INFO never goes backwards within a run): `# Server` — `redis_version, redis_git_sha1:00000000, redis_git_dirty:0, redis_build_id, redis_mode:standalone, os, arch_bits:64, monotonic_clock:POSIX clock_gettime, multiplexing_api:epoll, gcc_version, process_id, process_supervised:no, tcp_port:<actual listen port>, server_time_usec:<now µs>, server_time_ms:<now ms>, uptime_in_seconds:<listener age>, uptime_in_days, hz:10, configured_hz:10, lru_clock, io_threads_active:0`; `# Clients` — `connected_clients` (live), `blocked_clients` (stalled count), `tracked_clients:0, clients_in_timeout_table:0, total_connections_received, total_reads_processed, total_writes_processed`; `# Memory` — `used_memory` (≈850000 + Σkey/value bytes + overlay, computed consistently), `used_memory_human` (B/K/M/G trimmed like real), `used_memory_rss(+_human), used_memory_peak(+_human), mem_fragmentation_ratio` (derived 1.0–1.6), `mem_allocator:jemalloc-5.3.0, maxmemory:0, maxmemory_policy:noeviction`; `# Persistence` — `loading:0, async_loading:0, rdb_changes_since_last_save, rdb_bgsave_in_progress:0, rdb_last_save_time, rdb_last_bgsave_status:ok, rdb_last_bgsave_time_sec:-1, aof_enabled:0, aof_rewrite_in_progress:0, aof_last_rewrite_time_sec:-1, aof_current_size:0`; `# Stats` — `total_commands_processed, instantaneous_ops_per_sec` (small derived), `total_net_input_bytes, total_net_output_bytes, total_net_repl_input_bytes:0, total_net_repl_output_bytes:0, instantaneous_input_kbps, instantaneous_output_kbps, keyspace_hits, keyspace_misses, expired_keys:0, expired_stale_perc:0.00, evicted_keys:0, current_eviction_exceeded_time:0, total_eviction_exceeded_time:0, rejected_connections:0, sync_full:0, sync_partial_ok:0, sync_partial_err:0, pubsub_channels:0, pubsub_patterns:0, pubsubsub_channels:0, latest_fork_usec:0`; `# Replication` — `role:master, connected_slaves:0, master_failover_state:no-failover, master_replid, master_replid2:null, master_repl_offset, second_repl_offset:-1, repl_backlog_active:0, repl_backlog_size:1048576, repl_backlog_first_byte_offset:0, repl_backlog_histlen:0`; `# CPU` — `used_cpu_sys, used_cpu_sys_children:0.000000, used_cpu_user, used_cpu_user_children:0.000000` (small derived floats); `# Keyspace` — `db<n>:keys=<effective-this-session>,expires=0,avg_ttl=0` per non-empty DB; `# Modules` (empty). `INFO commandstats` appends per-command `calls/usec_per_call` for commands seen this run. Section arg (`server|clients|memory|…`) filters to that section.

### 6b. CONFIG / COMMAND / DOCS (minimal but shaped)

- CONFIG table (~25 keys, from `PERSONA`): `port` (actual), `bind` (`0.0.0.0/…` fictional, never the real bind), `protected-mode:yes`, `requirepass` (derived password; post-auth gate applies), `databases:16`, `dir` (fictional `/var/lib/redis|…`), `dbfilename:dump.rdb`, `save:"3600 1 300 100 60 10000"`, `appendonly:no`, `appendfilename:appendonly.aof`, `appenddirname:appendonlydir`, `maxmemory:0`, `maxmemory-policy:noeviction`, `timeout:0`, `tcp-keepalive:300`, `daemonize:no`, `supervised:no`, `loglevel:notice`, `hash-max-listpack-entries:512`, `hash-max-listpack-value:64`, `list-max-listpack-size:-2`, `set-max-intset-entries:512`, `zset-max-listpack-entries:128`, `cluster-enabled:no`. `CONFIG GET pat`: RESP2 flat `[k,v,…]`, **RESP3 map**; glob over names; no match ⇒ empty. `CONFIG SET` accepts table keys into the session override (incl. `dir`/`dbfilename`/`requirepass` — stored, never applied, §7); `RESETSTAT` → `+OK`.
- `COMMAND`: RESP2 array of descriptors, RESP3 **map** name→descriptor. Descriptor (7.2): `[bulk name, int arity, array-bulk flags, int first_key, int last_key, int step, array-bulk acl_categories, array-bulk tips, array subcommand-descriptors]` — arity exact argc when fixed, `-N` form when variable (**verify encoding against real 7.2 in build step 5**). Only implemented commands listed (known tell §10; COUNT = that number). `COMMAND INFO name…` ⇒ array of descriptor-or-null per name; `COMMAND COUNT` ⇒ int.
- `COMMAND DOCS [name…]`: RESP2 flat pairs / RESP3 map; per command minimal map `{summary, since, group, complexity}` from registry (parameters tree omitted v1); unknown name ⇒ absent.
- Extras: `ACL WHOAMI` → bulk user; `ACL LIST` → 1-element array `user <name> on >#<sha256hex(pass)> ~* &* +@all` (real shape); `SLOWLOG GET` → empty array, `SLOWLOG LEN` → `:0`; `MEMORY USAGE k` → int estimate (null if missing), `MEMORY STATS` → minimal map/flat pairs; `CLUSTER INFO` → bulk `cluster_state:ok … cluster_slots_assigned:0 … cluster_known_nodes:1 …` (11 standard lines, zeros); `READONLY`/`READWRITE` → `+OK`.

## 7. Dangerous and propagation-shaped commands

Checked by canonical name before the handler. **All emit a dangerous event (§9) before any reply/stall.** None touches disk, global state, other sessions, or the network.

| class | commands | behaviour |
|---|---|---|
| Stall after OK | `SLAVEOF host port`, `REPLICAOF host port`, `REPLICAOF NO ONE` | `+OK`, set `session.stalled` (§8): stop processing (later frames counted/discarded), hold socket to stall timeout. Log host (censored ≤128) + port — the target is the intel. Never dial. |
| No-reply stall | `SYNC`, `PSYNC replid offset` | log, send nothing, stall as above (no fabricated RDB stream) |
| Fake success | `SAVE` (2–4 s → `+OK`, `rdb_last_save_time`:=now) · `BGSAVE` (`+Background saving started`, same ts update) · `LASTSAVE` (int) · `CONFIG SET dir\|dbfilename\|requirepass\|…` (session-only) · `FLUSH*` (§6) · `DEBUG SLEEP sec` (clamp 0–10 s → `+OK`; other DEBUG → `-ERR DEBUG command not supported`) · `EVAL` (bulk null; script in events only as len) · `EVALSHA` (`-NOSCRIPT No matching script. Please use EVAL.`) | plausible reply, zero effect |
| Silent stream | `MONITOR` | `+OK`, then stall (further input counted/discarded) |
| Session suicide | `SHUTDOWN [NOSAVE\|SAVE\|…]` | log, no reply, destroy this socket after ~200 ms; listener/other sessions unaffected |
| Fall through | `SCRIPT …`, `FUNCTION`, everything unlisted | §6 unknown-command error (except EVALSHA above) |

## 8. Tarpit, pacing, limits

Sequential dispatch per socket (§5). Delays scaled by `cfg.delayMs`, per-sid pace like `src/trap.js:193`:

| trigger | delay |
|---|---|
| command batch (one parsed chunk, however many pipelined frames) | `5ms + random × cfg.delayMs × 0.2`, once per batch |
| AUTH failure / success | +800–2000 ms, escalating per consecutive failure (cap 5 s) / +100–400 ms |
| `INFO` / `CONFIG` / `COMMAND` / `KEYS` | +200–800 ms / +500–1500 ms (KEYS) |
| unknown command / malformed frame | +100–500 ms / ~150 ms then protocol error + close |
| dangerous classes | §7 |
| `PING`, `QUIT` | ≤20 ms |

No delay when `cfg.allow.has(ip)` (operator probes; events still emitted except bare empty connects, §9). Hard caps: idle `cfg.redisIdleMs` (no bytes ⇒ destroy), absolute session 10 min, 10 000 commands/session and 1 MiB inbound/session then close after queued reply, ≤8 concurrent sockets/IP, `cfg.maxActive` global (excess destroyed at accept), per-IP token bucket from `cfg.rate`/`burst` (exhausted ⇒ wait for refill, never answer at full speed). Stalled sessions stop the command clock, not the stall timeout (`cfg.redisStallMs`).

## 9. Events and capture

`telemetry.record(ev)` (`src/telemetry.js:480`, one JSON line each) + `capture.record(entry)` (`src/capture.js:48`, no-op unless `TRAP_CAPTURE=1`). Every event carries what `Stats.apply` needs (`src/telemetry.js:59`): `{ts, rid:randomUUID(), sid, ip, ua, method:'REDIS', path, status, bytes}`, `ua` = SETNAME/SETINFO lib value (censored ≤200) or `''`, `host:null`.

1. **Auth** (immediate, per attempt): `path:'/redis/auth'`, `kind:'auth'`, `status:200|401`, `user` (censored ≤64), `passMark`, `ok`, `issuer?`, `attempts` (this session).
2. **Dangerous** (immediate, §7): `path:'/redis/<lower-cmd>'`, `kind:'dangerous'`, `cmd`, `target:{host,port}|{param,valueMark?}`, `status:200`.
3. **Connection summary** (on close, when ≥1 byte seen): `path:'/redis'`, `kind:'conn'`, `listenerPort` (actual), `durationMs`, `bytesIn/bytesOut`, `cmds`, `commands` (top-20 counts), `keys` (≤24 unique first-seen, redacted below) + `keysTruncated`, `authAttempts/authOk/authUser`, `protoFinal:2|3`, `dbFinal`, `clientName?`, `errors:{noauth,wrongpass,unknown,arity,protocol}`, `dangerous:[…]`, `stalled?`, `malformed?`, `techniques?` (`'Redis AUTH bruteforce'` failures≥10, `'Replication attempt'`, `'KEYS enumeration'` KEYS-cmds≥3). Bare 0-byte connect-close: coalesced per IP, ≤1 event/min with `emptyConns` count — port scans log once, not per socket.
4. **Capture** (opt-in, joined by `rid`): per auth/dangerous command + at close `{ts,rid,sid,ip,port,conn:<seq>,proto:'redis',cmd,args:[≤16 redacted, each ≤512],bytesIn,ms}`; malformed heads ≤512 censored like `src/trap.js:280`.

Redaction (load-bearing):

- Password-position args (AUTH password, CONFIG SET `requirepass`) → `censorMark(v)='[hidden:'+world.hex(10,'censor',v)+']'` — exactly `makeCensor`'s mark (`src/capture.js:266`): same value ⇒ same mark across protocols; plaintext never reaches `events.jsonl` **or** capture.
- Key names, usernames, hosts: `censor.text(s).slice(0,128)` (token/card/mailbox patterns hidden, `src/capture.js:281`); control chars → `?`.
- Values: **never in `events.jsonl`** — only `{key,type,len}` aggregates. In capture only: `censor.text(valueLatin1).slice(0,512)` (script/code intel retained, secrets already marked), except password positions above.
- SLAVEOF/SYNC host+port logged plain (censored text/int): they *are* the intel.

## 10. Fingerprint giveaways (accepted; mitigations noted)

- INFO field set/order/values + `redis_version` must stay one coherent 7.2 persona (§§3, 6a); patch-level field differences remain detectable.
- `COMMAND` lists only ~45 implemented commands (real ≈240), DOCS lacks the parameters tree — biggest tell, accepted phase 0. Do **not** stub descriptors for commands that then error unknown (that inconsistency is worse); registry grows per phase.
- RESP3 shapes (HELLO map/set, HGETALL map, SMEMBERS set, CONFIG GET map, COMMAND map) must match real 7.2 — one wrong `%`/`~` is instantly fingerprinted by `redis-cli --resp3` (verify in build step 5).
- Latency profile (batched tarpit vs sub-ms real replies; AUTH failure delay).
- Session-local illusions fail cross-connection checks: writes/FLUSH/EXPIRE invisible elsewhere, TTL always −1, SHUTDOWN/SAVE leave no trace.
- SCAN cursor = plain offset (real: bucket hashes, empty batches occur); SLOWLOG always empty; MEMORY estimates approximate.
- ACL app-user unrestricted; EVAL returns null; WATCH ignored.
- Protected mode is a persona choice: scanners expecting an open instance see `NOAUTH` — plausible, most real exposed Redis now require auth.

## 11. Test plan (`test/redis.test.js`, raw `net` client)

Harness like `test/trap.test.js:29`: `loadConfig({TRAP_PORT:'0', DASH_PORT:'0', HP_REDIS_PORT:'0', TRAP_DELAY_MS:'0', TRAP_RATE:'10000', TRAP_BURST:'100000', TRAP_DATA_DIR:tmp, TRAP_CAPTURE:'1'})` via `startApp`; raw helper sends Buffers, parses RESP replies.

- **Codec/parser:** byte-exact RESP2 (PING/ECHO, GET null-vs-missing, HGETALL flat, SMEMBERS array); RESP3 (`HELLO 3` map, HGETALL `%`, SMEMBERS `~`, null `_`); split-at-every-byte framing; 3 pipelined commands in one write ⇒ 3 ordered replies; inline `PING\r\n`, quoted args (`SET "a b" 'c\'d'`), empty lines ignored; oversize/decreasing bulk headers, `*-1`/`$-2` as command ⇒ protocol error + close; partial frame + FIN ⇒ `malformed` event, no crash.
- **Commands:** pre-auth PING ⇒ NOAUTH; AUTH wrong ⇒ WRONGPASS + auth event (`passMark`, and assert plaintext password absent from events.jsonl *and* capture); AUTH right (default, app user, HTTP-issued token for sid) ⇒ OK; SELECT range errors; INFO version + `tcp_port` = actual + keyspace = DBSIZE; CONFIG GET (requirepass post-auth, pattern, unknown SET); KEYS glob `[]`/`?`; SCAN loop terminates, MATCH+TYPE, pages ∪ = KEYS set; GET/HGETALL/LRANGE/SMEMBERS happy + WRONGTYPE; SET NX/XX/GET, SETRANGE padding, INCR type errors; MULTI/EXEC ordering; overlay isolation (A SETs, B sees base, A sees own, A2 after A-close sees base); FLUSHDB session-scoped.
- **Dangerous:** SLAVEOF to a **loopback canary listener** ⇒ `+OK`, dangerous event host/port, zero canary connections/bytes (the load-bearing egress test — loopback is firewall-allowed, only code discipline protects it), then stall/timeout; SYNC ⇒ no bytes; SAVE/BGSAVE ⇒ replies, assert no new files in cwd/dataDir; SHUTDOWN kills only that socket (2nd conn PINGs).
- **Limits/events/determinism:** idle timeout destroys; max-bulk closes; summary fields after mixed session; same secret ⇒ same dataset + password + version across two `startApp` runs (INFO minus live counters); `npm test` green in dev container.

Manual smoke where `redis-cli` exists on the operator host (not in the dev image): `redis-cli -p 16379 PING` (NOAUTH), `-a <pw> INFO server`, `--resp3 HGETALL <hashkey>`, `KEYS 'cache:*'`, `SCAN 0 MATCH 'session:*' COUNT 5`, `CONFIG GET 'max*'`, `--raw CLIENT LIST`. In-container, the raw-socket test is the smoke.

## 12. Estimate and build order

| part | LOC (src) | notes |
|---|---|---|
| codec + parser (§5) | 250–350 | edge cases dominate |
| dataset + overlay (§4) | 250–350 | templates, clone-on-write |
| handlers + registry (§6) | 400–550 | incl. INFO/CONFIG/COMMAND metadata |
| server, tarpit, events (§§8–9) | 150–250 | |
| tests (§11) | 350–500 | raw-client harness included |
| **total** | **~1400–2000** | **3–5 focused days** (risk: RESP3/COMMAND shapes, §10) |

Build order: (1) wiring — config knobs, `ctx` in `app.js`, listener skeleton (accept, sid, sequential queue, PING/ECHO/QUIT), test harness on ephemeral ports; (2) codec+parser with byte-exact tests (split/pipeline/inline); (3) `PERSONA` + AUTH gate + auth events + HELLO 2/3; (4) dataset builder + effective-view reads + overlay writes + MULTI; (5) INFO/CONFIG/COMMAND/DOCS from registry — **verify descriptor arity encoding + RESP3 map shapes against real Redis 7.2 first**; (6) dangerous classes + stall + canary egress test; (7) tarpit points, caps, coalesced empty-connection events; (8) capture-redaction assertions (grep outputs for planted secrets/values); (9) full suite in container + manual smoke (§11); update `.env.example`, README port/protocol table.

## Summary

Decisions: a protected-mode Redis 7.2 persona (one seed-derived weak default
password, one ACL user, world-token passwords accepted) keeps auth attempts
as the main intel path; a shared immutable secret-derived dataset is wrapped
by a capped per-session overlay, so writes never leak between connections;
RESP2/RESP3, inline commands, pipelining, and stalls are handled by one
sequential parser/dispatcher. Risks: COMMAND/INFO completeness and exact
RESP3 shapes are fingerprintable, TTL/FLUSH/SHUTDOWN session-local illusions
fail cross-connection checks, protected mode misses unauthenticated
exploitation, and any accidental outbound call would break the core
guarantee — hence the canary egress test.
