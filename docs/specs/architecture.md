# Architecture audit — honeypot-machine (Trapman clone + net listeners)
Scope: add `src/net/<protocol>.js` beside HTTP maze+dashboard, evolve HP_* config/dashboard, refactor upstream "ugly" files — without breaking determinism or log integrity. Line refs verified at audit time.
Boot: `src/main.js:5-14` loadConfig+loadSecret → `startApp` → one-shot SIGINT/SIGTERM→`app.close()`. `src/app.js:21-45` builds Origins (failure non-fatal :24) → `world=makeWorld(makeSeed(secret),cfg)` (:25) → Adapt (:26) → Telemetry (:27-28, load replays log) → Capture (:30-31) → trap (:32) → Access+dashboard (:33-34) → listen trap then dash (`listen` helper :16-19, calls :35-36). Return (:45): `{access,telemetry,world,port,dashPort,close,flush}` — tests depend on this shape + `app.world.*`.

## 1. Plug points for net listeners
### 1.1 Register/start/close (`src/app.js` seams)
Insert net startup **after** trap+dash listen (:35-36); extend the same `close()` (:37-44). Register is a literal import list in app.js — no fs/auto-discovery (order/import surprises, tests must be hermetic):
```js
import { ssh } from './net/ssh.js'; import { telnet } from './net/telnet.js';
const NET = [ssh, telnet /* dns,smtp,pop3,imap,smb,mysql,pgsql,tds,redis later */];
```
Each module exports one descriptor; handle returned by `start`:
```js
export const ssh = { name:'ssh', transport:'tcp' /* tcp|udp|both */,
  port:(cfg)=>cfg.net.ports.ssh,
  async start(ctx){ /* → handle */ } };
// handle = { port /*actual bound; 0→ephemeral*/, close(), drain(), flush?() }
```
app.js loop after :36: for each `cfg.net.enabled` descriptor, `await d.start(ctx)`, collect `listeners[name]`; return additively `{…, listeners, netPorts:{ssh:22,…}}`; main.js prints one line/listener beside :7-8. TCP reuses `listen(server,port,host)` (:16-19, generalized to `net.Server`); UDP (DNS) needs a `bind` twin with same `once('error')` discipline.
Ports already wired container-side: `Dockerfile:24` EXPOSE 22/23/53/110/143/445/1433/3306/5432/6379; `compose.yml:40-51` maps host-high→container-native; sysctl `ip_unprivileged_port_start=0` (compose.yml:21-22). Bind `cfg.host` (Docker `TRAP_HOST=0.0.0.0` Dockerfile:17; local default 127.0.0.1 config.js:56) — no second host default.
Failure isolation follows existing philosophy (Origins caught app.js:24; dashboard-token failure must not kill maze, main.js:9-13): per-listener bind failure (EADDRINUSE/EACCES) logged + recorded in handle state (§3), others continue. Config-level collision with trap/dash ports is instead a startup validation error (§2).

### 1.2 Shutdown/drain semantics
Current close (app.js:37-44): `close()`+`closeAllConnections()` trap/dash → `await trap.drain()` → `trap.flush()` → await `telemetry.writing`, `capture.writing`. Trap contract: `inflight:Set<Promise>` (trap.js:251-254, added :268-271, `server.drain/flush` :285-286); in-flight requests finish delay and still emit telemetry+capture lines (test/shutdown.test.js).
Net handles implement the same contract, one honest difference: long-lived sessions need a deadline. New close order: (1) stop accepting per listener; (2) `await Promise.all([trap.drain(), …drains])` — each drain resolves when inflight empties **or** `cfg.net.drainMs` (~5000) elapses, then destroys sockets; (3) `trap.flush()`+listener `flush?.()`; (4) await telemetry/capture writing (:42-43). Hard rule: no emit after step 4, or it races log/replay invariants (§4) — emit inside `drain()`, never fire-and-forget after destroy.

### 1.3 `ctx` interface (built once in app.js after :32)
```js
ctx = { cfg, name, world,            // world.js:260-262 surface below
  sidFor(ip), clientKey, plainIp,    // trap.js:24-32, via tarpit (§1.5)
  tarpit, censor, allow(ip),         // §1.4/§1.5
  emit(ev), capture(entry),          // telemetry/capture wrappers (§1.4)
  registerInflight(p) }              // drain tracking (§1.2)
```
Modules never construct their own world/telemetry/capture.
**Secret derivation:** `src/seed.js:5-17` — `HMAC(secret, JSON.stringify([i,…key]))`, pure/stateless; new keys never shift existing derivations. Net content (banners, host keys, salts, decoy users/passwords) derives only via `world.hex/int/pick/chance` (re-exported world.js:262) with namespaced first key: `world.hex(n,'ssh','hostkey',cfg.domain)`. Never `Math.random` for content (trap.js:194: delay jitter only); `Date.now()` only for `ts`. **Sid must match HTTP:** `sid=world.hex(8,'sid',clientKey(ip))` (trap.js:127) → same source on SSH+HTTP is one telemetry session, linking free.
**World view:** reuse `cred/checkCred/isToken` (world.js:137-145, bait mint/verify in both token modes), `resolve/child/hostName/url/theme/person/system/sealId/openId/epoch/tokens`. A protocol visiting a world `label` gets telemetry depth/theme/token treatment free (§1.4).

### 1.4 Events — match `telemetry.record` shape; capture/redaction
`Telemetry.record` (telemetry.js:480-486) JSON-round-trips, applies to `Stats`, appends if within log limit. De-facto schema = `Stats.apply` (:59-119): required `sid,ip,ts`; read `method,host,path,status,bytes,auth,ua,more,issuer,reveals[],leaks[],techniques[],params,id,name,bare,cookie,stray[],cors,role,theme,fresh,blocked,page,puzzle,fp,trace,said`. Net events = compatible superset:
```js
ctx.emit({ rid, ts, sid, ip:key /*clientKey /64*/, ua:banner,
  method:'AUTH' /*CONNECT|AUTH|CMD|QUERY|DATA*/, host:label,
  path:'/ssh/auth', status:401, bytes:0, auth:false,
  proto:'ssh', user:censor.text(user).slice(0,80),
  credMark:censor.mark(pw), action:'password', result:'fail' });
```
Consumer constraints: `path` feeds ID-walk regex + `page()` (telemetry.js:138-142,229-248) — short path-like, no newlines; `host` with `-`=depth1 else 0 (:89) — real world label when visit belongs to maze, else proto name (depth0, hunt logic untouched); `status` drives 404/429 counters (:83-84) — meaningful codes, not HTTP cosplay. Trap calls `adapt.observe(ev)` (trap.js:237); **phase-1 net must not** call adapt.observe/write (app.js:29 path appends adapt decisions under same log limit, §4). Adapt/firewall for net = later tested step.
`Capture` (capture.js:25-98): no-op without dir (off by default config.js:65), daily files joined by `rid`, hard byte cap. `makeCensor(world)` (capture.js:265-309) → `{text,header,raw,body}`; marks `[hidden:<world.hex(10,'censor',v)>]` (:266), same value→same mark, own tokens preserved (:269). Hoist one censor from trap.js:55 to app.js, pass to trap+net (deterministic ⇒ sharing changes nothing). Net capture entries mirror trap.js:241-245 (`{ts,rid,sid,ip,port,conn,proto,…}`, creds only via `censor.text(…,login=true)`/`body()`). Raw passwords never in telemetry; emit only `credMark` — additive: export internal `mark` (:266). `censor.text(barePw)` alone doesn't reliably hide unlabelled values — always `mark()` explicit auth secrets.

### 1.5 Tarpit — extract, don't copy
New `src/tarpit.js` `makeTarpit({cfg,world})→{allowance(key,now),delay(label),enter(key),track(p),missed(key,like),flush(),drain(),clientKey,plainIp}`; trap imports it back (behavior-identical). Extracted logic: token bucket `bucketOf/allowance` (trap.js:68-83, cfg.rate/burst config.js:61, map cap 20000); concurrency caps global `maxActive` + per-client `max(4,maxActive/5)` (trap.js:259-271); delay `15ms+Math.random()*delayMs*pace`, pace `0.15+int(100,'speed',label)/100` compact (:193-194); storm collapse one summary/min `missed/tell/flush` (:60-67,218-222); `clientKey` IPv6-/64 + `plainIp` (:24-32). Net buckets keyed `${proto}:${key}` (SSH flood ≠ HTTP starvation) but share `cfg.allow/rate/burst/maxActive/delayMs` — one policy.

## 2. Config: HP_* without breaking TRAP_* validation
Current (config.js:20-69): `number(env,key,def,min,max,whole)` throws out-of-range; `SWITCHES` (:29) strict `1|0|false|no|off|''` else throw (:32) for five TRAP booleans; flat return (:53-69), pinned by test/config.test.js. Add **additive `net` sub-object** only:
```js
net: { enabled: parseList(env.HP_PROTOCOLS, KNOWN), // '', 'ssh,telnet,dns'
  ports: { ssh: number(env,'HP_SSH_PORT',22,0,65535,true), /* …per proto */ },
  drainMs: number(env,'HP_NET_DRAIN_MS',5000,0,60000,true),
  idleMs: number(env,'HP_NET_IDLE_MS',60000,1000,3600000,true) }
```
Rules: (a) HP validation is a separate loop — never add HP_* to `SWITCHES`/its tests; a future HP boolean copies regex+message into `HP_SWITCHES`. (b) Ports reuse `number(…,0,65535,true)`; `0`=ephemeral (tests). (c) Post-parse collision check: enabled ports pairwise distinct and ≠`cfg.port`/`dashPort` (throw naming HP key); unknown `HP_PROTOCOLS` names throw listing known ones; normalize case/space like TRAP_LANGUAGE (:50-51). (d) rate/burst/delay/allow/maxActive **reused from TRAP_*** (:60-62) — no parallel HP knobs. (e) `HP_PORT_*` (compose.yml:38-51, .env.example) are host-side publishing; process reads `HP_SSH_PORT` etc. — document both layers when listeners land. Default empty `HP_PROTOCOLS` ⇒ bare `node src/main.js` + all existing tests byte-identical.

## 3. Dashboard: smallest honest step
Today `createDashboard({access,telemetry,capture,adapt,firewall,domain,company})` (dashboard.js:11); `/api/overview` (:57 merges capture/adapt state), `/api/learned` (:58), `/api/map/:sid`, `/api/sessions/:sid` (8-hex sid :59-62). Client tiles/tables render overview via `textContent` (dashboard.client.js:30,90-97).
Minimal step, no new page/tab/session model: (1) §1.4 events already flow into sessions/recent/learned — net-only visitor appears as session; detail/map unchanged (sid/host/path shapes match). (2) Bounded aggregator `src/net/stats.js` fed by app.js `emit` wrapper (not protocols): per-proto `{connections,authAttempts,authOk,uniqSids,first,last,topUsers[],topCredMarks[],topActions[]}` capped like Stats (telemetry.js:12,19); expose `net:{since,protocols,listeners:[{name,port,up,error}]}` in overview beside capture state (dashboard.js:57) — listener health next to log/capture trouble. (3) Client: one `fill()` table — rows/proto: connections, auth ok/attempts, top user, top credMark (label honestly "password fingerprints"; marks correlate without secrets).
Caveat printed in UI: aggregator is since-boot unless replayed — Telemetry counters survive restart (telemetry.js:448-474), net counters initially don't. Ship `since:<boot ts>` honestly; follow-up = rebuild in `Stats.apply` from `ev.proto` on replay (behind test/log.test.js). Reject now: per-proto tabs, separate net session list, map-graph changes — `map()` (telemetry.js:341-404) assumes maze labels, reused per §1.4.

## 4. Refactor map ("ugly" upstream files)
Sizes: services.js 605, telemetry.js 615, estate.js 390, capture.js 309, trap.js 288. Tests boot whole app: `loadConfig({TRAP_PORT:'0',DASH_PORT:'0',TRAP_DELAY_MS:'0',TRAP_TRUST_PROXY:'1',…})`+fixed SECRET+`startApp(cfg,SECRET,{persist:false})` (test/trap.test.js, allow.test.js…), some mkdtemp+persist:true. Net tests copy recipe: `HP_<PROTO>_PORT:'0'`, read `app.netPorts`, close in `t.after`.
Cut order (each behind full suite, never two cuts/PR):
1. **tarpit** (§1.5) → `src/tarpit.js` — guard: trap, allow, shutdown, forwarded.
2. **censor split** — capture.js censor (:100-309) → `src/censor.js`; Capture+`endLine` stay; re-export for compat — guard: capture, log, trap.
3. **respond helpers** — services.js `json/text/page/link/list/num/esc` (:13-28)+`known/clue/denied` (:35-55) → `src/respond.js`; estate already destructures helpers (estate.js:16) — guard: trap crawl ("answers repeat exactly"), shop/hospital/compact.
4. **telemetry file split** — `Stats` (:33-416) → `telemetry-stats.js`, IO/replay/runs (:423-615) stays; file-only, exports unchanged — guard: log, cost, audit, callback.
5. **services/estate per-role** (estate.js net:47 idp:150 mail:262 pay:284 vpn:315 db:356) → `src/estate/<role>.js` only when net needs that content — guard: inner, layers, traversal, puzzles.
**Do NOT touch:** determinism — seed pure HMAC (seed.js:5-17); world.js "defaults must not change" (:259), ROLES/WIDE_ROLES order (:9-13), `makeLabel` checksum (:50), cred forms (:137-145), epoch dates (:148-155); new derivations use new namespaces only. Log integrity (upstream lessons in comments/tests): append-only replay (telemetry.js:420-422,448-474); *every* write path UTF-8-limit gated `fits/append` (:487-496) incl. `adapt.write` app.js:29; torn-tail `endLine` repair (capture.js:13-20; telemetry :454,508); `gaps` blocks backdated runs (:562); run counts only after durable mark — `writeRunMark/startRun` hold-queue (:533-596); `record` applies to Stats even if append fails (:480-486) — don't "fix" divergence. Censor marks/regex `/g` lastIndex state (capture.js:265-309); Stats bounds+replay-missed window (:12,19,459-478); shutdown in-flight drain (trap.js:249-254). Risks: tarpit/censor import cycles (keep leaf-ward: neither imports local modules); accidental seed-key reuse silently shifting maze answers (namespace + §6 suspect canary); long-lived sockets hanging close (deadline + shutdown-style test).

## 5. gen-world corpus (`src/content/world-corpus.json`)
Status: **absent** (no `src/content/`); tools/gen-world/README.md:41-43 — consuming it is phase-4, upstream generator authoritative, corpus inert. Dev-only: tools/ dockerignored, no runtime LLM (README:9-15,45-50). Slot-in: `makeWorld` (world.js:31) via new `src/content.js` loaded sync like dashboard assets (dashboard.js:4-9): missing→`{}` (today's behavior); present-malformed→throw at startup (fail-fast like config). Attach additively after world literal (world.js:260-262): `world.corpus=corpus`; `world.corpusPick=(list,…key)=>corpus[list]?.length?pick(corpus[list],'corpus',list,…key):undefined`. Selection is pure `seed.pick` with fresh namespace ⇒ same secret+corpus ⇒ same letter/row, and no existing derivation shifts (no sequence state, seed.js:13-14). Opt-in per callsite with hardcoded fallback: estate mail subjects/bodies (estate.js:179-188), `letter()` (:214), db rows (:368-382). Promotion to `src/content/` *is* deployment (`COPY src ./src` Dockerfile:10) — keep validator+human-review gate (README:11-15); record corpus presence/hash in capture start record (app.js:31). Never generate/fetch at runtime; no real brands/secrets (validator enforces).

## 6. CI notes
Existing `.github/workflows/tests.yml:11-27`: Node 20/22/24 matrix, `npm test`, fixed-secret suspect `TRAP_COMPACT=1 … suspect -- 6000 0123…` — determinism canary for §4/§5. Proposal: one non-matrix `docker` job — `docker build .` + build `docker/Dockerfile.dev` (openssl needed by test/puzzles.test.js) + `docker compose run --rm dev npm test` (compose.yml:55-63) + `docker compose up -d`, curl maze `127.0.0.1:8088/robots.txt` and dashboard `9091/` (200 login), per-phase banner assert via node `net` one-liner against enabled protos, `docker compose down -v`. Prod image needs caps/sysctl (compose.yml:16-24) — GH ubuntu runners allow; CI stays loopback-only (defaults). Keep matrix honest (`engines>=20` package.json vs Node24 target) until upstream drops versions.

## Summary
Add `src/net/<protocol>.js` descriptors `{name,transport,port,start(ctx)}` started from `src/app.js` after trap/dashboard listen, closed through the same drain-then-flush-then-log-wait sequence, returning listeners additively from `startApp`. `ctx` reuses the single `world` (namespaced seed derivations, shared sid/clientKey), hoisted censor for keyed-hash redaction, and an extracted `src/tarpit.js` (bucket, caps, delay, storm collapse); events match `telemetry.record` fields plus `proto/user/credMark`, raw secrets never logged. Config gains an additive validated `cfg.net` (HP_PROTOCOLS, HP_<PROTO>_PORT, drain/idle) reusing TRAP rate/allow; dashboard gains one bounded per-proto counter table fed by `emit`. Refactors cut tarpit → censor → respond helpers → telemetry file split, behind the existing suite; gen-world corpus slots into `makeWorld` as seeded `corpusPick` with upstream fallback. Top risks: (1) breaking log-integrity/run-mark invariants; (2) seed-key collisions shifting deterministic maze answers; (3) shutdown hangs/leaked events from long-lived net sockets.
