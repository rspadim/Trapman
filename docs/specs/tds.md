# Spec: SQL Server (TDS) listener — port 1433 (phase 3)
Module `src/net/tds.js`, export `{ name:'tds', defaultPort:1433, transport:'tcp', start(ctx) }` per PLAN.md
§3-4. Env `HP_PORT_TDS` (container 1433; host loopback 11433). Reference: MS-TDS. Passive/deterministic: no SQL
execution, no outbound traffic, identity derived from `seed` at boot. Non-goals v1: TLS (§2), SSPI/NTLM
challenge, FedAuth, DTC, bulk load, MARS, SQL Browser/UDP 1434, schema-realistic sets beyond §6.

## 1. Packet framing
8-byte header + payload: `Type(1) Status(1) Length(BE16 incl. header) SPID(BE16) PacketID(1) Window(1=0)`. Only
header + PreLogin fields are BE; payload fields are LE. Status: `0x01 EOM` (last packet of message), `0x02
IGNORE`, `0x08 RESETCONNECTION`, `0x10 RESETCONNECTIONSKIPTRAN`. Message = packets until EOM; token streams may
span packets (build whole token stream, then frame). PacketID starts 1/message, wraps 255→1. SPID=0 in
pre-login/login-request; assigned `51+counter` from login response on. Types: `0x01 SQLBatch C→S`, `0x03 RPC
C→S`, `0x04 TabularResult S→C` (also PreLogin *response*), `0x06 Attention C→S`, `0x07 BulkLoad / 0x0E
TransactionMgr / 0x11 SSPI / FedAuth C→S` (log+close, §8), `0x10 Login7 C→S` (§3), `0x12 PreLogin C→S`
(§2; v2 also wraps TLS). First bytes `0x16 0x03` (raw TLS ClientHello, TDS 8.0/Strict): log `tds_tls_first`,
tarpit, close. Unknown type: log + close.

## 2. PreLogin and encryption decision
```text
PRELOGIN_OPTION = TOKEN(1) OFFSET(BE16) LENGTH(BE16), data at OFFSET (from payload start), terminated 0xFF
0x00 VERSION 6B: major, minor, build BE16, subbuild BE16  (MUST be first)
0x01 ENCRYPTION 1B | 0x02 INSTOPT NUL-terminated instance (empty=default) | 0x03 THREADID 4B
0x04 MARS 1B | 0x05 TRACEID 36B (conn/activity GUIDs+seq) | 0x06 FEDAUTHREQUIRED 1B | 0x07 NONCEOPT 32B
```
Capture verbatim: version, encryption, instance, mars, fedauthrequired — alone fingerprints nmap/sqlmap.
**Decision v1: always reply `ENCRYPTION=0x02 ENCRYPT_NOT_SUP`** (single 0x04 packet; options VERSION,
ENCRYPTION, INSTOPT=`0x00` valid-default, THREADID len 0, MARS=`0x00`, `0xFF`). Values: `OFF=0x00 ON=0x01
NOT_SUP=0x02 REQ=0x03`. Per MS-TDS negotiation table, `NOT_SUP`/`OFF` clients then proceed plain — nmap,
sqlmap, FreeTDS (pymssql/isql `encryption=off`), impacket — and Login7 stays readable (only nibble-swap).
`ON`/`REQ` clients (Encrypt=Yes/Strict, ODBC 18 defaults, .NET `Encrypt=true`) terminate here: log, lose
credential. Fake cert does not fix them (untrusted self-signed chain fails validation anyway) → deferred. **V2
optional:** reply `ON` only to `ON/REQ`, TLS *inside* TDS framing (handshake records as 0x12 payloads, then raw
TLS records carrying TDS packets; whole-session only, never legacy login-packet-only). Node stdlib cannot mint
X.509 → ship documented throwaway PEM pair; only validation-off clients complete. Raw-TLS-first socket (above)
can go straight to `TLSSocket`.

## 3. Login7 (0x10)
Fixed part 94B (36B header + 58B OffsetLength table) + variable data; all LE; variable offsets relative to
Login7 start, `cch`=UTF-16 code units (bytes=`2*cch`).
| Off | Field | Capture/use |
|---|---|---|
| 0 | Length DWORD (total; cap msg 64KB) | validate |
| 4 | TDSVersion DWORD (`0x74000004`=7.4, `0x72090002`=7.2, …) | yes |
| 8 | PacketSize DWORD (requested, default 4096) | yes → §4 |
| 12/16/20 | ClientProgVer / ClientPID / ConnectionID DWORDs | yes (progver = interface-lib version) |
| 24/25/26/27 | OptionFlags1/2, TypeFlags, OptionFlags3 | raw bytes; Flags2 `0x80`=integrated, `0x02`=ODBC |
| 28/32 | ClientTimeZone LONG / ClientLCID DWORD | raw |
| 36…71 | OL pairs `(ib,cch)`×9 USHORTs | HostName, UserName, Password, **AppName**, ServerName, Unused/Extension, **CltIntName** (client interface name, e.g. ODBC/.NET SqlClient), Language, Database |
| 72 | ClientID 6B (client MAC) | yes |
| 78/82/86 | ib/cbSSPI, ib/cchAtchDBFile, ib/cchChangePassword | SSPI if Flags2&0x80; change-pw length only |
| 90 | cbSSPILong DWORD (SSPI len if cb==0xFFFF) | yes |
| 94… | Data: UCS-2LE strings in OL order, then SSPI blob | trust offsets, never hardcode data start (`ibHostName` points there) |
Validate every `(ib,cch)` in-bounds else `malformed_login`+close. Trailing FeatureExt (TDS 7.4: id byte + DWORD
len + data, `0xFF` end): log feature ids only (1 SessionRecovery, 2 FedAuth, 4 ColumnEncryption, …). Domain:
SQL auth has no domain field — parse `DOMAIN\user` / `user@domain` from raw username for the event, keep raw
too. Password decode per byte: `plain = swapNibbles(byte ^ 0xA5)` (encode was swap-then-XOR); only
Password/ChangePassword fields obfuscated, rest plain UCS-2LE.

### Auth policy (deterministic, PLAN §6)
Empty user/password → deny. Integrated/SSPI (Flags2&0x80 or SSPI>0) → log SSPI len+signature mark, deny v1
(no NTLM exchange; smoke tests use `-U/-P`). SQL auth → accept, except seed deny set
`seed.chance(0.25,'tds-deny',user.toLowerCase(),passwordMark)` → deny; world decoy creds
(`world.cred/checkCred`) always accept. Most probes/sqlcmd pass; brute-forcers get ~25% failures and keep
guessing — all captured.

## 4. Login response (0x04, one message)
**Accept:** tarpit jitter, then tokens: (1) **LOGINACK `0xAD`**: Length USHORT LE, Interface BYTE=`1`
(SQL_TSQL), TDSVersion **BE32** `min(client,0x74000004)` (BE here vs LE in Login7 — lock with sqlcmd fixture
§10), ProgName B_VARCHAR `"Microsoft SQL Server"`, ProgVersion 4B major/minor/buildHi/buildLo. (2) **ENVCHANGE
`0xE3`** (Length USHORT LE, Type BYTE, **NewValue then OldValue**): `1 Database` B_VARCHAR new=sessionDb old=``;
`2 Language` new=requested||`us_english` old=``; `4 PacketSize` B_VARCHAR
new=`String(effective=clamp(req||4096,512,32768))` old=`String(req||512)` (effective applies from next message);
`7 SqlCollation` B_VARBYTE new=5B (§5) old=empty. (3) **DONE `0xFD`**: token + Status USHORT LE `0x0000` FINAL
+ CurCmd USHORT `0` + DoneRowCount UINT64 `0` (12B). SessionDb = requested DB if known (§6 list) else default
world DB (accept silently; `DB_NAME()` reveals it — fingerprint §9).
**Deny:** tarpit delay, **ERROR `0xAA`** (Length USHORT LE; Number INT32 LE=`18456`; State=1; Class=14; MsgText
US_VARCHAR `Login failed for user '<user>'. (ClientConnectionId: <guid>)` — guid seed+counter, emulates
SQL≥2016; ServerName B_VARCHAR short-host; ProcName B_VARCHAR ``; LineNumber INT32=`1`), DONE Status=`0x0002`
ERROR, close.

## 5. Token writers + minimal types
Helpers (Buffer concat): `bVarchar` (1B char-count+UCS-2LE), `usVarchar` (2B LE char-count+UCS-2LE), `bVarbyte`
(1B byte-count+bytes), `errorToken(0xAA ERROR|0xAB INFO,…)`, `envChange`, `doneToken(0xFD DONE|0xFE
DONEPROC|0xFF DONEINPROC, status, curCmd, rowCount)` (bits MORE=1 ERROR=2 COUNT=0x10 ATTN=0x20 SRVERROR=0x100;
rowCount UINT64 LE, −1=`FF…FF`), `returnStatus(0x79+INT32 LE)`. **COLMETADATA `0x81`**: Count USHORT LE
(`0xFFFF`=no metadata/empty set); per col UserType DWORD LE=0, Flags USHORT LE (`0x0001` nullable — all v1
cols), TYPE_INFO, ColName B_VARCHAR; never TEXT/NTEXT/IMAGE (no TableName). **ROW `0xD1`** only (no NBCROW v1),
cells per TYPE_INFO. TYPE_INFO emitted: `0x38 INT4` (no extra; cell INT32 LE) · `0x26 INTN` (+1B size=4; cell
1B len+INT32 LE) · `0xE7 NVARCHAR` (+USHORT LE max-bytes +5B collation; cell USHORT LE byte-len+UCS-2LE,
`0xFFFF`=NULL, unused v1) · `0xA7 VARCHAR(max)` same shape/1B encoding (ASCII only if needed) · `0x6A
DECIMALN` (+17,precision,scale) deferred. Collation 5B for `SQL_Latin1_General_CP1_CI_AS`: `09 04 00 00 50`
(LCID `0x0409` LE + sort-id `0x50`); fixture-verify.

## 6. SQLBatch answers (0x01) — never executed; identity tuple
Payload = ALL_HEADERS (TotalLength USHORT LE incl. itself; skip if sane else whole payload is text) + UCS-2LE.
Log text first (§8). Normalize (trim/collapse/lower) for matching; single-statement v1, multi-statement →
first match or generic DONE. **Identity:** one seed-picked tuple at `start()` used by PreLogin (§2), LOGINACK
progver, @@VERSION — default SQL 2019 RTM: prelogin `15.0.2000`, `@@VERSION` row1 `Microsoft SQL Server 2019
(RTM) - 15.0.2000.5 (X64)` (+date/copyright/edition rows = 5 rows, col name ``). Short host (`@@SERVERNAME`,
error ServerName) = domain-stripped upper-case `world.hostName('db')`. DB list = `master,tempdb,model,msdb` + 3
seed-picked names (module pool; one = default DB).
| Pattern | Answer |
|---|---|
| `select @@version…` | NVARCHAR col ``, 5 version rows, DONE FINAL |
| `select @@servername` / `suser_sname()/current_user/system_user/user_name()` / `db_name()` | NVARCHAR ``, 1 row (short host / login user / session DB) |
| `select @@spid` / `select <int>` | INT4 col ``, 1 row (SPID / literal) |
| `select name from sys.databases|sys.sysdatabases|master..sysdatabases` | NVARCHAR `name`, DB-list rows |
| `use <known>` | ENVCHANGE Database + DONE COUNT −1; set session DB |
| `use <unknown>` | ERROR 911 `Database '<db>' does not exist…` (class 11 state 1) + DONE ERROR |
| `set …` only | DONE COUNT −1 |
| INSERT/UPDATE/DELETE | DONE COUNT 1 (never executed) |
| anything else incl. unknown SELECT…FROM | COLMETADATA `0xFFFF` + DONE FINAL 0 |
Post-result DONE: FINAL/0/count0 (not COUNT) so sqlcmd prints cleanly; COUNT−1 only SET/USE (sqlcmd `(-1 rows
affected)` — accepted fingerprint §9). Errors use §4 ERROR shape with real numbers (911; 18456 login-only).

## 7. RPC (0x03) — lite
ALL_HEADERS + ProcID USHORT LE (`0xFFFF`→name: 1B char-count+UCS-2LE follows; else numeric, log only) +
OptionFlags USHORT LE (NoMetaData=`0x02` — still send full metadata) + params: NameLen BYTE (+UCS-2LE name if
>0), Status BYTE, UserType DWORD, TYPE_INFO, value per type (parse only NVARCHAR/VARCHAR/INTN/INT4/CHAR/BITN;
stop at first unparseable, log so-far; values truncated). `sp_executesql`: `@stmt` → §6 rules; completion
DONEINPROC(single acceptable)+RETURNSTATUS(0)+**DONEPROC `0xFE`** FINAL; log @stmt as real query.
`sp_prepexec/sp_prepare`: log @stmt, answer as sp_executesql (handle semantics faked, session survives).
`sp_databases/sp_tables/sp_columns…`: COLMETADATA `0xFFFF`+RETURNSTATUS(0)+DONEPROC. Else:
RETURNSTATUS(0)+DONEPROC FINAL 0. Log proc+params always.

## 8. Lifecycle, events, redaction
Attention `0x06`: log, reply DONE ATTN(`0x20`). BulkLoad/TransactionMgr/SSPI-continuation/FedAuth: log type+len,
tarpit, close (no state). `RESETCONNECTION` bit: log, answer normally. Serial per-socket promise queue (no
interleaved replies; MARS=0 anyway); idle 60s, first-packet 15s, msg cap 64KB, session ≤5min/200 msgs;
malformed/EOF → destroy socket only. Events via `ctx.events.emit`:
`tds_prelogin{version,encryption,instance,mars}` (+`kind:'tls_first'`);
`tds_login{user,domain,app,cltInt,host,database,language,tdsVersion,packetSize,authMode,passwordLen,passwordMark,result}`;
`tds_query{user,database,sqlTruncated500,source,answer}` (source `batch|rpc:sp_executesql|…`);
`tds_rpc{proc,paramsTruncated}`;
`tds_attention|tds_malformed{reason}|tds_disconnect{bytes,messages,durationMs}`. Passwords/ChangePassword/SSPI
**never raw in events** — length + shared keyed-HMAC mark (PLAN §7); full capture excludes Login7/SSPI or
redacts password span (obfuscation trivially reversible = plaintext secret); SQL text truncated + same redaction
pass.

## 9. Node notes + fingerprint giveaways
Buffer-only: per-socket accumulator, `while(len>=8 && len>=hdrLen)` slice; header length sane `8..32768` else
close; assemble until EOM (cap 64KB); writers = `Buffer.concat`, UCS-2 via
`Buffer.from(s,'utf16le')`/`toString('utf16le')`, B_VARCHAR counts=`bytelen/2`; centralize `u16le/u16be` (BE:
header, PreLogin, LOGINACK TDSVersion; LE: everything else). `await` bounded tarpit jitter (login deny + first
ROW) from seed+counter; no `net.connect`/DNS/`child_process`; identity+DB-list+collation chosen once from `seed`
in `start()` (SPID/GUID counters per-process) → same secret = same PreLogin/@@VERSION/DBs after restart;
per-session try/catch, `close()` kills listener+sockets. **Giveaways (accepted, ranked):** NOT_SUP-always;
MARS=0; no TRACEID/FEATUREEXTACK in PreLogin response; ENVCHANGE subset (no Charset); `(-1 rows affected)`;
empty sets for arbitrary SELECTs; expression col names ``/INT4 choices (fixture-check); silent default-DB
landing; no UDP 1434; jitter-only timing. Mitigations = §6 tuple + patterns; don't over-invest v1.

## 10. Tests, size, order
**Unit** (`test/tds.test.js`, raw Buffer client built independently in-test — PreLogin/Login7 builders,
nibble-swap, token parser): PreLogin bytes (VERSION first, NOT_SUP, INSTOPT 0); accept token order
LOGINACK→4×ENVCHANGE→DONE with exact progver/collation/packetSize; `SELECT 1` INT4; @@VERSION 5 rows;
sys.databases; USE known/unknown(911); deny→18456+close; garbage/oversize→session dies, listener alive; same
secret → identical PreLogin/@@VERSION across restarts. Keep a sqlcmd/Wireshark capture fixture to lock
LOGINACK-endian + collation + expression col-names. **Real clients** (manual smoke; record in README): `sqlcmd
-S 127.0.0.1,11433 -U sa -P … -Q "SELECT @@VERSION"` (+sys.databases, `SELECT 1`); FreeTDS `isql/tsql`
(`encryption=off, tds_version=7.4`); Go go-mssqldb `encrypt=disable` and/or python pymssql; impacket TDS
SQL-auth login; `nmap -p1433 --script sqlserver-info`. Safety: 1MB garbage flood, partial-packet idle timeout,
`events.jsonl` has marks never raw passwords, no outbound calls (grep). **Size:** ≈900–1100 LOC listener +
≈300 LOC tests, ≈4–7 dev-days incl. client debugging; v2 TLS ≈+400 LOC/+2d, SSPI Type-2 ≈+250
LOC/+1–2d. **Order:** 1 framing+PreLogin (nmap) → 2 Login7+auth+login response (sqlcmd login, event lands)
→ 3 writers+§6 patterns → 4 generic DONE+RPC-lite → 5 caps/redaction/determinism+client matrix → 6
optional TLS/SSPI/schema-lure rows from world tables.

## Summary
Decisions: always reply PreLogin `ENCRYPT_NOT_SUP` — plain capture for scanners/FreeTDS/impacket,
strict-encryption clients dropped+logged, fake-cert TLS deferred (only helps validation-off clients). Login7
fully parsed (94B fixed + OL table, nibble-swap password); deterministic accept-mostly auth, seed-derived denies
return 18456. Accept = LOGINACK + Database/Language/PacketSize/Collation ENVCHANGEs + DONE. SQL never runs:
pattern answers (@@VERSION/servername/spid, literal SELECT, sys.databases, USE), generic DONE otherwise,
RPC-lite via `sp_executesql`. Risks: modern default-encryption sqlcmd/.NET never reach login;
LOGINACK/collation/metadata byte choices fingerprint us; SSPI-only tools get nothing.
