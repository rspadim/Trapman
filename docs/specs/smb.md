# SMB/Samba honeypot listener — phase 3 spec

Status: design only. Module `src/net/smb.js`, export `{ name:'smb', defaultPort:445, transport:'tcp', start(ctx) }` per PLAN §3 (`ctx` = config, world view, `events.emit`, tarpit helpers, listen registrar). Host port `HP_PORT_SMB` (1445→445, PLAN §8). Port 139/NETBIOS name service not served.

Persona (same fictional host as SSH/Telnet/HTTP): **Windows Server 2022 Standard**, NetBIOS name `<HOST>` + DNS domain from `world` (upper-cased short host / `world.base`), build `10.0.20348`. SMB1 legacy-on via `HP_SMB1=1` default (documented fingerprint, §9).

Conventions: everything world-derived is a pure function of the secret via `seed.hex/int/pick/chance/same` (`src/seed.js:5`); people/dates/tokens from `world.person/date/cred/checkCred/url` (`src/world.js`); env-only `HP_SMB_*` config; zero dependencies, Node 24 stdlib only; no outbound traffic.

## 1. Framing, connection state, limits

Direct TCP 445 uses NetBIOS session framing: 1-byte type (`0x00` session message; tolerate `0x85` keepalive, else log+close) + 3-byte BE length. Inbound cap 64 KiB; oversize/truncated/bad magic → close. Per-connection state: dialect, `connNonce` (RAM-only, §3), sessions (`Map<sessionId,session>`), trees (`Map<treeId,{sessionId,share}>`), files (`Map<fileId,{treeId,path,isDir}>`), message-id window.

Limits (PLAN §7): idle 60 s, ≤3 failed auths then close, ≤500 commands + ≤64 KiB buffered per session, tarpit delay per reply (+0.8–2 s on auth failure). Breach → close socket, emit `smb.disconnect`.

SMB2 header 64 B (`\xFE SMB`, StructureSize, CreditCharge, MessageId, AsyncId=0, SessionId, TreeId, Signature). Compounded requests (`NextCommand != 0`, 8-byte aligned) are split, answered in order, re-chained with correct relative offsets — Windows compounds routinely. Credits: advertise MaxReadSize 65536 (CreditCharge always 1, no charge math), grant 32 per response, echo request MessageId, never strictly validate the client window.

## 2. Dialect negotiation (2.0.2 … 3.1.1) and SMB1

| Revision | Meaning | Notes |
|---|---|---|
| `0x0202` / `0x0210` | 2.0.2 / 2.1 | HMAC-SHA256 signing, no encryption; 2.1 adds multi-credit, leasing |
| `0x0300` / `0x0302` | 3.0 / 3.0.2 | + AES-128-CCM encryption, AES-CMAC signing |
| `0x0311` | 3.1.1 | + negotiate contexts, AES-GCM ciphers |
| `0x02FF` | 2.??? wildcard | multi-protocol only; alone → fall back to 2.0.2 |

Selection: highest revision offered by both sides (server supports all rows). SMB1-only client → SMB1 (§7); neither → `STATUS_NOT_SUPPORTED`. Modern clients send a **multi-protocol negotiate** (SMB1 header `\xFF SMB`, cmd 0x72, dialects incl. `SMB 2.002`/`SMB 2.???`): dispatch on the embedded SMB2 NEGOTIATE — the path Windows/`smbclient` actually take.

SMB2 NEGOTIATE_RESPONSE: chosen DialectRevision, Capabilities (MULTI_CREDIT|DFS|LEASING for ≥2.1), MaxTransactSize/MaxWriteSize/MaxReadSize = 65536, ServerCapabilities (ENCRYPTION ≥3.0), ServerGuid = `seed.hex(32,'smb','guid')` (stable across restarts), SystemTime/ServerStartTime = FILETIME of `world.epoch`. SigningRequired=false, EncryptionRequired=false always (§4).

Negotiate contexts (3.1.1 only) — response echoes only contexts the client offered: `PREAUTH_INTEGRITY_CAPABILITIES (0x0001)` **required**: offer SHA-512 (1), SaltLength 32, salt = `seed.hex(64,'smb','preauth-salt',connNonce)`; preauth hash (SHA-512 over the normalised negotiate request, MS-SMB2) feeds key derivation (§4). `ENCRYPTION_CAPABILITIES (0x0002)`: offer [AES-128-GCM(2), AES-256-GCM(3), AES-128-CCM(0)], select AES-128-GCM, never required. `SIGNING_CAPABILITIES (0x0008)`: offer [AES-CMAC(0)] only. `NETNAME_NEGOTIATE_CONTEXT (0x0005)`: log the UTF-16LE hostname the client *tried* to reach (scanner intel), never route/auth on it. `COMPRESSION (0x0003)`, `TRANSPORT (0x0006)`, `RDMA_TRANSFORM (0x0007)`: parse length, log type, never select.

## 3. Session setup: SPNEGO + NTLMSSP, accept policy

SESSION_SETUP (opcode 1) SecurityBuffer carries raw NTLMSSP or SPNEGO-wrapped NTLMSSP (Windows/`smbclient` use SPNEGO). Minimal DER walker: GSS `0x60` → SPNEGO OID 1.3.6.1.5.5.2 → NegTokenInit → `mechToken [2]`. Replies wrap Type 2 and the final verdict in NegTokenResp `[1]` (`responseToken [2]`, ACCEPT_COMPLETED on success — confirm against `smbclient`, §11). Both framings feed one NTLMSSP engine.

**Type 1 → Type 2.** Parse client flags/version; reply `STATUS_MORE_PROCESSING_REQUIRED (0xC0000016)` with Type 2: TargetName = persona domain (UTF-16LE), flags = client ∩ {UNICODE|REQUEST_TARGET|NTLM|ALWAYS_SIGN|128|KEY_EXCH|VERSION|TARGET_TYPE_DOMAIN}, ServerChallenge (8 B) = `seed.hex(16,'smb','challenge',connNonce)`, TargetInfo AVs (NbDomainName, NbComputerName, DnsDomainName, DnsComputerName, Timestamp = epoch FILETIME, EOL), OSVersion = persona build. `connNonce` is the sole non-deterministic input — RAM-only ephemeral material (like SSH ephemeral DH); no world data depends on it, and the challenge is emitted with the session event so the captured hash stays crackable.

**Type 3 → verdict.** Parse user/domain/workstation (UTF-16LE), NTLMv2 proof + clientChallenge + blob AVs, LM response, flags, MIC if present (shape only). Reconstruct crackable NetNTLMv2 `user::domain:serverChallenge:NTProof:clientChallenge` (hashcat `-m 5600`) — the credential intel, emitted per §8.

**Accept policy (decision): cryptographically verified, or guest — nothing else.**

1. *Verified*: user ∈ world pool (`world.person(i)`.login, i<128, built once at start) **and** proof verifies: `NtHash = MD4(UTF16LE(weakPw))`, `weakPw = seed.pick(WEAK,'smb','pw',login) + seed.int(100,'smb','pwd',login)` (small in-module pool, reusable by later services); `ResponseKey = HMAC-MD5(NtHash, UPPER(user)":"domain)`; expected = `HMAC-MD5(ResponseKey, serverChallenge||clientBlob)`; compare with `seed.same`. Only a correct password — e.g. one read from a bait file (§6) — is accepted, and knowing NtHash yields real session keys for signing (§4); accept-any could never sign correctly.
2. *Guest/anonymous* (empty buffer/user): accepted as guest, IPC$ only (captures `smbclient -N -L`); other shares denied.
3. *Else* (unknown user, bad proof, NTLMv1): `STATUS_LOGON_FAILURE (0xC000006D)` after tarpit delay, ≤3 retries per connection. Every attempt logged regardless of verdict. `HP_SMB_ACCEPT=any|reject` env override for local testing only.

NTLMv1 (24-byte LM/NT, no v2 blob): capture raw hex, flag `ntlm_version:1`, reject — verification needs DES (absent, §4) and a v1-only client is a downgrade signal. EncryptedRandomSessionKey/MIC: parsed for shape, never stored.

## 4. Signing/encryption realities in Node stdlib (measured on Node 24)

| Primitive | Available? | Use |
|---|---|---|
| MD5, SHA-256/512, HMAC-SHA256/MD5 | yes | NTLMv2, preauth, 2.x signing |
| MD4 | **no** (`unsupported`) | pure-JS MD4 (~60 LOC) for NtHash, verified users only |
| AES-128/256-GCM, AES-*-CCM | yes (`createCipheriv`) | offered in contexts; **never enabled** (NotRequired) |
| AES-CMAC | no direct API; `aes-*-ecb` yes | ~15-line CMAC over ECB for 3.x signing (verified sessions) |
| RC4, DES | **no** | unneeded: no SMB1 encryption, no v1 verify, no KEY_EXCH decrypt |

With SigningRequired/EncryptionRequired false, clients don't verify our signatures nor require encryption (plausible for a Server 2022 file server). For *verified* sessions we still derive real keys (SP800-108 KDF via HMAC-SHA256 counter mode: `SMBSigningKey`+preauth hash on 3.1.1, `SMB2AES128CMAC` pre-3.1.1; 2.x: HMAC-SHA256(sessionBaseKey)) and honour client signing — bad signature → `STATUS_ACCESS_DENIED` + close. Guest/unverified: signing skipped (Signature zero). Encryption is never turned on in this module's v1.

## 5. TreeConnect and fake shares

Opcode 3; path UTF-16LE `\\<HOST>\<share>` (tolerate `\` variants + case; host part ignored for routing, logged). Seed-derived shares (`seed.pick/int` over in-module name lists): `IPC$` (pipe, always), `ADMIN$` + `C$` (hidden, admin-only), 3–4 disk shares (names picked per secret). Response: ShareType disk=1/pipe=2, MULTI_CREDIT, read-only MaximalAccess (no FILE_WRITE_* bits). Unknown share → `STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034)`; `ADMIN$`/`C$` for non-admin → `STATUS_ACCESS_DENIED (0xC0000022)`. Admin = verified user with `seed.chance(0.25,'smb','admin',login)`; guest reaches only IPC$.

## 6. Fake filesystem: Create / Read / QueryDirectory / QueryInfo

Read-only decoy tree per share (≤2 levels), deterministic from secret + `world`; fileId = counter, timestamps = `world.date(…)` FILETIMEs (never after `world.epoch`). Content generated on demand in HMAC blocks (`HMAC(secret,'smb','file',share,path,block)`), one 64 KiB chunk per READ, never stored. Text bait templates use `world.person/url/date` and embed **cross-service honeytokens** — `world.cred(label, sid)` for an SSH/MySQL label (PLAN §6; ties SMB session to the next host via `world.checkCred`). Archives/`.kdbx` decoys = deterministic random bytes ("sealed").

| Opcode | Behaviour |
|---|---|
| CREATE (0x05) | FILE_OPEN/OPEN_IF on existing → ok (OplockLevel NONE; durable-handle context only if requested). Missing → OBJECT_NAME_NOT_FOUND (OPEN_IF too: read-only FS). CREATE/OVERWRITE/SUPERSEDE → ACCESS_DENIED. Dir = `FILE_DIRECTORY_FILE` option or trailing `\`. |
| READ (0x08) | Slice of generated content; short read at EOF then `STATUS_END_OF_FILE (0xC0000011)`; dir handle → ACCESS_DENIED. Length clamped to MaxReadSize. |
| QUERY_DIRECTORY (0x14) | Classes 1/2/3. `./..` omitted (client synthesises). `*`/`?` fnmatch, deterministic order, FileIndex = position for resume, ≤8 KiB/64 entries per reply, exhausted → `STATUS_NO_MORE_FILES (0x80000006)`. |
| QUERY_INFO (0x10) | Classes 0 (basic), 1 (standard/EOF); others → `STATUS_NOT_SUPPORTED (0xC00000BB)`. |
| CLOSE (0x06) | Known id → success; bogus id → `STATUS_INVALID_HANDLE (0xC0000008)`, logged. |
| WRITE (0x09) / SET_INFO (0x11) | Logged (path/length), then ACCESS_DENIED — coherent with read-only MaximalAccess. |
| ECHO (0x0D), FLUSH/LOCK/CANCEL/OPLOCK_BREAK | Success / no-op ack (scanners ping with ECHO). |
| IOCTL (0x0B), CHANGE_NOTIFY (0x0F), LOGON (2), rest | NOT_SUPPORTED, logged with opcode + CTL code (FSCTL_PIPE_PEEK is fidelity tier, §10). |

## 7. SMB1 minimal subset

Only if `HP_SMB1=1` and no SMB2 dialect offered: NEGOTIATE (select `NT LM 0.12` else NOT_SUPPORTED), SESSION_SETUP_ANDX (0x73, same NTLMSSP engine, AndX tolerated), TREE_CONNECT_ANDX (0x75), NT_CREATE_ANDX (0xA2)/OPEN_ANDX (0x55), READ_ANDX (0x2E), CLOSE (0x04), ECHO (0x2B), TRANS2 QUERY_PATH_INFORMATION + FIND_FIRST2/NEXT2 (`dir` support). Signing never required; errors in SMB1 classes. Exists so `smbclient -m NT1` and old scanners complete a dialogue.

## 8. Events

Envelope `sid/ip/ts` added by the registrar. Rule: user/domain/workstation/path are attacker-supplied identifiers, logged plain (like SSH users); the NetNTLMv2 string is the only crackable credential material we hold — emit it in `smb.session` (it is the intel, not our secret), mask it on the dashboard; session keys/MIC/EncryptedRandomSessionKey never emitted; every field capped (truncate + flag).

| Event | Fields |
|---|---|
| `smb.negotiate` | `dialects[]`, `dialect`, `smb1`, `netname`, `contexts[]`, `max_read` |
| `smb.session` | `security` (`ntlmv2|ntlmv1|anonymous|spnego-ntlmv2`), `domain`, `user`, `workstation`, `flags`, `client_os`, `verdict` (`accept|reject|guest`), `reason`, `ntlmv2` (full, v2 only; v1 → LM/NT hex) |
| `smb.tree_connect` | `share`, `path_raw`, `result` |
| `smb.create` | `share`, `path`, `disposition`, `desired_access`, `is_dir`, `result` |
| `smb.read` / `smb.write` | `share`, `path`, `offset`, `length`, `bytes` (read), `result` |
| `smb.list` | `share`, `dir`, `pattern`, `class`, `count` |
| `smb.unsupported` | `opcode`, `name`, `ctl` |
| `smb.disconnect` | `reason`, `commands`, `bytes_in`, `bytes_out`, `duration_ms` |

## 9. Fingerprint giveaways (accepted, documented)

Signing/encryption not required (real DCs require signing); SMB1 enabled (Server 2022 default-off); 64 KiB Max* sizes + uniform 32-credit grants; SystemTime frozen at `world.epoch`; oplock always NONE, no leases/change-notify, IOCTL mostly NOT_SUPPORTED; perfectly stable dir order/sizes; random-byte archives; no port 139; lax MessageId validation; Type-2 AV timestamp == epoch. Cheap mitigations: single persona object keeps ServerGuid/timestamps/OSVersion mutually consistent, never echo unoffered contexts, and error-code *choice* (NOT_FOUND vs ACCESS_DENIED vs NOT_SUPPORTED) matches a real read-only server per §5–6.

## 10. MVP vs full fidelity

MVP (ship): §1 framing/compounding, §2 all dialects + preauth/encryption/signing/netname contexts, §3 SPNEGO+NTLMSSP v2 verify-or-guest, §5 trees, §6 CREATE/READ/QUERY_DIRECTORY(1–3)/QUERY_INFO(0,1)/CLOSE/ECHO, §8 events. Deferred: SMB1 TRANS2 polish, verified-session signing, leases/oplock grants, FSCTL_PIPE_PEEK + interface IOCTL, CHANGE_NOTIFY, extra query-info classes, one writable-then-vanish share.

## 11. Test plan (`test/smb.test.js`, `node --test` in container)

1. **Buffer client** (hand-built frames): multi-protocol negotiate → dialect + context echo rules; Type1 → Type2 AVs + 8-byte challenge; Type3 derived weakpw → accept, wrong pw/unknown user → LOGON_FAILURE, guest → IPC$ ok/disk denied; emitted NetNTLMv2 re-derives the proof; unknown share → NOT_FOUND, ADMIN$ non-admin → ACCESS_DENIED; CREATE/READ bait bytes == regenerated content and embedded token passes `world.checkCred`; QueryDirectory wildcard + resume ends NO_MORE_FILES; compounded TreeConnect+Create; bad magic/oversize/truncated → close, server survives; WRITE → ACCESS_DENIED.
2. **Impacket-style raw client**: `test/manual/smb_raw.py` (stdlib sockets, own NTLMSSP mirroring impacket's SMB2Connection, pure-Python MD4 in the *test* script only) against a live container; plus a 5-line impacket smoke if present in the dev image. Never a product dependency.
3. **Real clients** (manual matrix, README): `smbclient -L` / `-c 'ls;get …'` with `-m SMB1|SMB2|SMB3|SMB3_11`, `-U user%weakpw`, `-N`, `--encrypt=off`; `nmap -p445 --script smb-os-discovery,smb-protocols,smb2-security-mode` (expect signing-not-required, no vuln verdict); restart with same secret → same ServerGuid/shares/files.
4. Safety: flood/oversize frames capped; no `connect` in module (egress grep); no secret material in events beyond §8's deliberate NetNTLMv2 field.

## 12. Size, effort, implementation order

~1,400–1,700 LOC `src/net/smb.js` + ~500 LOC tests; 6–9 dev-days MVP, +3–4 fidelity. Order (each step behind the Buffer test): 1) framing + SMB2 header + compounding + Echo; 2) negotiate (multi-protocol + contexts); 3) SPNEGO walker + NTLMSSP + pure-JS MD4 + verify/guest policy; 4) TreeConnect + shares; 5) fake FS + bait content; 6) SMB1 subset; 7) events/limits + real-client matrix.

## Summary

Decisions: SMB2-first persona (Server 2022, dialects 2.0.2–3.1.1, legacy SMB1 behind flag), SPNEGO/raw NTLMSSP with secret-derived challenge and salt, accept only cryptographically verified seeded weak passwords (plus guest IPC$), which also unlocks correct signing keys; signing/encryption never required. Fake read-only shares serve deterministic bait files with cross-service tokens. Biggest risks: MD4/RC4/DES absent from Node crypto (pure-JS MD4, no v1 verification), signing-required and credit/compound edge cases breaking Windows clients, and SMB1/epoch-time fingerprints revealing the honeypot.
