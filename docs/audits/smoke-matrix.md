# Smoke matrix findings (real-client interop)

Method: `tools/smoke/run.mjs` boots all 20 net listeners in-process on
ephemeral ports and drives them with real client binaries in the
`tools/smoke/Dockerfile` image (OpenSSH 10.6, Samba 4.23 `smbclient`,
MariaDB client 11.8, PostgreSQL 19 `psql`, OpenLDAP 2.6 `ldapsearch`,
FreeTDS 1.5 `tsql`, redis-cli 8.8, curl 8.24, bind-tools `dig`).

Result: **18 pass / 2 fail / 0 skip**. POP3 passes only via its fallback
path (F3). Repro commands below are against a normally-running instance with
the listener on its default port; in the smoke image substitute the
ephemeral port printed in the `smoke: ports` line.

---

## F1 — SMB: real `smbclient` cannot negotiate or set up a session (FAIL)

Severity: high. Samba's client — the canonical SMB client — gets nothing
done on any dialect, anonymous or with the seeded decoy password.

Default dialects (up to SMB3_11):

```console
$ smbclient -p 445 -L 127.0.0.1 -N
Protocol negotiation to server 127.0.0.1 (for a protocol between SMB2_02 and SMB3) failed: NT_STATUS_INVALID_NETWORK_RESPONSE
```

SMB2_02 / SMB3_00 (negotiate is accepted there, session setup is not):

```console
$ smbclient -p 445 -L 127.0.0.1 -N -m SMB2_02 --option='client signing=off'
session setup failed: NT_STATUS_INVALID_PARAMETER
$ smbclient -p 445 -L 127.0.0.1 -N -m SMB2_02 -d 3   # server's Type2 SPNEGO token is dumped as:
Invalid SPNEGO request:
[0000] 60 81 F8 06 06 2B 06 01 05 05 02 30 81 ED A0 03 ...
[0020] 00 02 00 00 00 10 00 10 00 38 00 00 00 05 82 00 62 ...
```

Evidence / suspects (for the module owner; not fixed here):

1. **Type2 flags omit NEGOTIATE_TARGET_INFO.** `buildType2`
   (`src/net/smb.js:384`) always emits a TargetInfo AV list, but the flag
   mask `TYPE2_MASK` (`src/net/smb.js:89`) has no `0x00800000`
   (NEGOTIATE_TARGET_INFO); the captured Type2 flags are `0x62008205`.
   Samba's NTLMSSP/SPNEGO parser rejects this shape.
2. **3.1.1 negotiate contexts are rejected** (`NT_STATUS_INVALID_NETWORK_RESPONSE`
   happens before session setup when 3.1.1 is negotiated; SMB2_02/SMB3_00
   negotiate fine). Suspects in the context builder (`src/net/smb.js:1018`):
   the encryption-capabilities response advertises **zero ciphers**
   (`src/net/smb.js:1032`, count field 0), and the fixed response writes
   `StructureSize = 65` even for pre-3.1.1 dialects whose struct is 64
   bytes (`src/net/smb.js:1039`).

Suggested direction: set TARGET_INFO (and TARGET_TYPE_SERVER) in Type2
flags when TargetInfo is present; make 3.1.1 context responses
well-formed (non-empty cipher list or don't echo the context), and emit
StructureSize 64 for dialects < 3.1.1. The raw-protocol unit tests pass
both paths today, so add a byte-level fixture of a Samba-shaped
negotiate/session-setup exchange.

## F2 — MySQL: MariaDB client cannot authenticate (FAIL)

Severity: high for MariaDB-client visitors (the client Alpine ships, and a
common real-world client). The official MySQL 8 client was not available in
the image and is untested.

```console
$ mysql -h127.0.0.1 -P 3306 -u root -p<decoy-root-password> -e 'SELECT @@version'
ERROR 1045 (28000): Access denied for user 'root'@'127.0.0.1' (using password: NO)
```

Packet capture (plaintext, `--skip-ssl`, via a logging proxy) shows why:
the client answers the `caching_sha2_password` handshake with an **empty
auth response and the plugin name `dummy_fallback_auth`** — MariaDB
Connector/C cannot do caching_sha2 and asks the server to switch it to a
plugin it supports. The listener instead denies immediately:
`initialAuth` treats a zero-length scramble as an empty-password attempt
(`src/net/mysql.js:2318`) and never sends an `AuthSwitchRequest`, even
though the switch machinery exists (`requestSwitch`,
`src/net/mysql.js:2308`) and is used for the other plugin/length
combinations.

Suggested direction: when the initial auth response is empty and the
client named `dummy_fallback_auth` (or generally: empty response with a
non-empty password known to be expected), reply with an AuthSwitchRequest
to `mysql_native_password` and verify the 20-byte native scramble that
follows. Correct-password caching_sha2 fast path (32-byte scramble +
AuthMoreData) already works in the code path and should be re-verified
against a real MySQL 8 client once one is available.

## F3 — POP3: SASL continuations use the wrong response format; curl stalls (PASS via fallback only)

Severity: medium-high. `curl pop3://` with any credentials — the most
likely real POP3 client — hangs until timeout and never sends credentials:

```console
$ curl -v --user <user>:<decoy> pop3://127.0.0.1:110/
> CAPA
< +OK Capability list follows
< SASL PLAIN LOGIN
...
> AUTH PLAIN
< 334
* Operation timed out after 8000 milliseconds with 0 bytes received
$ curl -v --login-options 'AUTH=LOGIN' --user <user>:<decoy> pop3://127.0.0.1:110/
> AUTH LOGIN
< 334 VXNlcm5hbWU6
* Operation timed out ...   # curl never sends the username either
```

Cause: the listener sends SMTP/IMAP-style `334 …` continuation lines
(`src/net/pop3.js:406`, `:487`, `:494`, `:497`). POP3 SASL (RFC 5034)
continuations are `+` lines (`+` / `+ <base64>`), and curl's POP3 response
parser waits for a `+`/`-` response — so it never proceeds. Plain
USER/PASS works fine (`+OK Logged in.`, `STAT` answered), which is why the
matrix records POP3 as pass via `nc`, with both curl attempts recorded as
failed in the detail line.

Suggested direction: change the three continuation replies to
`+\r\n` (PLAIN, empty challenge) and `+ <base64>\r\n` (LOGIN prompts) in
`src/net/pop3.js`, keeping the SASL state machine unchanged. Then re-run:
the curl attempts should pass and become the decisive path.

## F4 — SSH: server advertises key-exchange algorithms it does not implement (low)

Severity: low (works with today's OpenSSH defaults; fragile).

`KEX_LIST` (`src/net/ssh.js:13`) advertises `sntrup761x25519-sha512@openssh.com`,
`diffie-hellman-group16-sha512`, group-exchange, etc., but
`IMPLEMENTED_KEX` (`src/net/ssh.js:16`) only implements the curve25519
pair, and negotiation (`src/net/ssh.js:691`) picks the client's first
advertised algorithm the server lists — so a client that prefers an
unimplemented algorithm gets `disconnect:no-common-kex` instead of a
fall-back to curve25519. OpenSSH 10.6's default order happens to pick
curve25519 first (verified: login succeeds, with its post-quantum
warning). Suggested direction: advertise only implemented kex, or
implement the sntrup/PQ hybrid, so negotiation cannot select a dead end.

---

## Not bugs (verified by-design behavior)

- **SMTP** unauthenticated external relay → `554 Relay access denied`;
  plaintext AUTH → `538 Encryption required` while STARTTLS is advertised.
  Passing real paths: unauthenticated submission to a local-domain RCPT,
  and `curl -k --ssl-reqd --user …` AUTH PLAIN relay after STARTTLS.
- **SSH** a freshly generated keypair is rejected (`Permission denied
  (publickey,password,keyboard-interactive)`); only the seeded decoy
  public key (or decoy password) is accepted, by design. Both work with
  the real `ssh` client.
- **nmap NSE** `ssh-hostkey` cannot run in this image at all (Alpine marks
  no scripts; `nse_main.lua` missing) — an image limitation, not a server
  result. The ssh verdict rests on the `ssh` client itself.

## Script bugs found and fixed while building the matrix

Recorded here so they are not rediscovered as protocol bugs later:
OpenLDAP 2.6 `ldapsearch` has no `-h/-p` (use `-H ldap://…`); the smoke
SSH key builder initially omitted the OpenSSH private-section comment
string (client loads the key but cannot sign) and misused
`KeyObject.export` (`type:'spki'` needs `createPublicKey`); the SMTP
probe initially used an external RCPT without STARTTLS; the proxy-decoy
HTTP probe needs `curl --fail` or a 502 page counts as exit 0.
