# mitm/sqlserver — TDS (MSSQL) login router

A small, self-contained (Node stdlib only, no repo imports) TCP router for
SQL Server's Tabular Data Stream protocol. No mainstream proxy routes TDS by
login credentials, so this one does it by hand:

1. The client connects and sends a **Prelogin** (packet type `0x12`). The
   router parses the `ENCRYPTION` option, then answers Prelogin **itself** in
   the honeypot's format (`VERSION`, `ENCRYPTION=NOTSUP 0x02`, `INSTOPT`,
   empty `THREADID`, MARS off, terminator — packet type `0x04`). The client's
   Prelogin is not forwarded yet.
2. The client sends **Login7** (packet type `0x10`, the TDS7 login packet
   real clients and `src/net/tds.js` use; the legacy pre-TDS7 type `0x02` is
   also accepted). The router reads `userName` / `password` at
   `36 + idx*4` (idx 1 / 2) and de-obfuscates the password per byte:
   `plain = swapNibbles(byte ^ 0xA5)`, UTF-16LE.
3. **Decision:** user matches the users list (case-insensitive user, exact
   password) → real server; otherwise → decoy. If the login carries SSPI
   bytes (`sspiLen > 0`; offset 80 u16, `0xffff` → u32 at 90) it routes to the
   decoy with reason `sspi-unverifiable` — integrated auth cannot be verified
   against the list, and the SSPI flag is attacker-controlled, so
   unverifiable never earns the real backend.
4. **Splice:** the router connects to the chosen backend and writes *all*
   buffered client bytes verbatim (Prelogin + Login7, plus anything pipelined
   behind them), then pipes both ways — except that the backend's **first
   complete message** (its Prelogin response) is dropped from the
   backend→client stream, since the client already got the router's. Only
   those exact bytes are dropped, however the backend's response fragments or
   coalesces with what follows.

Log line (passwords are never logged):

```
route user=<u> decision=real|decoy reason=match|no-match|sspi-unverifiable
```

## Limitations — read before use

- **Encryption-required clients are closed.** If Prelogin asks for
  `ENCRYPTION=REQ (0x03)` the router logs
  `route decision=close reason=encryption-required unsupported …` and
  destroys the connection. There is **no TLS termination**: clients that
  insist on encryption cannot be routed.
- **Plain clients must send `ENCRYPTION=NOT_SUP (0x02)` in Prelogin** (the
  mode drivers select for "do not support encryption"). That mode splices
  cleanly end-to-end. Clients *offering* `ON (0x01)` get the router's
  `NOT_SUP` answer and may proceed in plain text — but their original
  Prelogin is forwarded verbatim, so the backend still expects TLS (and,
  for `OFF (0x00)` offers, login-packet-only TLS) and the session then fails
  at the backend. Verified live against SQL Server 2022 and with the
  tools18 `sqlcmd` (which offers `ON`/mandatory encryption and logs a
  correct `decision=real` before the link drops). Fixing this would mean
  rewriting the forwarded Prelogin encryption byte to `NOT_SUP`, which the
  current "forward verbatim" design deliberately does not do.
- SSPI/integrated logins are **unverifiable** here and always go to the
  decoy (see above). Domain-joined clients that need the real server
  must use SQL authentication through this router, or bypass it.
- Pre-decision limits: 256 KiB buffered, 15 s decision deadline (configurable),
  packet lengths must be ≥ 8. Malformed input destroys the client socket and
  never connects a backend. Backend connect failure destroys the client.
  Closures are logged as `route decision=close reason=<decision-timeout|malformed_*|encryption-required|oversize|oversize-connecting|oversize-queued|backend-timeout|backend-connect-failed|backend-buffer-overflow|backend-bad-prelogin-type|backend-malformed_packet_length|backend-malformed_packet_type|idle-timeout>`
  (the spliced idle timeout defaults to 120 s, `--idle-timeout-ms`).

## Run

```bash
node tools/mitm/sqlserver/router.mjs \
  --listen 0.0.0.0:1433 \
  --real mssql.internal:1433 \
  --decoy honeypot.internal:1433 \
  --users users.json \
  [--decision-timeout-ms 15000]
```

Programmatic use (tests): `createRouter({ users, real, decoy, decisionTimeoutMs })`
returns a `net.Server`. `real`/`decoy` are `host:port` strings or
`{ host, port }`; `users` is `[{ user, password }]`. An optional
`logger` function (or `onLog` callback) receives each log line instead of
`console.log`.

## Users file

`users.json` is a plaintext JSON array, `[{ "user": "sa", "password": "…" }]`.
That is acceptable only for the lab example (`users.example.json`, with the
placeholder password also used as the demo MSSQL `sa` password). In any real
deployment, inject the file as a mounted secret/credential (read-only mount,
never committed, never baked into an image) and keep the router itself on
internal networks only — it sees plaintext passwords by design.

## Tests

```bash
node --test test/mitm-sqlserver.test.js
```

In-process fake real/decoy backends record the forwarded bytes and answer with
a canned Prelogin response (distinct version bytes, fragmented + coalesced
with a marker) so stripping can be proven: correct creds → real, wrong creds
→ decoy, SSPI → decoy (unverifiable), garbage → closed with no backend hit, encryption-required
→ closed and logged unsupported.

Wire formats mirror `src/net/tds.js`
(`parsePreLogin`/`buildPreLoginResponse`/`parseLogin7`) and the builders in
`test/tds.test.js`; that logic is copied minimally into `router.mjs`, which
imports nothing from `src/`.
A working Docker example (real MSSQL + honeypot + this router) lives in
[`deploy/examples/protocols/sqlserver/`](../../../deploy/examples/protocols/sqlserver/README.md).
