# mitm/redis — RESP (Redis) AUTH router

A small, self-contained (Node stdlib only, no repo imports) TCP router for
Redis. It sits in front of a real Redis and the honeypot's Redis listener and
splits traffic by the client's **first AUTH command**:

1. The client connects. The router buffers every byte verbatim and parses the
   initial RESP stream incrementally: RESP arrays of bulk strings
   (`*N` / `$len` …) and inline commands (one line ending `\n`). Parsing stops
   at the first complete command.
2. **Decision on the first AUTH command** (`HELLO`/`CLIENT` pre-auth
   chatter is buffered through, not routed on; `HELLO 3 AUTH <user> <pass>`
   is decided on its embedded AUTH):
   - `AUTH <pass>` (user `default`) or `AUTH <user> <pass>` matching the
     users list (user case-sensitive, as Redis usernames are) →
     **real** Redis, `reason=match`.
   - `AUTH` with no match → **decoy** (honeypot), `reason=no-match`.
   - A non-AUTH data command first (e.g. unauthenticated `PING`) →
     **decoy**, `reason=no-auth`. Real Redis clients AUTH before any data
     command (`--requirepass` / ACL clients send AUTH on connect), so this
     does not affect legitimate clients.
3. **Splice:** the router connects to the chosen backend and replays *all*
   buffered bytes verbatim — the AUTH itself is still validated by whichever
   backend receives it — then pipes both ways. Commands pipelined behind AUTH
   in the same write replay untouched.

Log line (passwords are never logged):

```
route user=<u> decision=real|decoy reason=match|no-match|no-auth
```

## Limitations — read before use

- **Decision is on the first AUTH only** (after any HELLO/CLIENT pre-auth
  commands). A second AUTH on the same connection is just replayed to
  whichever backend the first one chose. Clients must AUTH before any
  data command (Redis clients do); a client that sends a data command
  first is routed to the decoy even if it AUTHs later.
- **No TLS termination.** `rediss://` traffic is not understood by this
  router: the TLS ClientHello is neither a RESP array nor an inline line, so
  it is closed as malformed. Plaintext RESP only.
- Pre-decision limits: 256 KiB buffered, 10 s decision deadline (configurable
  with `--decision-timeout-ms`). Malformed RESP (bad array/bulk framing,
  non-command RESP types, control bytes in an inline line) destroys the
  client socket and never connects a backend. Backend connect failure
  destroys the client. Closures are logged as
  `route decision=close reason=<decision-timeout|malformed_resp|oversize|oversize-connecting|oversize-queued|backend-connect-timeout|backend-connect-failed|idle-timeout>`
  (the spliced idle timeout defaults to 120 s, `--idle-timeout-ms`).

## Run

```bash
node tools/mitm/redis/router.mjs \
  --listen 0.0.0.0:6379 \
  --real redis.internal:6379 \
  --decoy honeypot.internal:6379 \
  --users users.json \
  [--decision-timeout-ms 10000]
```

Programmatic use (tests): `createRouter({ users, real, decoy, decisionTimeoutMs })`
returns a `net.Server`. `real`/`decoy` are `host:port` strings or
`{ host, port }`; `users` is `[{ user, password }]`. An optional
`logger` function (or `onLog` callback) receives each log line instead of
`console.log`.

## Users file

`users.json` is a plaintext JSON array, `[{ "user": "default", "password": "…" }]`.
That is acceptable only for the lab example (`users.example.json`, whose
placeholder passwords are also the demo Redis passwords). In any real
deployment, inject the file as a mounted secret (read-only mount, never
committed, never baked into an image) and keep the router itself on internal
networks only — it sees plaintext passwords by design.

## Tests

```bash
node --test test/mitm-redis.test.js
```

In-process fake real/decoy backends record the forwarded bytes and answer with
canned RESP: correct `AUTH appuser …` + pipelined `PING` in one write → real,
wrong AUTH → decoy, default-form `AUTH <pass>` → real, non-AUTH first →
decoy, garbage bytes → closed with no backend hit, inline AUTH → real.

A working Docker example (real Redis + honeypot + this router) lives in
[`deploy/examples/protocols/redis/`](../../../deploy/examples/protocols/redis/README.md).
