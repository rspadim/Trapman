# mitm/https — TLS-terminating decoy front for HTTP(S)

Status: **example shipped** (`deploy/examples/frontdoor/mitm-https/`,
mitmproxy-based, verified live). For HTTP on a domain you own you
usually do not need a MITM at all: the front-door reverse proxy with
your real/wildcard certificate terminates TLS legitimately and
browsers trust it — minting certificates only earns its keep for
catch-all arbitrary SNI in a lab. See `../README.md` for the
per-protocol matrix and guardrails.

Shape when built:

- Listens where the front door's decoy vhosts live; reads SNI.
- Mints a certificate for that decoy name from the lab CA, terminates
  TLS, and forwards the decrypted HTTP to the honeypot maze (plain
  HTTP, loopback) with `X-Forwarded-*` headers set by the terminator.
- Logs the full decrypted request/response pair through the same
  censor the app uses (marks only — raw secrets never persist).
- Real vhosts are never terminated here: they keep the operator's real
  certificate and pass through untouched (front-door bundle's job).

Known limits to design around:

- Browsers reject the lab CA; scripted clients that verify strictly
  fail the handshake. That failure itself is a signal, not a bug.
- HTTP/2 and websockets need explicit handling (ALPN negotiation);
  plaintext downgrade probes (client offers no ALPN) are logged as-is.
- SNI-less clients land on the bundle's default server, never here.
