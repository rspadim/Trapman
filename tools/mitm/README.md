# mitm — per-protocol man-in-the-middle (dev/lab tooling)

One directory per protocol, because a MITM is not one thing: what it can
intercept, terminate or merely observe depends entirely on the protocol's
crypto. This tree is the planned home for those tools. **Nothing here is
runtime code** — the honeypot itself never MITMs anything, and none of
this ships in the image. Everything here is for the operator's own
network/lab, facing decoy traffic only.

## Guardrails (non-negotiable)

- **Decoy side only.** A MITM module never sits in front of a real
  service under its real name. Real routes stay transparent (real cert,
  no inspection) — the front door's whole trust story depends on that
  separation.
- **Own CA, never borrowed trust.** Certificates are minted by a local
  CA the operator controls, per decoy SNI, and never for a real
  service's name.
- **Opt-in per route.** A MITM is enabled explicitly in the routing
  spec for that decoy route; off by default everywhere.

## The per-protocol matrix

| Family | Protocols | MITM shape | Directory |
|---|---|---|---|
| TLS-terminating | HTTPS, SMTPS, IMAPS, POP3S, LDAPS | Mint cert by SNI, terminate TLS, hand plaintext to the honeypot, log the full session | `https/` (example shipped via mitmproxy: `deploy/examples/frontdoor/mitm-https/`), then per-protocol configs |
| STARTTLS-upgrade | SMTP, POP3, IMAP, LDAP, FTP | Intercept the upgrade, present minted cert, then either terminate into the honeypot or open a second, legitimate TLS leg to a real backend | `smtp/` (planned), `pop3/` (planned), `imap/` (planned), `ldap/` (planned), `ftp/` (planned) |
| Auth-protocol terminating proxy | SMB | Impersonate the server side of auth (salt/challenge), capture the response as a mark, optionally re-authenticate with own credentials to a real backend. SMB signing makes this the hardest case. (MySQL/PostgreSQL/Redis use existing tools and in-tree routers respectively — see their rows/examples) | `smb/` (planned) |
| Auth-based routing (no termination) | MSSQL (TDS) | Answer Prelogin itself (`ENCRYPTION=NOTSUP`), parse the Login7 password, route credential match → real / otherwise → decoy (SSPI → decoy: unverifiable), strip the backend's Prelogin response, splice verbatim. No TLS termination: encryption-required clients are closed | `sqlserver/` (implemented) |
| Auth-based routing (no termination) | Redis (RESP) | Buffer the initial RESP stream, decide on the first `AUTH` (match → real, no-match or no-AUTH → decoy), replay all bytes verbatim and splice. No TLS termination: `rediss://` is not understood | `redis/` (implemented) |
| Cleartext tap | Telnet, FTP (plain), NNTP, Gopher, Whois, Finger, Ident, Memcached | Inline observer/injector — trivial crypto-wise; mostly redundant when the honeypot is already the endpoint | `telnet/` (planned), `nntp/` (planned), … (only if a forwarding use case appears) |
| Crypto-bound | WireGuard (Noise) | Impossible without the keys, by design. Metadata only (who/when/how much), which the listener already logs | — (documented, no module) |

## Layout convention

```
tools/mitm/
  README.md          <- this file (index + guardrails + matrix)
  <protocol>/
    README.md        <- what it intercepts, what it cannot, config keys
    mitm.mjs         <- the proxy (once built)
```

A protocol graduates from this index to its own directory when its
module is actually built; until then the matrix above is the plan.
First target: `https/` (decoy-vhost TLS termination into the maze HTTP
surface — the highest-value, lowest-risk case, since the honeypot
already speaks plain HTTP behind it).
