# MSSQL (TDS): real SQL Server + honeypot listener behind a login router

A real SQL Server 2022 (pinned) and the honeypot's TDS listener on segmented
networks, with the custom auth-based router from
[`tools/mitm/sqlserver/`](../../../../tools/mitm/sqlserver/README.md) as the
only front door. No mainstream proxy routes TDS by login credentials, so the
router answers Prelogin itself (`ENCRYPTION=NOTSUP`), reads the Login7
password, and splices the client — byte-for-byte, Prelogin included — to the
matching backend. The backend's own Prelogin response is dropped on the way
back, so the client sees exactly one.

| Service | Image | Network | Published? |
|---|---|---|---|
| `mssql` | `mcr.microsoft.com/mssql/server:2022-CU16-ubuntu-22.04` | `appnet` (alias `mssql`) | no |
| `honeypot` | repo-root build, `HP_PROTOCOLS=tds` | `decoynet` (alias `honeypot`) | no |
| `router` | `node:22.14-alpine`, repo `tools/mitm/sqlserver/` mounted read-only | both | `127.0.0.1:11433` → 1433 |

Digests verified with `docker buildx imagetools inspect` when this example was
written: MSSQL `2022-CU16-ubuntu-22.04` =
`sha256:45a1a9d13ca5574cf8e0fe4ae73ab77248b66d9c3132ac9658fb6c16dd72a8af`;
Node `22.14-alpine` =
`sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944`.
Passwords in `compose.yml` / `users.example.json` are labelled lab
placeholders — change both together before anything leaves your machine.

## Run it

```bash
docker compose -f deploy/examples/protocols/sqlserver/compose.yml up -d --build
docker compose -f deploy/examples/protocols/sqlserver/compose.yml logs -f mssql
```

Give SQL Server ~30–60 s for first-boot init. It is ready when the log shows
`SQL Server is now ready for client connections`. If host port 11433 is
already taken (e.g. by a root-compose honeypot), start with
`SQLSERVER_ROUTER_PORT=21433 docker compose … up -d --build` and use that
port below.

## Prove which side answered

Use a TDS client whose Prelogin sends **`ENCRYPTION=NOT_SUP (0x02)`** — the
"encryption not supported" mode, e.g. drivers configured with encryption
disabled where that maps to `NOT_SUP` (check your client's docs). The router
has no TLS termination: `ENCRYPTION=REQ` clients are closed (logged
`unsupported`), and clients merely *offering* `ON` mismatch at the backend
because their Prelogin is forwarded verbatim (see the router README).

> **sqlcmd caveat (verified):** the tools18 `sqlcmd` in the MSSQL image
> cannot do this — with no `-N` it aborts with "Encryption not supported on
> SQL Server" against the router's `NOT_SUP`, and with `-N o` it logs a
> correct `route user=sa decision=real reason=match` and then drops with a
> communication-link failure at the real backend. Use a `NOT_SUP` client
> for the checks below (the command shape is the same if your sqlcmd/driver
> sends `NOT_SUP` with encryption disabled):

```bash
# Correct sa login (placeholder from compose.yml) → REAL server:
sqlcmd -S 127.0.0.1,11433 -U sa -P 'Example!S3cretPass' -Q "SELECT @@VERSION"
# → "Microsoft SQL Server 2022 (RTM-CU16) (KB5048033) - 16.0.4165.4 (X64) …" (the real build)

# Wrong password → routed to the honeypot:
sqlcmd -S 127.0.0.1,11433 -U sa -P 'not-the-password' -Q "SELECT @@VERSION"
# → the honeypot's seeded fake version string, e.g.
#   "Microsoft SQL Server 2019 (RTM) - 15.0.2000.5 (X64) …"
# The honeypot TDS listener is accept-mostly: most logins succeed against the
# fake surface, but a seeded subset is refused with error 18456. Either
# outcome (fake @@VERSION, or a honeypot-shaped 18456) proves the decoy side
# answered — never the real server. Watch the router log to see the decision:
docker compose -f deploy/examples/protocols/sqlserver/compose.yml logs -f router
# route user=sa decision=real reason=match
# route user=sa decision=decoy reason=no-match
```

Verified live with a raw TDS client sending `NOT_SUP` Prelogin through the
published router port: correct password → router Prelogin `15.0.2000.5`, then
the real `16.0.4165.4 (RTM-CU16)` `@@VERSION`; wrong password
(`sa` / `not-the-password`) → honeypot `Microsoft SQL Server 2019 (RTM) -
15.0.2000.5 (X64)`.

To check the real server alone (bypassing the router), exec sqlcmd inside
the `mssql` container:
`docker compose exec mssql /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P '…' -C -Q "SELECT 1"`
(note the in-container `localhost` matters, not the router port).

## Routing model and limits

Detailed in [`tools/mitm/sqlserver/README.md`](../../../../tools/mitm/sqlserver/README.md):
credential match → real, no match → decoy, SSPI/integrated login → decoy
(unverifiable here; never earns the real backend), encryption-required → closed.
Pre-decision traffic is capped at 256 KiB with a 15 s deadline; malformed
input never reaches a backend.

## Tear down

```bash
docker compose -f deploy/examples/protocols/sqlserver/compose.yml down -v
```

## Evidence (verified live)

- Correct `sa` login through the router → real SQL Server 2022 (RTM-CU16): `Microsoft SQL Server 2022 (RTM-CU16) (KB5048033) - 16.0.4165.4 (X64)`.
- Wrong `sa` password → honeypot fake: `Microsoft SQL Server 2019 (RTM) - 15.0.2000.5 (X64)` Enterprise (some wrong combinations hit the honeypot's seeded deny instead).
- Router logs: `decision=real reason=match` / `decision=decoy reason=no-match`; passwords never logged.
- Unit tests: 5/5 (match→real with verbatim replay, wrong→decoy, SSPI→decoy since the unification fix, garbage→close, encryption-required→close).
