# Real-client smoke matrix

Boots the honeypot in-process (`startApp`, all 24 net listeners on ephemeral
ports, fixed smoke secret, no persistence) and drives 21 protocols with the
**real client binary** an operator/attacker would use — `ssh`, `dig`, `curl`,
`smbclient`, `mysql` (MariaDB client), `psql`, `redis-cli`, `tsql` (FreeTDS),
`ldapsearch`, `whois`, `tftp`, `nc`, `nmap` — instead of hand-written raw
protocol clients. This catches interop gaps that byte-level unit tests miss.

## Run

```sh
docker build -f tools/smoke/Dockerfile -t honeypot-smoke .
docker run --rm honeypot-smoke
```

Exit code is nonzero iff any protocol **FAIL**s. **SKIP** is reported when a
client binary is missing (inside the image they should all exist). Full
per-attempt output (command, exit code, output tail) is printed per protocol
and a summary table at the end.

> `Dockerfile.dockerignore` sits next to the Dockerfile because the repo-root
> `.dockerignore` excludes all of `tools/`; BuildKit honors the per-Dockerfile
> ignore file, which replicates the root exclusions and re-includes
> `tools/smoke/`. Without it the `COPY tools/smoke` step cannot see the
> runner.

## How decoy credentials work

The runner imports the live `app.world` (same seeded world the listeners were
started from) and mints each protocol's seeded decoy password: the exported
`decoyPw` helpers where they exist (pop3/imap/ftp), `decoyOf` for ssh (the
decoy keypair is re-derived from the world seed and written as an OpenSSH
private key), and small mirrored weak pools for mysql/postgresql/redis/smb/
smtp/telnet where the module does not export its pool. Mirrored pools are
commented in `run.mjs`; if a module's pool changes, update the mirror.

## Client per protocol

| proto | client(s) | decisive success signal |
|---|---|---|
| ssh | `ssh` (generated key — info only; decoy-derived key), `sshpass` fallback, `nmap --script ssh-hostkey` (info) | `whoami` exit 0 |
| telnet | `nc` piped login, node-socket fallback (IAC refusals) | shell prompt + `whoami` echoes login |
| dns | `dig @127.0.0.1 -p PORT <name> A +short` | an IPv4 answer |
| smtp | `curl smtp://` unauth (local-domain RCPT); `curl -k --ssl-reqd --user` AUTH | exit 0, message queued |
| pop3 | `curl pop3://` (AUTH PLAIN / AUTH=LOGIN — info), `nc` USER/PASS/STAT | `+OK Logged in.` + `STAT` |
| imap | `curl imap://…/INBOX` with decoy | exit 0, LIST/EXISTS |
| smb | `smbclient -L` anon + decoy user, dialects default/SMB2_02/SMB3_00 | anonymous session setup succeeds and IPC$ is reachable (share enumeration itself returns the documented RPC fault — see `docs/evidence/smb.md`) |
| mysql | `mysql -e 'SELECT @@version'` as root (decoy + variants) | version string |
| postgresql | `psql -c 'select version()'` (decoy via PGPASSWORD) | `PostgreSQL …` |
| redis | `redis-cli -a <decoy> PING` (default + app user) | `PONG` |
| tds | FreeTDS `tsql`, `encryption = off` conf, `SELECT @@version` | `Microsoft SQL Server …` |
| ftp | `curl ftp://` anonymous, then decoy user | listing exit 0 |
| nntp | `nc` AUTHINFO USER/PASS + LIST | `281` + `215` |
| whois | `whois -h 127.0.0.1 -p PORT <domain>` | registry text |
| finger | `nc` RFC 1288 query (no finger client in Alpine/curl) | user info text |
| gopher | `curl gopher://` root menu, `nc` fallback | menu text |
| ident | `nc` `12345, 54321` query | `USERID : UNIX : …` |
| tftp | `curl tftp://…/config.txt`, `tftp-hpa` fallback | file bytes |
| ldap | `ldapsearch -x -H ldap://…` rootDSE + subtree | `namingContexts` / `dn:` |
| proxy-decoy | `curl --proxy socks5h://…` and `-x http://… http://example.com/` | both **fail** (never dials out) |
| wireguard | `wg-quick up` with a planted `wg0.conf`, then `ping` + `dig @<tunnel DNS>` | handshake completes; fake peer + inner DNS answer |

(Memcached, MQTT and SNMP have no real-client probe here; they are covered
by the raw wire-level checks in `scripts/suspect-net.mjs`.)

## Latest results

21 pass (POP3 via the nc fallback only — curl SASL F3 still open), 0 fail, 0 skip on the last full matrix run. The historical
findings F1 (SMB negotiate) and F2 (MySQL auth) in
the fork's local audit notes (kept outside the repo) predate their fixes; F3 (POP3 curl SASL
stall) is the remaining known partial (see pop3 row):

| proto | result | note |
|---|---|---|
| ssh | PASS | decoy pubkey (and password via sshpass) log in; `whoami` works |
| telnet | PASS | `nc` login + shell |
| dns | PASS | `dig` gets A records |
| smtp | PASS | local RCPT unauth; STARTTLS+AUTH also works |
| pop3 | PASS* | *via `nc` USER/PASS only — curl SASL stalls (finding F3) |
| imap | PASS | curl LOGIN + LIST |
| smb | PASS | smbclient negotiates SMB2/3.x (incl. 3.1.1 contexts) and sets up anonymous sessions |
| mysql | PASS | MariaDB client authenticates with decoy credentials |
| postgresql | PASS | `psql` + decoy md5/cleartext |
| redis | PASS | `redis-cli` AUTH + PING |
| tds | PASS | FreeTDS `tsql` login + `@@version` |
| ftp | PASS | anonymous + decoy listing |
| nntp | PASS | AUTHINFO + LIST via nc |
| whois | PASS | `whois` client |
| finger | PASS | nc query |
| gopher | PASS | curl gopher menu |
| ident | PASS | USERID reply |
| tftp | PASS | curl fetch `config.txt` |
| ldap | PASS | `ldapsearch` rootDSE + subtree |
| proxy-decoy | PASS | both probes correctly fail to fetch |
| wireguard | PASS | `wg-quick` completes the handshake; peer ping + inner DNS answer |

## Image / environment notes

- Alpine packages were verified by installation: `redis` provides
  `redis-cli`, `freetds` provides `tsql`/`isql`, `bind-tools` provides `dig`,
  `tftp-hpa` provides `tftp`, plus `netcat-openbsd`, `openssl`, `sshpass`,
  `whois` as real/fallback clients.
- `nmap --script ssh-hostkey` cannot run in this image: Alpine's `nmap`
  package ships no NSE scripts (`nse_main.lua` missing, no `nmap-nse`
  package). It is recorded as info only; the ssh verdict rests on `ssh`.
- `ldapsearch` (OpenLDAP 2.6) has no `-h/-p` options — host:port must go in
  `-H ldap://…`. First matrix run failed on this script bug; fixed.
- SMTP: unauthenticated relay to an external domain is denied (554) by
  design, and plaintext AUTH is refused (538) while STARTTLS is advertised.
  The passing paths are local-domain RCPT and `curl -k --ssl-reqd` AUTH.
