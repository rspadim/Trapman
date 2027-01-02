# Per-protocol examples: real service + honeypot listener, side by side

Each folder here is one protocol mounted the same way: a **real server from the
existing project** (pinned image) and **our listener from the honeypot**, on
segmented networks, with the client commands that prove which side answered.
The point is not to reimplement what already exists — it is to show a blue
team where the decoy surface sits next to a service they already run, and
where a front door (stream or MITM) would go if the two ever share one
address.

| Protocol | Real project (pinned) | Honeypot listener | Front shape | Example |
|---|---|---|---|---|
| HTTP / HTTPS | your app behind nginx | maze (HTTP) | reverse proxy by vhost | [`../frontdoor/`](../frontdoor/README.md), [`../frontdoor/zabbix/`](../frontdoor/zabbix/README.md) |
| HTTPS decoy (MITM) | — (mitmproxy is the tool) | maze via mitmproxy | TLS-terminating MITM, decoy names only | [`../frontdoor/mitm-https/`](../frontdoor/mitm-https/README.md) |
| MySQL | `mysql:8.0.46` | `mysql` | stream by port; ProxySQL for auth-aware routing (known-user table only — unknown/wrong-password logins are refused at the proxy and never reach the decoy) | [`mysql/`](mysql/README.md), [`mysql-proxy/`](mysql-proxy/README.md) |
| PostgreSQL | `postgres:16.8-alpine` | `postgresql` | PgBouncer, routing by userlist/database | [`postgresql-proxy/`](postgresql-proxy/README.md) |
| MSSQL (TDS) | `mcr.microsoft.com/mssql/server:2022-CU16-ubuntu-22.04` | `tds` | auth-based login router (`tools/mitm/sqlserver/`) between networks | [`sqlserver/`](sqlserver/README.md) |
| Samba/SMB | `quay.io/samba.org/samba-server@sha256:d987f083…` (official Samba image, pinned by index digest; no `sambaorg/samba` on Docker Hub) | `smb` | stream by port (no auth routing for SMB: signing/NTLM) | [`smb/`](smb/README.md) |
| DNS | BIND 9 (`internetsystemsconsortium/bind9:9.20`) | `dns` | routing by zone/qname (CoreDNS forward) | [`dns-coredns/`](dns-coredns/README.md) (zone/qname routing), [`dns/`](dns/README.md) (direct split by resolver port/IP) |
| Mail | `greenmail/standalone:2.1.19` | `smtp`/`pop3`/`imap` | direct split, or Dovecot imap-login proxy by user | [`mail/`](mail/README.md), [`mail-director/`](mail-director/README.md) |
| SSH | `linuxserver/openssh-server:10.6_p2-r0-ls251` | `ssh` | auth-based router (sshpiper `yaml` plugin: demo key → real, everyone else → honeypot) | [`ssh/`](ssh/README.md) |
| Redis | `redis:7.4.2-alpine` | `redis` | auth-based RESP router (`tools/mitm/redis/`) between networks | [`redis/`](redis/README.md) |
| Memcached | `memcached:1.6.29-alpine` | `memcached` | split by port/network only (no auth to route on) | [`memcached/`](memcached/README.md) |

## End state: one big compose (not yet built)

Each folder here is a fragment to learn from. The end state they feed
into is a **single master compose** at the repo root that includes the
per-protocol pieces behind profiles — `docker compose --profile mysql up`,
`--profile dns,smb up`, or plain `up` for everything — so an operator
turns protocols on and off without editing files. The root
`compose.yml` already works that way today for the honeypot listeners
themselves (`HP_PROTOCOLS` selects them; the image defaults to `all`);
the per-protocol folders add the *real-service* half and the front-door
glue around each listener. When a family below is marked done, its
services move into that master compose's profile.

Protocols without auth and without an example folder of their own
(whois, finger, gopher, ident, tftp, snmp, nntp) follow the same
two-port shape in the root compose: the decoy listener is the
published surface, and there is no real counterpart to front.
WireGuard is the exception that proves the rule — no proxy can sit in
front of it at all (possession of the planted key is the credential).

Conventions every example follows:

- Images pinned to exact tags; database passwords are labelled
  placeholders for local demos only.
- Real service and honeypot on **separate networks**; only a front door
  (when present) straddles both. Nothing real is published off loopback
  in the examples unless the README says why.
- The honeypot service is always the repo-root build with the same
  hardening as the root compose (egress DROP via entrypoint caps).
