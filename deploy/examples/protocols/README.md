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
| MySQL | `mysql:8.0.46` | `mysql` | stream by port (choose backend per port) | [`mysql/`](mysql/README.md) |
| PostgreSQL | `postgres:16.8-alpine` | `postgresql` | stream by port; PgBouncer is the existing-tool front when wanted | planned |
| MSSQL (TDS) | `mcr.microsoft.com/mssql/server:2022-CU16-ubuntu-22.04` | `tds` | auth-based login router (`tools/mitm/sqlserver/`) between networks | [`sqlserver/`](sqlserver/README.md) |
| Samba/SMB | `sambaorg/samba` (pinned) | `smb` | stream by port | planned |
| DNS | BIND 9 / dnsmasq (pinned) | `dns` | direct publish (resolver split by port/IP) | planned |
| Mail | GreenMail (pinned) | `smtp`/`pop3`/`imap` | stream by port; STARTTLS stays end-to-end | planned |
| SSH | OpenSSH | `ssh` | stream by port (one sshd per port) | planned |
| Redis | `redis:7.4.2-alpine` | `redis` | auth-based RESP router (`tools/mitm/redis/`) between networks | [`redis/`](redis/README.md) |
| Memcached | `memcached:1.6.29-alpine` | `memcached` | split by port/network only (no auth to route on) | [`memcached/`](memcached/README.md) |

## End state: one big compose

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

Conventions every example follows:

- Images pinned to exact tags; database passwords are labelled
  placeholders for local demos only.
- Real service and honeypot on **separate networks**; only a front door
  (when present) straddles both. Nothing real is published off loopback
  in the examples unless the README says why.
- The honeypot service is always the repo-root build with the same
  hardening as the root compose (egress DROP via entrypoint caps).
