# Evidence: the honeypot and the front door, working

Screenshots and terminal evidence from the 2027-01-01 verification round.
Everything below was produced locally against disposable instances —
loopback and Docker-internal traffic only, no external destinations.

## The maze in a real browser (Playwright/Chromium)

<img src="maze-home.png" alt="Maze home page" width="720">

Home page of the invented company (`200`, title *Tarnwick Freight*),
served by the in-process honeypot. A click-through to a linked service
page also returned 200 with different content, and a reload was
byte-identical (determinism).

<img src="dashboard-login.png" alt="Dashboard sign-in" width="720">

The operator dashboard's token sign-in page, rendered as a browser
would show it. The dashboard itself stays loopback-only in every
deployment shape in this repo.

<img src="maze-services.png" alt="Maze services page" width="720">

One click deeper: the services page, and below it the /handover/
index every generated website carries — README, banking.csv, keys/,
notes/, wallets/ — the script-work layer of the maze.

<img src="maze-handover.png" alt="Handover index" width="720">

<img src="dashboard-overview.png" alt="Dashboard overview, signed in" width="720">

The dashboard signed in (disposable instance, fresh token): totals,
the live session table with diagnosis/depth/requests, and the
operator counters the maze maintains from the event log.

## A real Zabbix, driven like a user

Disposable Zabbix (server + web + PostgreSQL; screenshots from a
7.0.33 stack, the versioned example pins `alpine-7.0.9`),
navigated with Playwright: login page → `Admin` sign-in → dashboard.

<img src="zabbix-login.png" alt="Zabbix login" width="720">

<img src="zabbix-dashboard.png" alt="Zabbix dashboard after login" width="860">

<img src="zabbix-hosts.png" alt="Zabbix hosts navigation" width="720">

The same Zabbix stack behind the generated front door answered
`200` with its real login page through the proxy, while decoy and
unknown hosts landed on the honeypot — see
`deploy/examples/frontdoor/zabbix/`.

## Soaks (sustained traffic, bounded resources)

| Target | Duration | Load | Result |
|---|---|---|---|
| HTTP maze | 30m00s | 3,058 requests | 0 errors/timeouts, RSS +1.9 MB, deterministic bodies |
| PostgreSQL listener | 31m01s | 1,844 wire probes | SSL→`S` 369/369, auth-fail→`E/28P01` 553/553, RSS +4.4 MB |
| Front door (generated nginx) | 31m00s | 7,251 routed requests | **0 mismatches, 0× 502**, frontend memory flat (2.797→2.805 MiB), slow-loris on decoy did not delay real vhost |
| SSH/Telnet/FTP/mail group | 15m32s | 75 cycles × 6 protocols (SSH 76) | banners/prompts/SIZE stable; SMTP=IMAP cert fingerprint equal 75/75 |
| Group B (MySQL/Redis/LDAP/Memcached/MQTT/NNTP/TDS) | 16m32s | 978 probes | 0 unexpected; real `mysql` 8.0.46 client got `ERROR 1045` |
| Group C (SMB/DNS/Finger/Gopher/Ident/Whois/TFTP/proxy-decoy/SNMP/WireGuard) | 16m05s | 847 probes | expected classes everywhere except TFTP, whose published-port replies timed out 0/85 — see [tftp.md](tftp.md); proxy-decoy never relays |

## Differential tests against the real implementations

Same client, real server vs honeypot (MariaDB/PostgreSQL/Redis, Samba,
BIND 9, Postfix/Dovecot/OpenLDAP/vsftpd), plus each real service behind
the front door:

- **Fronting breaks nothing**: correct-password logins and data
  roundtrips (MySQL `VERSION()`/write+read, PG SCRAM + write/read,
  Redis `SET`/`GET`/`INCR`, Samba dir/get/put, SMTP/POP3/IMAP/LDAP
  success paths, HTTP POST/redirect/cookies/2 MB download with
  identical sha256 and WebSocket echo) are identical direct vs proxied.
- A real `zabbix-server` pointed at the honeypot's PostgreSQL listener
  received the native refusal, in a loop:

```
PostgreSQL connection failed: connection to server at "host.docker.internal" (192.168.65.254),
port 15432 failed: FATAL:  password authentication failed for user "zabbix". Waiting 5 seconds...
```

- The MITM example (`deploy/examples/frontdoor/mitm-https/`) logged
  the decrypted decoy request (`GET http://honeypot:8088/`) and
  returned the maze's response through the terminated TLS.

## Per-protocol evidence

One page per listener — method, soak/differential numbers, known
divergences (and which were fixed):

[SSH](ssh.md) · [Telnet](telnet.md) · [FTP](ftp.md) · [SMTP](smtp.md) ·
[POP3](pop3.md) · [IMAP](imap.md) · [MySQL](mysql.md) ·
[PostgreSQL](postgresql.md) · [Redis](redis.md) · [Memcached](memcached.md) ·
[LDAP](ldap.md) · [MQTT](mqtt.md) · [NNTP](nntp.md) · [TDS](tds.md) ·
[SMB](smb.md) · [DNS](dns.md) · [Whois](whois.md) · [Finger](finger.md) ·
[Gopher](gopher.md) · [Ident](ident.md) · [TFTP](tftp.md) · [SNMP](snmp.md) ·
[WireGuard](wireguard.md) · [Proxy decoy](proxy-decoy.md)

## Suite

`npm test` on this tree: **801 pass / 0 fail / 2 skipped** of 803 top-level tests (805 including subtests)
(the Windows-only real-OpenSSH test and the env-gated live
front-door smoke; one timing-sensitive escapes test can flake
under heavy parallel load and passes isolated). The Docker-gated integration test
(`test/frontdoor-integration.test.js`) boots the generated nginx on
segmented networks and asserts real/decoy/default routing live.
