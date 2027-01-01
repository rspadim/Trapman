# Per-protocol examples: real service first, decoy everywhere else

The front door (see `README.md` in this folder) has three ways to put a
protocol in front of the honeypot. Which one applies is a property of the
protocol, not a preference:

| Mode | Protocols | Why |
|---|---|---|
| **HTTP reverse** (`proxy_pass` by vhost) | HTTP maze (decoy vhost), your real web app | Host/path routing, TLS termination where wanted |
| **Stream passthrough** (`stream {}` L4) | SSH, Telnet, SMTP, POP3, IMAP, NNTP, SMB, MySQL, PostgreSQL, TDS, Redis, LDAP, MQTT, Memcached, Whois, Finger, Gopher, Ident | Opaque TCP forwarding; STARTTLS/crypto inside the protocol stays end-to-end |
| **Direct publish only** | FTP, TFTP, DNS, SNMP, WireGuard | FTP PASV and TFTP TID negotiate secondary ports/addresses that a proxy cannot preserve without an ALG; DNS/SNMP/WG are UDP request-response where a front adds nothing over a plain publish |

Source-IP note for stream mode: without PROXY protocol (not enabled by
these examples), the honeypot sees the frontend's IP for every TCP
connection. HTTP routes keep the real IP via `X-Forwarded-For`. To get
real IPs on streams too, add `proxy_protocol on;` to the stream server
blocks, set `HP_PROXY_PROTOCOL=1` on the honeypot and pin
`HP_PROXY_TRUST` to the frontend's subnet — claimed IPs are honoured
only from trusted peers, and this must never be combined with directly
published decoy ports on the same listeners.

---

## HTTP reverse

### Maze decoy vhost (old portal)

```nginx
server {
    listen 80;
    server_name old.example.com;
    location / {
        proxy_pass http://honeypot:8088;
        # Decoy subdomains are not valid maze hosts; rewrite to its www name.
        proxy_set_header Host www.example.com;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

Client: `curl http://old.example.com/` → the maze portal, its clues and
bait tokens. Normal users never see this name; scanners enumerating
subdomains find a forgotten portal that happens to be a labyrinth.

### Real app vhost

```nginx
server {
    listen 443 ssl;
    server_name example.com;
    ssl_certificate     /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;
    http2 on;
    location / {
        proxy_pass http://app:80;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
    }
}
```

Client: `curl https://example.com/` → your app, WebSockets included.
The proxy adds no throttling and no auth here.

---

## Stream passthrough (TCP)

One shape for all of these — only the port and the honeypot's internal
port change. The frontend never terminates protocol TLS, so certificates
and handshakes are the honeypot's own end-to-end.

```nginx
stream {
    server {
        listen 22;                 # SSH (only when no real sshd owns 22)
        proxy_pass honeypot:22;
        proxy_timeout 300s;
    }
}
```

Per protocol (listen → honeypot; same block, different numbers):

| Protocol | Listen (public) | Honeypot port | Client check |
|---|---|---|---|
| SSH | 22 (or 2222) | 22 | `ssh -p 22 user@host whoami` |
| Telnet | 2323 | 23 | `telnet host 2323` → login prompt |
| SMTP | 25 | 25 | `openssl s_client -connect host:25 -starttls smtp` |
| POP3 | 110 | 110 | `curl -u user:pass pop3://host/` |
| IMAP | 143 | 143 | `curl -u user:pass imap://host/` |
| NNTP | 119 | 119 | `nc host 119` then `LIST` |
| SMB | 445 | 445 | `smbclient -L //host -N` (session setup works; share enumeration intentionally faults at RPC) |
| MySQL | 3306 | 3306 | `mysql -h host -P 3306 -u root -p<decoy>` |
| PostgreSQL | 5432 | 5432 | `psql -h host -p 5432 -U postgres -c 'select version()'` |
| TDS | 1433 | 1433 | `tsql -H host -p 1433 -U sa -P<decoy>` |
| Redis | 6379 | 6379 | `redis-cli -h host -p 6379 -a <decoy> PING` → `PONG` |
| LDAP | 389 | 389 | `ldapsearch -x -H ldap://host -b '' -s base namingContexts` |
| MQTT | 1883 | 1883 | `mosquitto_pub -h host -t test -m hi` (CONNECT accepted, traffic black-holed) |
| Memcached | 11211 | 11211 | `printf 'version\r\n' \| nc host 11211` |
| Whois | 43 | 43 | `whois -h host example.com` |
| Finger | 79 | 79 | `nc host 79` then a login name |
| Gopher | 70 | 70 | `curl gopher://host/` |
| Ident | 113 | 113 | `nc host 113` then `1234, 5678` |

What the attacker experiences on any of these: a plausible banner, a
login that accepts the planted credential (or rejects slowly in-protocol),
and data that is always fictional. What a normal user experiences: they
never connect here — these ports are not how legitimate traffic arrives.

---

## Direct publish only

Publish on the host IP (or a second IP) with compose `ports:`, no proxy
in between. The honeypot's own default compose already does exactly this
on loopback with high ports; binding `HP_BIND` to the external IP (see
`.env.example`) exposes the same list publicly.

### FTP (21) — PASV breaks behind a proxy

```yaml
ports:
  - "${HP_BIND:-127.0.0.1}:2121:21"   # FTP data channel negotiates its own port/IP
```

Client: `curl -u anonymous:x ftp://host:2121/docs/` — listing works,
`RETR` of flaky files aborts mid-transfer on some attempts by design,
uploads are a capped discard sink (`552` over 1MiB).

### DNS (53/udp+tcp)

```yaml
ports:
  - "${HP_BIND:-127.0.0.1}:5353:53/udp"
  - "${HP_BIND:-127.0.0.1}:5353:53/tcp"
```

Client: `dig @host -p 5353 example.com` → fictional zone answers;
`AXFR` is refused and logged. (If UDP 53 on the host IP belongs to a real
resolver, keep the decoy resolver on the high port only.)

### TFTP (69/udp) — the TID reply port breaks any proxy

```yaml
ports:
  - "${HP_BIND:-127.0.0.1}:6969:69/udp"
```

Client: `curl tftp://host:6969/config.txt` → fictional config.
Every transfer uses a fresh ephemeral reply port, which is exactly why
no front proxy can sit in the middle.

### SNMP (161/udp)

```yaml
ports:
  - "${HP_BIND:-127.0.0.1}:1161:161/udp"
```

Client: `snmpwalk -v2c -c public udp:host:1161 system` → fictional
sysDescr/sysName. Wrong communities are dropped silently, like real
`snmpd`.

### WireGuard (51820/udp)

```yaml
ports:
  - "${HP_BIND:-127.0.0.1}:51820:51820/udp"
```

Client: import a planted `wg0.conf` (found via SMB share/FTP/HTTP bait),
`wg-quick up wg0`, then `ping 10.77.0.3` — the "other user" answers,
`dig @10.77.0.1 noc-b.<domain>` resolves, and all traffic vanishes into
the black-hole tunnel. A direct publish is also the honest shape here:
WireGuard forwarding through an L4 proxy works cryptographically, but
adds nothing over publishing the UDP port.

---

## Putting it together

The generated bundle in this folder is the composition of the above:
`frontend` (this nginx) terminates/routes the HTTP and stream rows,
`app` is your real service, `honeypot` receives everything mapped to it
plus the directly published ports. Pick per protocol from the tables
above; when in doubt, direct-publish is the safe default and the front
proxy only takes over where it understands the routing (HTTP vhost/path
and plain TCP streams).
