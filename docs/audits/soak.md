# Soak / load findings — net listeners

- Generated: 2027-01-01T14:07:16.613Z (node v24.10.0, win32/x64)
- Command: node scripts/soak.mjs --conns-per-proto 25 --hold-ms 8000 --partial 0.7 --churn 200 --udp-packets 400
- Runtime: 24066ms; boot 496ms; listeners started 23/23: dns, finger, ftp, gopher, ident, imap, ldap, memcached, mqtt, mysql, nntp, pop3, postgresql, proxy-decoy, redis, smb, smtp, snmp, ssh, tds, telnet, tftp, whois

## Headline numbers

- RSS boot 72.9MB (heap 13.5MB) → flood-settle 85.6MB (heap 20.3MB) → during 85.7MB (heap 20.7MB) → hold-end 86.1MB (heap 23.2MB) → after-close 71.3MB (heap 16.9MB)
- RSS growth during hold: 13.2MB (FAIL threshold 400MB). Note: client flood sockets live in this same process, so RSS mixes server + client memory.
- app.close(): 10049ms (drainMs=5000, FAIL if >25000ms or timed out)
- Event-loop lag max during hold: 110ms (200ms sampler)
- console.error lines: 0; unhandled rejections/exceptions: 0

## Verdicts

- WARN: app.close() slow: 10049ms > drainMs+5s (10000ms) — suggests a second drain wait inside a listener close() (see per-listener timings)
- PASS: RSS growth during hold 13.2MB
- PASS: fresh telnet/http probes answered during flood

## Per-protocol flood (client-side view)

| proto | port | att | conn | open@settle | open@hold-end | open@after-close | bytesIn | closedByPeer@settle |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ssh | 6811 | 25 | 25 | 25 | 25 | 0 | 9575 | 0 |
| telnet | 6812 | 25 | 25 | 25 | 25 | 0 | 2600 | 0 |
| dns-tcp | 6813 | 25 | 25 | 25 | 25 | 0 | 0 | 0 |
| smtp | 6825 | 25 | 25 | 25 | 25 | 0 | 2240 | 0 |
| pop3 | 6826 | 25 | 25 | 25 | 25 | 0 | 2727 | 0 |
| imap | 6828 | 25 | 25 | 7 | 7 | 0 | 3650 | 18 |
| smb | 6836 | 25 | 25 | 25 | 22 | 0 | 0 | 0 |
| mysql | 6839 | 25 | 25 | 25 | 22 | 0 | 1950 | 0 |
| postgresql | 6844 | 25 | 25 | 25 | 22 | 0 | 18 | 0 |
| redis | 6846 | 25 | 25 | 8 | 5 | 0 | 0 | 17 |
| tds | 6847 | 25 | 25 | 25 | 25 | 0 | 0 | 0 |
| ftp | 6848 | 25 | 25 | 25 | 25 | 0 | 1525 | 0 |
| nntp | 6849 | 25 | 25 | 25 | 25 | 0 | 1925 | 0 |
| whois | 6850 | 25 | 25 | 25 | 25 | 0 | 0 | 0 |
| finger | 6851 | 25 | 25 | 25 | 25 | 0 | 0 | 0 |
| gopher | 6852 | 25 | 25 | 25 | 25 | 0 | 0 | 0 |
| ident | 6853 | 25 | 25 | 25 | 25 | 0 | 0 | 0 |
| ldap | 6854 | 25 | 25 | 16 | 13 | 0 | 0 | 9 |
| proxy-decoy | 6855 | 25 | 25 | 25 | 22 | 0 | 0 | 0 |
| proxy-http | 6856 | 25 | 25 | 25 | 25 | 0 | 0 | 0 |
| memcached | 6857 | 25 | 25 | 25 | 25 | 0 | 0 | 0 |
| mqtt | 6858 | 25 | 25 | 25 | 22 | 0 | 0 | 0 |

## Per-listener close timings (instrumented handles)

| listener | drain() ms | close() ms |
|---|---:|---:|
| smb | 5058 | 5022 |
| mqtt | 5160 | 103 |
| proxy-decoy | 5157 | 103 |
| memcached | 5155 | 98 |
| finger | 5138 | 96 |
| whois | 5122 | 86 |
| smtp | 5060 | 137 |
| ftp | 5109 | 84 |
| nntp | 5109 | 78 |
| telnet | 5078 | 66 |
| ldap | 5058 | 81 |
| ident | 5078 | 5 |
| imap | 5078 | 2 |
| redis | 112 | 0 |
| ssh | - | 58 |
| dns | 35 | 23 |
| pop3 | 58 | 0 |
| mysql | 35 | 23 |
| postgresql | - | 58 |
| tds | 58 | 0 |
| gopher | 58 | 0 |
| tftp | 35 | 8 |
| snmp | 35 | 8 |

## Fresh-connection probes

| phase | probe | ok | ms | bytes | error/sample |
|---|---|---:|---:|---:|---|
| baseline | telnet-banner | true | 21 | 12 | ÿû?ÿû?ÿý?ÿý? |
| baseline | redis-ping | true | 185 | 34 | -NOAUTH Authentication required.?? |
| baseline | http-robots | true | 114 | 388 | HTTP/1.1 200 OK??Server: nginx??X-Powered-By: Express??X-Request-Id: 6fffd33a-c8fc-4eea-9b2e-653722f2f9b8??X-Robots-Tag: noindex, nofollow??Set-Cookie: tw_sid=f |
| baseline | dns-udp | true | 279 | 29 | id=0xbeef flags=0x8105 |
| baseline | redis-auth | true | 2147 | 64 | -WRONGPASS invalid username-password pair or user is disabled.?? |
| during-flood | telnet-banner | true | 7 | 12 | ÿû?ÿû?ÿý?ÿý? |
| during-flood | redis-ping | false | 8 | 0 | ECONNRESET |
| during-flood | http-robots | true | 186 | 388 | HTTP/1.1 200 OK??Server: nginx??X-Powered-By: Express??X-Request-Id: 05788e5c-f3f7-4a6c-89a2-a555724842d5??X-Robots-Tag: noindex, nofollow??Set-Cookie: tw_sid=2 |
| during-flood | dns-udp | true | 199 | 29 | id=0xbeef flags=0x8105 |
| after-churn | telnet-banner | true | 5 | 12 | ÿû?ÿû?ÿý?ÿý? |
| after-churn | redis-ping | true | 234 | 34 | -NOAUTH Authentication required.?? |
| after-churn | http-robots | true | 234 | 388 | HTTP/1.1 200 OK??Server: nginx??X-Powered-By: Express??X-Request-Id: 2b960099-7e5d-465f-83ad-76d3a35ee031??X-Robots-Tag: noindex, nofollow??Set-Cookie: tw_sid=a |
| after-churn | dns-udp | true | 47 | 29 | id=0xbeef flags=0x8105 |

## Churn (flood sockets still held)

- redis: attempted=200 connected=200 gotData=6 closedFast=0 errors=189
- telnet: attempted=200 connected=200 gotData=99 closedFast=101 errors=0
- dns-udp: attempted=200 responses=89 errors=0

## UDP flood (one source socket)

- sent=400 (dnsValid=67 dnsGarbage=67 tftpValid=67 tftpGarbage=67 snmpValid=66 snmpGarbage=66)
- responses=154 (from-dns-port=21, matching-valid-dns=21, from-snmp-port=66, tftp/other=67) errors=0 sample=????File not found?????File not found?????File not found?????File not found?

## Observed findings

- Fresh redis probe got no data during flood (per-IP cap src/net/redis.js:58 PER_IP_MAX=8, enforced :2604 — flood holds all 8 slots; telnet/http still answered).
- imap: 18 sockets closed within settle — pipelined TLS bytes after STARTTLS destroy the session (src/net/imap.js:644 destroys when reader.buffer is non-empty; smtp unshifts the partial record instead, src/net/smtp.js:670).
- smb: 3 socket(s) closed between settle and hold-end (idle timer or trickle bytes breaking the partial handshake).
- mysql: 3 socket(s) closed between settle and hold-end (idle timer or trickle bytes breaking the partial handshake).
- postgresql: 3 socket(s) closed between settle and hold-end (idle timer or trickle bytes breaking the partial handshake).
- redis: 17 of 25 connected sockets closed by server within settle (cap hit, garbage rejection, or greeting timeout).
- redis: 3 socket(s) closed between settle and hold-end (idle timer or trickle bytes breaking the partial handshake).
- ldap: 9 of 25 connected sockets closed by server within settle (cap hit, garbage rejection, or greeting timeout).
- ldap: 3 socket(s) closed between settle and hold-end (idle timer or trickle bytes breaking the partial handshake).
- proxy-decoy: 3 socket(s) closed between settle and hold-end (idle timer or trickle bytes breaking the partial handshake).
- mqtt: 3 socket(s) closed between settle and hold-end (idle timer or trickle bytes breaking the partial handshake).
- Slowest listener close path: smb drain=5058ms close=5022ms (app races drain at drainMs then calls close(), src/app.js:115).
- Redis churn got only 6/200 responses while flood held (PER_IP_MAX=8 saturated, src/net/redis.js:2604 destroys over-cap sockets).
- Telnet churn: 101/200 connections closed with no banner — consistent with the per-IP rate/burst connection bucket (src/net/telnet.js:330-356, gate :847-849) refusing once burst (default 80) is spent.
- DNS churn answered 89/200 pipelined queries within the collection window (server throttling and/or client receive-buffer drops under burst; single-threaded loopback UDP).
- UDP flood: only 21/67 valid DNS queries matched a response (garbage DNS/TFTP mostly dropped or ERROR replies; see UDP section).

## Code-inferred notes (verify before acting)

- Shutdown path: src/app.js:107-122 closes trap/dash, awaits trap.drain(), then per net listener races drain() at drainMs (default 5000, src/config.js:100) and calls handle.close(). trap.drain() itself (src/trap.js:252-254) has no deadline; it is bounded in practice because closeAllConnections (src/app.js:108) destroys HTTP sockets first.
- Double-wait (observed, SMB): src/net/smb.js drain() waits race(pending, drainMs) without destroying sockets (:2221-2225) and close() repeats the same wait before destroying (:2199-2209). App sequence (race drain at drainMs, then close(), src/app.js:115-117) therefore serialises two drainMs waits ≈ 10s at defaults. SSH has the close()-side wait (src/net/ssh.js:1615-1627) but no drain(), so it is only waited once.
- Connection token buckets: telnet (src/net/telnet.js:330-356, gate :847-849) and redis (src/net/redis.js:994-1009) consume the shared rate/burst budget per connection (defaults rate=25/s, burst=80, src/config.js:111). Rapid churn from one IP is refused once burst is spent, independent of concurrency caps.
- Redis per-IP cap is hard 8: src/net/redis.js:58 PER_IP_MAX, enforced at :2604 (socket.destroy). Any soak/probe from one IP beyond 8 concurrent redis sessions is rejected by design — fresh-probe and churn failures on redis during a held flood are expected, not a hang.
- SSH has a global session cap but no per-client cap in the connection handler: maxSessions defaults to cfg.maxActive (300) at src/net/ssh.js:1555, gate at :1567. One source IP can occupy all SSH sessions. SMB has the same shape (src/net/smb.js:767, gate :2072).
- Trap (HTTP) caps: src/trap.js:261 global cfg.maxActive and per-client max(4, maxActive/5) = 60 at defaults; server.maxConnections = maxActive*8 at :275. Net modules mostly mirror 300/60; exceptions observed in caps: redis 8/IP, ldap 16/IP (src/net/ldap.js:822).
- Buffer ceilings seen in code: ssh pre-version buffer fails >1024B (src/net/ssh.js:633) and inBuf >256KB (:626); redis parser pending cap 256KB (src/net/redis.js:52,359) and 64KB max bulk (:747); smtp line reader pauses the socket past 64KB queued (src/net/smtp.js:45,108); ldap MAX_BUFFER 256KB (src/net/ldap.js:58). Trickle at 1B/0.5s stays far below all of these — caps are not exercised by this soak alone.
- STARTTLS partials: smtp caps concurrent handshakes at 32 with a 10s timeout (src/net/smtp.js:51-52, gate :940); pop3/imap have similar 10s upgrade timeouts. Partial-TLS sockets therefore pin a session for up to ~10s regardless of idleMs.
- proxy-decoy binds two listeners (SOCKS + HTTP proxy) from one descriptor (src/net/proxy-decoy.js:1079-1124) but handle.port is the SOCKS port only (:1160); the HTTP port is handle.ports.http (:1161) and is not surfaced in app.netPorts (src/app.js:103).
- DNS/TCP: maxConnections = max(16, maxActive*4) (src/net/dns.js:880); UDP drops messages >4096B (:25,767). TFTP transfers use fresh ephemeral TID sockets (src/net/tftp.js:681-712), so TFTP response source ports differ from the listener port.
