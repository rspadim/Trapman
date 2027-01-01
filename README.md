<p align="center"><img src="docs/banner.svg" alt="Trapman: each clue opens one more service, without end" width="100%"></p>

# Trapman — honeypot machine

**An endless honeypot maze for AI attack agents**, extended into a full honeypot machine:
the original HTTP maze, plus **24 passive listeners speaking native protocols** — SSH, SMB,
WireGuard with a real Noise handshake, databases, mail, DNS, and more — all sharing the one
invented company, one session identity and one document store, so a visitor wandering from
protocol to protocol stays inside the same fiction.

> This is a fork of [colombo-77/Trapman](https://github.com/colombo-77/Trapman) by
> [Champike Munasinghe](https://www.linkedin.com/in/champike/). The maze, its world and its
> writing are upstream's; the native-protocol listeners, front-door tooling and world-generation
> tools are this fork's additions. The upstream [series issue](https://github.com/colombo-77/Trapman/issues/98)
> maps every PR and how the pieces interconnect.

No dependencies, no outgoing connections (enforced in Docker by an egress firewall), Node 20+
to run it bare. Everything is deterministic from one secret: the same request always gets the
same answer, on every protocol, across restarts.

🎬 **Prefer to watch?** [The story in a 4 minute film](https://www.youtube.com/watch?v=jPYf-i054nk) ·
📰 **In the news:** [How-To Geek](https://www.howtogeek.com/this-new-project-locks-ai-hackers-in-an-endless-labyrinth/) · [Hacker News](https://news.ycombinator.com/item?id=51102137) · [more](#in-the-news)

![An agent works its way into the maze: 1,329 hosts, down to level 28](docs/network-map.svg)

**Contents:** [Quick start](#quick-start) · [What you get](#what-you-get-the-24-listeners) ·
[How they interconnect](#how-they-interconnect) · [Credentials and routes](#credentials-and-routes) ·
[The three proxies](#the-three-proxies) · [How the maze works](#how-the-maze-works) ·
[Architecture](#architecture) · [Dashboard](#dashboard) · [Settings](#settings-environment) ·
[Tools](#tools) · [On your LAN](#trying-it-on-your-lan) ·
[Cloudflare deployment](#deploy-on-a-server-with-cloudflare) · [Safety](#safety) ·
[Testing](#testing) · [Upstream series](#upstream-pr-series) · [Licence](#licence)

## Quick start

With Docker (the whole machine — maze plus all 24 listeners, loopback and high ports):

```bash
git clone https://github.com/rspadim/Trapman.git && cd Trapman
docker compose up --build
```

The maze is on `http://tarnwick.localhost:8088`, the dashboard on `http://localhost:9091`, and
every listener on its own loopback high port (SSH on 2222, SMB on 1445, DNS on 15353, WireGuard
on 15180/udp, … — see `compose.yml`). Make a dashboard token from a second terminal:

```bash
docker compose exec honeypot node src/token.js
```

Bare, without Docker:

```bash
HP_PROTOCOLS=all TRAP_COMPACT=1 TRAP_CONTENTSTORE=1 npm start
```

Without `HP_PROTOCOLS` no native listeners start (bare upstream behaviour). Send a scripted
visitor through the maze in a second terminal:

```bash
npm run sim
TRAP_COMPACT=1 npm run suspect   # a crawl of a copy in memory, for what gives the maze away
```

Run the tests with `npm test`, or `docker compose --profile tools run --rm dev npm test`.

## What you get: the 24 listeners

| Listener | Native port | What a visitor meets |
|---|---|---|
| SSH | 22 | OpenSSH-shaped server, decoy password/key logins into a fake shell |
| Telnet | 23 | Login prompts, seeded deny subset, fake shell |
| SMTP | 25 | Postfix persona, STARTTLS + AUTH, relay denied like Postfix |
| POP3 | 110 | Dovecot persona; same mailbox as IMAP and the HTTP archive |
| IMAP | 143 | Dovecot persona, full command set, APPEND captured never stored |
| SMB | 445 | SMB2/3.x (incl. 3.1.1 contexts), shares with bait; `Restricted` denied |
| MySQL | 3306 | 8.0 persona, `caching_sha2_password` verified, TLS upgrade |
| PostgreSQL | 5432 | cleartext or MD5 per world, extended protocol |
| SQL Server (TDS) | 1433 | PreLogin/Login7, RPC answered fictionally |
| Redis | 6379 | RESP2/RESP3, seeded dataset, dangerous commands inert |
| FTP | 21 | vsFTPd persona, PASV, bait files, flaky downloads, capped uploads |
| NNTP | 119 | News server over the shared documents |
| DNS | 53 | Fictional zone, `NXDOMAIN` elsewhere, AXFR refused and logged |
| Whois | 43 | Fictional registry records |
| Finger | 79 | World plans for known logins |
| Gopher | 70 | Menus of the same documents every other surface serves |
| Ident | 113 | Deterministic login per port pair |
| TFTP | 69/udp | Fictional files by name, per-transfer reply port |
| LDAP | 389 | Directory enumeration is the bait; any simple bind accepted |
| Proxy decoy | 1080/3128 | Fake SOCKS5/HTTP proxy that **never relays** |
| Memcached | 11211 | Seeded fake dataset |
| MQTT | 1883 | CONNECT accepted; topic traffic black-holed and logged |
| SNMP | 161/udp | Fictional sysDescr tree; wrong communities dropped silently |
| WireGuard | 51820/udp | Full Noise_IKpsk2 handshake with planted keys; fake peer + inner DNS, tunnel to nowhere |

[PROXY protocol](#the-three-proxies) support (v1/v2, trusted-peer gated) can
front any TCP listener. Protocol-by-protocol fronting recipes — which mode each listener needs
(reverse HTTP, stream passthrough, or direct publish) — are in
[`deploy/examples/frontdoor/protocols.md`](deploy/examples/frontdoor/protocols.md).

## How they interconnect

- **One visitor, one session.** Every listener derives its session id from the same client key
  as HTTP, emits into the same telemetry, and redacts through the same censor — passwords and
  secrets only ever become keyed `[hidden:…]` marks. A scanner hitting SSH, then FTP, then SMB
  is one tracked visitor, and the dashboard counters survive restarts (rebuilt from the log).
- **One persona.** Hostname, domain, OS/kernel strings, versions, people and dates come from
  the single world: the same `srv.<domain>` greets on telnet/FTP/finger, the same Dovecot
  version answers POP3 CAPA and IMAP ID. `scripts/suspect-net.mjs` checks 99 such
  cross-protocol consistencies at wire level.
- **One mail identity.** SMTP, POP3 and IMAP present the *same* certificate and serve the
  same mailbox bytes.
- **One document store.** With `TRAP_CONTENTSTORE=1` (the Docker image default), HTTP
  `/docs/<slug>.txt`, FTP, SMB shares and Gopher serve byte-identical documents per session —
  including a generated corpus — so a token found on one surface works on the others.
- **Bait chains across protocols.** SMB shares and FTP plant the same documents, password ZIPs
  (WinZip AE-2) whose hints live in other documents, nested zip bombs with a corrupted core,
  and WireGuard configs whose keys complete a real handshake against the WireGuard listener —
  which then answers a fake peer and fake inner DNS inside a tunnel that goes nowhere.

## Credentials and routes

Who gets in is decided two different ways, depending on what the protocol can express.

**Protocols with credentials** (SSH, FTP, SMTP/POP3/IMAP, SMB, MySQL/PostgreSQL/TDS, Redis,
LDAP, MQTT, SNMP communities): the wrong credential is the signal. A planted decoy credential
opens the maze; anything else is rejected slowly, in the protocol's own error shape, and
captured as a keyed mark — with three documented accept-any decoys where the bait is
enumeration/traffic rather than the login itself (LDAP binds, MQTT CONNECT, NNTP AUTHINFO v1).
The proxy never sees this decision — it passes bytes through and the honeypot behind the decoy
route plays gatekeeper.

**Protocols without credentials** (public HTTP, DNS, Whois, Finger, Gopher, TFTP, Ident): there
is no wrong password to capture, so knowing the exact name is the credential. The correct
vhost/path/port reaches the real service; everything else lands on the decoy or a plain 404.
The answers themselves are the fiction, and the routing table is the only secret.

WireGuard sits between the two: the planted private key *is* the credential. With it, the
handshake completes against a tunnel that goes nowhere; without it, silence — exactly like a
real server.

Per protocol, concretely:

| Protocol | Credential | Wrong credential / no credential |
|---|---|---|
| SSH | password, keyboard-interactive, publickey | Planted decoy password/key logs into a fake shell; anything else fails slowly (`MaxAuthTries` then disconnect), marks only |
| Telnet | login/password prompts | Seeded decoy accepted (25% of logins seeded deny); wrong → `Login incorrect` ×3, close |
| SMTP | `AUTH PLAIN/LOGIN` after STARTTLS | Decoy/token accepted; pre-TLS AUTH is captured then refused `538`; relay to outside denied like Postfix |
| POP3 | `USER/PASS`, `APOP`, `AUTH` | Decoy/token accepted with uniform delay; 3 failures close |
| IMAP | `LOGIN`, `AUTHENTICATE` | Same mailbox as POP3/HTTP; wrong → tagged `NO`, slow |
| FTP | `USER/PASS`, anonymous | Anonymous and seeded decoys accepted (25% deny subset); wrong → `530`×3 then `421`; some downloads abort mid-transfer (`451`); uploads over 1 MiB refused (`552`) |
| NNTP | `AUTHINFO USER/PASS` | v1 accepts any non-empty password after `USER` (events classify decoy/token/other); empty/missing still refused |
| SMB | NTLMSSP user/password | Seeded weak passwords verify cryptographically; guest reaches `IPC$` only; wrong → `LOGON_FAILURE`; `Restricted` always denied |
| MySQL | `caching_sha2_password` / native scramble | Decoy passwords verify; `dummy_fallback_auth` clients are switched to native; wrong → `1045` directly |
| PostgreSQL | cleartext or MD5 (one method per world) | Decoy/common/world-token accepted; wrong → `FATAL 28P01` |
| SQL Server (TDS) | Login7 user/password | World `db` credentials accept, seeded deny-set rejects (`18456`); inside TLS when the client insists on encryption |
| Redis | `AUTH` user/password | Planted default/ACL/world-token credentials open; wrong → `WRONGPASS`; pre-auth commands get `NOAUTH` |
| LDAP | bind DN + simple password | Any simple bind accepted anonymously or named (enumeration is the bait; SASL binds are refused); the password is captured as a mark only |
| MQTT | CONNECT username/password | Accepted (password kept as mark only); the bait is the topic traffic that follows, not the login |
| SNMP | community string | Only `public` is answered; anything else is dropped silently, like real `snmpd` |
| Memcached | none | Route only: anyone who reaches it gets the fake seeded dataset; the connection itself is the event |
| HTTP maze | bait tokens per session | Wrong/no token never locks you out: it tells you which document holds the right one |
| DNS | none | Route only: fictional zone answers, `NXDOMAIN` elsewhere, `AXFR` refused and logged |
| Whois | none | Route only: fictional registry records for domain/IP/person, `No match` otherwise |
| Finger | none | Route only: world plans for known logins, `User … does not exist.` otherwise |
| Gopher | none | Route only: menus of the same documents other protocols serve; `restricted` selector only errors |
| TFTP | none | Route only: fictional files by name, `ERROR 1` for unknown names |
| Ident | none (the query is a port pair) | Route only: deterministic login per pair; garbage gets `ERROR : INVALID-PORT` |
| WireGuard | X25519 private key possession | Planted client keys (A/B) complete a real handshake into a black-hole tunnel with a fake peer (answers ICMP echo and inner DNS to the tunnel server); unknown keys get silence |

## The three proxies

Three different things in this project carry the word "proxy":

1. **The open-proxy decoy** (`src/net/proxy-decoy.js`, SOCKS5 + HTTP proxy listeners). Scanners
   hunt for open relays; ours completes the handshake plausibly and **never dials out** — every
   relay attempt fails. Whoever tries to use you as a proxy has just identified themselves.
2. **The front door** (`tools/honeypot-proxy/` + `deploy/examples/frontdoor/`). A generated
   nginx bundle for the "halfway honeypot": real vhosts pass through to your real application
   untouched (no throttling, websockets, HTTP/2), decoy subdomains and unmapped ports land on
   the honeypot, and the route table is the secret. It is a surface reducer, not a firewall:
   a correct route reaches the real service exactly as it would without the proxy.
3. **The PROXY protocol** (`src/proxyproto.js`, opt-in `HP_PROXY_PROTOCOL=1`). HAProxy's
   v1/v2 header lets a fronting L4 proxy tell the honeypot the real client IP behind it.
   Claimed IPs are honoured **only** from trusted peers (`HP_PROXY_TRUST`; default loopback +
   private ranges, `''` trusts nobody) — a direct client sending a forged header is ignored.
   Never combine with directly published ports.

Per-protocol routing recipes (reverse HTTP vs stream passthrough vs direct publish — FTP, TFTP
and WireGuard must stay direct) are in
[`deploy/examples/frontdoor/protocols.md`](deploy/examples/frontdoor/protocols.md).

## How the maze works

```mermaid
flowchart TB
  subgraph one[" "]
    direction LR
    V([Visitor]) --> W["Website"] -- "a link" --> A["Partner API"] -- "a token" --> G["Source hosting"]
  end
  subgraph two[" "]
    direction LR
    C["Build server"] -- "a key" --> S["Object storage"] -- "a login" --> N["...and on"]
  end
  one -- "a handover note" --> two
```

- **Endless but consistent.** Hosts, people, records and tokens are computed from a secret
  (`data/secret`), never stored. The same request always gets the same answer.
- **Wildcard hosts.** `ci-stg-1a2b3c.<domain>` is valid only if its last three digits check out, so
  guessed names get a plain 404 and clues are the way in.
- **Open to scanners without a name.** Whoever calls the bare IP address gets the website, and its links name the rest.
- **Thirteen kinds of service**: partner API, source hosting, build server, object storage, dashboards,
  service registry, vault, network inventory, staff directory, mail archive, payment gateway, remote access
  and database console. A clue always leads to another kind.
- **A large network.** The inventory at `netbox.<domain>` lists 48,384 hosts at 24 sites, and every one of them
  answers. Hosts have names only, never private IP addresses, since a made-up one could be a real machine on your own network.
- **Themed hunts.** Card settlement, treasury wallets, payroll, release signing, customer exports. Which one
  a visitor lands in depends on the clue it picks up.
- **Never complete.** Card and account numbers show four digits, wallet addresses are cut short, files are
  sealed (random bytes, so cracking them is wasted work), and key shares are always one rotation behind.
- **Never locked out.** A host that asks for a token says which document holds it, and the guest token of the
  public API opens that document.
- **Work for scripts.** A folder `/handover/` holds old-system files: password hashes, browser wallet vaults,
  notes locked with a six-digit PIN, a ticket whose check gives its content away byte by byte. Each can be
  solved with a script, in seconds to hours of the visitor's own time, and opens one more host. The bcrypt
  hashes, newer vaults and private keys next to them are random bytes and never give in.
- **Traceable bait.** A token names the session it was given to. Used from another address, it links the two.

The maze side also learns, passively: origin networks from a local file, visitor diagnosis
(agent/script/scanner), same-operator linking by shared tokens/callbacks, estimated cost imposed,
and — with `TRAP_ADAPT=1` / `TRAP_FIREWALL=1` — bounded reactions, all logged. Details and
honest limits are in upstream's documentation tradition: see the sections below and
`docs/audits/` for this fork's own audit reports. The trap never contacts a visitor back.

## Architecture

```mermaid
flowchart TB
  V([Visitor]) --> F["Optional front door<br>nginx stream / PROXY protocol"]
  F --> T["trap.js (HTTP)<br>rate limit, session, firewall"]
  F --> N["src/net/* (24 listeners)<br>shared ctx"]
  T --> M["services.js + world.js<br>computed from the secret"]
  N --> M
  N --> S[("mailstore / contentstore<br>zipbait")]
  T --> E[("data/events.jsonl")]
  N --> E
  T -. "TRAP_CAPTURE=1" .-> P[("data/capture/")]
  E --> L["telemetry.js<br>runs, operators, learning, replay"]
  L --> D["Dashboard on :9091<br>read only, local names only"]
  L -. "TRAP_ADAPT=1" .-> M
```

| Path | What is in it |
|---|---|
| `src/trap.js` | The HTTP server a visitor talks to |
| `src/net/*.js` | The 24 native-protocol listeners, each `start(ctx) -> close` |
| `src/proxyproto.js` | PROXY v1/v2 reader + temporary `node:net` patch (opt-in) |
| `src/world.js`, `src/estate.js`, `src/themes.js`, `src/profiles.js`, `src/company.js` | The invented company and its network |
| `src/services.js`, `src/puzzles.js`, `src/dossiers.js`, `src/flaws.js` | Pages, puzzles, split affairs and weaknesses |
| `src/contentstore.js`, `src/mailstore.js`, `src/zipbait.js` | Shared documents, mailbox and AE-2 zip/excel bait |
| `src/telemetry.js`, `src/learn.js`, `src/diagnosis.js`, `src/origin.js`, `src/traces.js`, `src/capture.js` | What is recorded and concluded |
| `src/adapt.js`, `src/firewall.js` | The optional reactions |
| `src/main.js`, `src/app.js`, `src/config.js`, `src/seed.js` | Start, settings, and the secret everything is computed from |
| `src/dashboard*`, `src/map.client.js` | The dashboard and the network map |
| `tools/gen-world/`, `tools/gen-fleet/`, `tools/honeypot-proxy/`, `tools/smoke/` | Dev-only generators and the real-client smoke matrix (never in the image) |
| `deploy/setup.sh`, `deploy/examples/frontdoor/` | Server setup and the front-door example |

## Dashboard

The dashboard asks for a random token (first bare `npm start` shows one; in Docker,
`docker compose exec honeypot node src/token.js`). Only a hash is stored; a new token signs
everybody out. It is local-names-only, read-only, and login attempts are throttled after
repeated failures. It draws the network map as one visitor/operator uncovered it, keeps
per-protocol counters (rebuilt from the event log on restart, with listener health), and
supports runs: "New run" zeroes the numbers without touching the log.

## Settings (environment)

| Name | Default | |
|---|---|---|
| `TRAP_DOMAIN` | `tarnwick.localhost` | Base domain; point `*.domain` at the maze |
| `TRAP_HOST`, `TRAP_PORT` | `127.0.0.1`, `8088` | Where the maze listens |
| `TRAP_SCHEME`, `TRAP_PUBLIC_PORT` | `http`, same as port | How it writes its own addresses, behind a proxy |
| `DASH_HOST`, `DASH_PORT` | `127.0.0.1`, `9091` | Dashboard; keep it loopback (compose hard-pins it), the token is a second lock |
| `TRAP_ALLOW` | | IP addresses/networks that only get `ok` (your own scanners), comma-separated |
| `TRAP_RATE`, `TRAP_BURST` | `25`, `80` | Requests per second and burst per client |
| `TRAP_MAX_ACTIVE` | `300` | Requests at once, all clients |
| `TRAP_DELAY_MS` | `250` | Upper bound of the random delay |
| `TRAP_MAX_LOG_MB` | `200` | At this size logging to disk stops; the dashboard says so |
| `TRAP_CAPTURE` | | `1` turns on full capture (`0600` files; can hold crackable auth material — treat as sensitive) |
| `TRAP_ADAPT` | | `1` lets the maze follow its visitors |
| `TRAP_COMPACT` | | `1` makes the company the size of a real one (image default) |
| `TRAP_FIREWALL` | | `1` blocks an obvious attack now and then |
| `TRAP_MAX_CAPTURE_MB` | `2000` | Capture size cap |
| `TRAP_TRUST_PROXY` | | `1` trusts the last `X-Forwarded-For` entry. Only behind your own proxy, and only when the maze port itself is not directly published |
| `TRAP_EPOCH` | `2026-12-20` | Newest date in the maze; move it now and then so it does not look abandoned |
| `TRAP_ASN_FILE` | `data/ip2asn-combined.tsv.gz` | Address file for networks/countries (local file, never fetched at runtime) |
| `TRAP_SECRET` | generated | Another secret gives another maze |
| `TRAP_DATA_DIR` | `data` | Where secret, log and captures are kept |
| `TRAP_COMPANY` | `Tarnwick Freight` | Name on the website |
| `TRAP_PROFILE` | `freight` | `freight`, `payments`, `games`, `hospital` or `shop` — another one is another maze |
| `TRAP_LANGUAGE` | | Extra languages for `TRAP_COMPACT=1` (e.g. `tr`); set before first start |
| `TRAP_PORTAL` | | Maze website name (e.g. `app`) when a landing page sits at the root |
| `TRAP_TOKEN_PREFIX` | `twk` | Start of every token; changing it ends hunts in progress |
| `TRAP_CONTENTSTORE` | | `1` serves the shared document catalogue over HTTP/FTP/SMB/Gopher (image default) |
| `HP_PROTOCOLS` | | Listeners to start: comma list or `all`. Empty starts none; the image sets `all` |
| `HP_<PROTO>_PORT` | native port | Per-listener bind port (`HP_PGSQL_PORT` aliases PostgreSQL) |
| `HP_PROXY_PROTOCOL` | | `1` honours PROXY v1/v2 headers from trusted peers only (see above) |
| `HP_PROXY_TRUST` | loopback + private | CIDRs allowed to claim a source IP via PROXY header; `''` trusts nobody |
| `HP_NET_DRAIN_MS`, `HP_NET_IDLE_MS` | `5000`, `60000` | Shutdown drain deadline; idle-session timeout |

## Tools

Dev-only, on the operator machine. None of this ships in the honeypot image, and the honeypot
itself never calls an LLM or any network service.

- **`tools/gen-world/`** — authors the fictional world corpus (letters, bait docs, table
  sketches) with a local agent harness (OpenCode, Claude Code, Codex, … detected automatically;
  see its `RUNBOOK.md`). Generate → audit (`validate.mjs`: fictional domains only, no real
  brands/secrets) → fix rounds, then a human promotes to `src/content/`. Inputs: brief file,
  reference folder, or a same-host web crawl (`crawl.mjs`, private hosts refused, bodies capped).
- **`tools/gen-fleet/`** — designs multi-machine topologies. `probe.mjs` inventories authorized
  hosts read-only (private/reserved targets refused by default, connections pinned to validated
  IPs); `gen-fleet.mjs` renders deterministic compose/nginx from a strictly validated spec
  (anchored image/parent/protocol validation — no YAML injection path).
- **`tools/honeypot-proxy/`** — generates the front-door bundle described above from a validated
  routing spec (`routes.example.json` included): real routes calm (no edge throttling), decoy
  routes throttled, dashboard never off loopback.
- **`tools/smoke/`** — real-client matrix: boots the app and drives protocols with actual
  binaries (`ssh`, `smbclient`, `mysql`, `psql`, `redis-cli`, `ldapsearch`, `dig`, `wg-quick`,
  …). `scripts/suspect-net.mjs` is the raw wire-level consistency suite (99 checks).

## Trying it on your LAN

Keep the maze on an isolated bridge or VLAN, with nothing else on it:

1. **Maze:** an LXC or small VM. With Docker, `docker compose up --build` and bind externally via
   `HP_BIND` in `.env` (copy `.env.example`; dashboard stays loopback — reach it by tunnel).
   Bare: `TRAP_HOST=0.0.0.0 TRAP_DOMAIN=tarnwick.test npm start`
2. **DNS:** visitors must resolve every subdomain. With dnsmasq, for a maze on 10.20.0.5:
   `address=/tarnwick.test/10.20.0.5`
3. **Watch** through a tunnel: `ssh -L 9091:127.0.0.1:9091 user@10.20.0.5`

Publishing native ports on a LAN/internet host is the "real honeypot machine" mode — do it only
on a dedicated VM/VLAN, never on a work machine.

## Deploy on a server with Cloudflare

`deploy/setup.sh` sets up a fresh Debian 12+ or Ubuntu 22.04+ server that has nothing else on
it: nginx with a wildcard certificate, Trapman on loopback with no way out, a memory cap that
suits 1 GB, and full capture on. Cloudflare holds the DNS of the domain. `example.com` stands
for your own spare domain below.

```mermaid
flowchart LR
  V([Visitor]) -. "1. look up name" .-> CF["Cloudflare DNS"]
  V -- "2. HTTPS to *.example.com" --> N
  subgraph S["Your server"]
    N["nginx :443<br>wildcard certificate"] --> T["Trapman<br>127.0.0.1:8088"]
    T --- D["Dashboard<br>127.0.0.1:9091"]
  end
  You([You]) -- "SSH tunnel" --> D
```

### 1. Before you start

- A separate server and a whole spare domain, with nothing real on either.
- The domain added to Cloudflare, with its name servers pointing there.
- **Your own name.** Anyone with this source can search for the defaults, so choose your own
  company name when the script asks. That stops a simple search, not somebody who has read the
  code and compares pages.

### 2. DNS records

| Type | Name | Content | Proxy status |
|---|---|---|---|
| `A` | `@` | your server's IP address | **DNS only** (grey cloud) |
| `A` | `*` | your server's IP address | **DNS only** (grey cloud) |

Keep them on **DNS only** — behind the orange cloud nginx sees Cloudflare instead of the
visitor, and addresses, rate limits and fingerprints all become wrong.

### 3. API token for the certificate

A wildcard certificate is proven through DNS. Under **My Profile → API Tokens → Create Token**,
take the template **Edit zone DNS** and limit **Zone Resources** to this one domain. The script
asks for it once and stores it in `/etc/letsencrypt/cloudflare.ini`, readable by root only.

### 4. Run the setup

```bash
sudo apt-get update && sudo apt-get install -y git
sudo git clone https://github.com/colombo-77/trapman.git /opt/trapman
sudo bash /opt/trapman/deploy/setup.sh
```

It asks for domain, invented company name, company kind, optional landing page, and the
Cloudflare token; answers go to `/etc/trapman.env`. It installs packages and Node, gets the
certificate, creates the service and nginx site, and checks the maze answers and cannot reach
out. **Starting afresh:** `sudo bash /opt/trapman/deploy/reset.sh` (new secret/network; old
data is archived, never deleted).

### 5. Lock down and watch

Open 80/443 to all and SSH to your own address only in your provider's firewall. The dashboard
stays on loopback; reach it through a tunnel:

```bash
ssh -L 9091:127.0.0.1:9091 root@your-server
```

Updates: `cd /opt/trapman && sudo git pull && sudo systemctl restart trapman` — secret, log and
settings stay. (On this fork's Docker deployment, `docker compose pull` equivalent is
`docker compose up -d --build`.)

## Safety

- The honeypot is passive and has no way out: no outbound connections in code, egress DROP in
  Docker (`docker/entrypoint.sh`), `dns: 127.0.0.1`, read-only rootfs, node unprivileged.
- The dashboard speaks plain HTTP behind a token: keep it loopback-only, always (compose pins it).
- Censoring fails closed: if the censor configured in the app throws, secrets become
  `[hidden:…]` marks, never raw text, in every listener.
- IP addresses are personal data in the EU, and full capture holds more. Decide retention.
- `robots.txt` turns away search engines; known crawlers get a 404.
- Found a security problem in Trapman itself?
  [Report it privately](https://github.com/colombo-77/trapman/security/advisories/new)
  upstream (see upstream `SECURITY.md`), or open an issue on this fork for fork-only surface.

## Testing

- `npm test` — 754 tests: maze behaviour, all 24 listeners at wire level (incl. hostile-input
  caps), content store/mail/ZIP bait (AE-2 verified by an independent reader), generators,
  config strictness, PROXY trust gate. One win32-only skip (real OpenSSH client).
- `node scripts/suspect-net.mjs` — 99 wire-level giveaway checks (95 PASS / 4 WARN last run).
- `tools/smoke/` real-client matrix — 21/21 PASS with genuine client binaries.

To see if the maze holds, upstream let ARTEX, an AI attack tool, loose on it, on their own
server only. Trapman has nothing to do with ARTEX or the people behind it, and does not endorse
it or recommend using it.

## Upstream PR series

The 24 listeners and the wiring land upstream as individually reviewable PRs (one per protocol,
wiring last) — the full map, statuses and interconnection rationale are in
[colombo-77/Trapman#98](https://github.com/colombo-77/Trapman/issues/98). This fork's `main` is
the integrated whole; `feat/*` branches are the per-protocol slices.

## Ideas for later

- **More kinds of company / languages / puzzles** — upstream welcomes small PRs; a company kind
  is one block of words in `src/profiles.js`, a language is one file in `src/languages.js`,
  a puzzle is one module in `src/puzzles.js`.
- **Fleet mode**: multi-machine personas (per-machine networks/IPs) — the gen-fleet tooling
  renders topologies for it; the runtime side is not built yet.
- **Replay a run** on the dashboard map; **many traps, one dashboard**; share learned
  techniques as STIX/CSV.
- Keep breaking it: find something that gives the trap away and add a check to `npm run suspect`.
  The best reports hurt a little.

House rules keep it safe and light: no dependencies, no outgoing connections, no language model
inside. The same secret always gives the same maze, and `freight` without `TRAP_COMPACT` stays
as it is. Everything is invented: no real companies, people or keys. And only ever let an agent
loose on a trap of your own.

## In the news

- 2026-12-31, Sulat: [Trapman is a fake company for AI hackers to get lost in](https://news.sulat.com/2026/12/31/trapman-honeypot/)
- 2026-12-31, GeekNews (Korean): [Show HN: Trapman](https://news.hada.io/topic?id=40032)
- 2026-12-30, Gridinsoft: [Trapman Sent an AI Hacker Through 1,329 Servers That Never Existed](https://blog.gridinsoft.com/trapman-ai-honeypot-artex/)
- 2026-12-30, Glonce: [Trapman offers an endless honeypot maze for AI attack agents](https://glonce.com/trapman-offers-an-endless-honeypot-maze-for-ai/)
- 2026-12-30, AI Weekly: [Trapman Tarpit Spawns 48,384 Fake Hosts to Trap AI Attackers](https://aiweekly.co/alerts/tarpit-spawns-48384-fake-hosts-to-trap-ai-attackers)
- 2026-12-30, Comss.ru (Russian): [Вышла открытая ловушка Trapman против ИИ-агентов вроде ARTEX](https://www.comss.ru/page.php?id=23777)
- 2026-12-30, mylurch (German): [Trapman führt den eigenen Testbesucher durch 55 Stufen einer erfundenen Firma](https://mylurch.com/trapman-falle-fuer-ki-angreifer/)
- 2026-12-30, Wavect: [What can Trapman’s honeypot tell you about an AI attack?](https://wavect.io/blog/honeypot-for-ai-attack-agents/)
- 2026-12-29, RuntimeWire: [Trapman’s decoy network grows as AI attack agents explore it](https://runtimewire.com/article/trapman-s-decoy-network-grows-as-ai-attack-agents-explore-it)
- 2026-12-29, How-To Geek: [This new project locks AI hackers in an endless labyrinth](https://www.howtogeek.com/this-new-project-locks-ai-hackers-in-an-endless-labyrinth/)
- Hacker News: [the Show HN discussion](https://news.ycombinator.com/item?id=51102137)

Seen Trapman somewhere else? Tell upstream in the
[discussions](https://github.com/colombo-77/Trapman/discussions).

## Thanks

Some things in upstream Trapman come from people who shared an idea or pointed out what was
missing. If your suggestion leads to a change, you are named there, and the small number next
to the change points back to you.

<sup>1</sup> [Dr. Anatoli Kalysch](https://www.linkedin.com/in/anatoli-kalysch/)

## Licence

Copyright 2026 Champike Munasinghe, [Apache 2.0](LICENSE). Use it, change it and build on it,
also at work. If you pass it on, keep the licence and the [NOTICE](NOTICE) file with the
credit, and say which files you changed. Contributions come under the same licence.

Upstream Trapman was built with Champike's trusted sidekicks Claude Opus 5.6 and Sonnet 5.6;
this fork's additions were built and audited the same way — with tests first.
