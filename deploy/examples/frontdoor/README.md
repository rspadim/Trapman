# Halfway honeypot: fronting a real service on one IP

For when you have **one external IP and a real service that must keep
working**, but still want the decoy surface around it. This is a
"pseudo-firewall" posture: the useful ports answer like the real thing,
everything else interesting is the honeypot talking.

## Shape

```
internet ──► host IP
               ├─ 80/443 ──► nginx ──► your real app        (normal traffic)
               ├─ 22 (optional stream) ──► honeypot SSH     (decoy)
               ├─ old.example.com ──► honeypot maze (8088)  (decoy portal)
               └─ decoy ports (25, 445, 3306, 6379, ...)
                          ──► honeypot listeners            (the rest)
               dashboard stays on 127.0.0.1:9091, always
```

Per-protocol routing examples — which mode each listener should use
(reverse HTTP, stream passthrough, or direct publish) with copy-paste
snippets and client checks: [`protocols.md`](protocols.md).

Worked examples, both kept:
[`zabbix/`](zabbix/README.md) — disposable Zabbix (pinned versions)
as the protected service, honeypot as everything else; and
[`mitm-https/`](mitm-https/README.md) — the same decoy idea for
HTTPS catch-all SNI via mitmproxy (lab variant; for owned domains
the plain nginx reverse proxy above is the recommended shape).

Prefer generating the bundle from a routing spec instead of editing
this example by hand? [`tools/honeypot-proxy/`](../../../tools/honeypot-proxy/README.md)
renders the same shapes (and the segmented networks) from
`routes.json`.

## Run it

1. Copy `.env.example` (this folder) to the repo-root `.env` and set
   `HP_BIND` to the host's external IP.
2. Replace the placeholder `app` service in `compose.override.yml` with
   your real application (image or build), listening on its internal port.
3. Edit `nginx.conf`: your real `server_name`s, certificates under
   `./certs` (uncomment the TLS server block), and remove the stream
   block if a real sshd owns port 22.
4. Start:

   ```bash
   docker compose -f compose.yml -f deploy/examples/frontdoor/compose.override.yml up -d --build
   ```

## What this buys you

- Normal users and uptime checks see a boring real site; the host IP no
  longer looks like a pure honeypot to reputation lists.
- Port scans find the decoy services on the same IP and interact with
  them; logins, file reads and proxy probes land in the honeypot's
  telemetry instead of touching anything real.
- The decoy subdomain (`old.…`) gives network-level scanners a second
  "forgotten" thing to find on the same IP.

## What it does NOT do

- Nginx is not a firewall. Keep host firewall rules (nftables/ufw),
  provider security groups, and patching of the real app as the actual
  security boundary. This example only decides *who answers* on each
  port/path; it filters nothing by source.
- If a real service and a decoy ever want the same port (22 and 80/443
  are the usual fights), the real service wins that port and the decoy
  stays on its published high port — expect scanners to notice that,
  and accept it.
- A compromised real app and the honeypot share a host kernel and a
  Docker network. For anything beyond a lab, run the honeypot in its
  own VM and let only the front proxy straddle the two — worked
  example: [`zabbix/`](zabbix/README.md#splitting-this-across-machines),
  theory: "Real service on a second machine" in
  [`tools/honeypot-proxy/README.md`](../../../tools/honeypot-proxy/README.md).
- The dashboard must never be published off loopback, in any topology.
