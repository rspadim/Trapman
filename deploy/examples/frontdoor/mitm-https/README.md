# Decoy HTTPS through mitmproxy (worked example)

**For HTTP you most likely do not need this at all.** If the decoy name
is under a domain you own, an ordinary reverse proxy terminating TLS
with your real (or wildcard) certificate — the front-door bundle in
`../` — does the same job with zero CA drama and browsers that trust
it by default. Reach for this example only in the lab case it was
built for: catching *arbitrary* SNI names on one address and reading
the decrypted decoy sessions.

The honeypot's 24 listeners stay ours; the MITM layer does not. This
example bolts a stock [mitmproxy](https://mitmproxy.org) (pinned
`12.3.2`) in front of the maze's HTTP surface: it terminates TLS with
certificates minted by its own lab CA, logs the decrypted decoy
session, and forwards plain HTTP to the honeypot.

```
client ──TLS (any SNI, minted cert)──► mitmdump :8443 ──HTTP──► honeypot:8088 (maze)
                                              │ decrypted log
                                              └─► mitm-ca volume (the lab CA)
real services: never through here — the front door (../, tools/honeypot-proxy)
routes real vhosts straight to the real app with its real certificate.
```

## Run it

```bash
docker compose -f deploy/examples/frontdoor/mitm-https/compose.yml up -d --build
```

Then poke it the way a scanner would — any hostname works, the cert is
minted for it on the spot:

```bash
curl -k https://127.0.0.1:8443/
docker compose -f deploy/examples/frontdoor/mitm-https/compose.yml logs mitm -f --tail=20
```

The maze answers (its home page, the way the bare address always does),
and mitmdump's log shows the decrypted request line and response
status — the capture you cannot get from a plain passthrough. Try an
arbitrary name too (`--resolve anything.example:8443:127.0.0.1`): the
minted cert covers it, and the maze answers its usual 404 for names
that are not part of the fiction.

For your own lab clients that verify TLS, trust the lab CA instead of
`-k`. It persists in the `mitm-ca` volume across rebuilds; copy it out
of the running container (the confdir is printed by
`mitmdump --showversion` if your image differs):

```bash
docker compose -f deploy/examples/frontdoor/mitm-https/compose.yml exec mitm   cat /home/mitmproxy/.mitmproxy/mitm-ca-cert.pem > mitm-ca.pem
curl --cacert mitm-ca.pem https://127.0.0.1:8443/
```

(In the verification run for this example, the `-k` request above
returned the maze's 404 for the bare name and mitmdump logged the
decrypted `GET http://honeypot:8088/` — termination, decryption and
forwarding all exercised; a name that is part of the fiction, per
your `TRAP_DOMAIN`, returns the maze pages themselves.)

## Where it sits in a full deployment

Two honest shapes:

1. **Standalone decoy surface** (this example): mitmproxy published on
   its own port/hostname as "the forgotten portal with HTTPS". Nothing
   real is behind it.
2. **Behind the front door**: the generated bundle's decoy vhosts point
   at `mitm:8443` instead of `honeypot:8088` (TLS to mitmproxy with the
   bundle's certs unset for that vhost, or `proxy_pass https://mitm:8443`
   with `proxy_ssl_verify off` in a lab). Real vhosts are never routed
   here — that separation is the whole design (see
   `tools/mitm/README.md` guardrails).

## Tear down

```bash
docker compose -f deploy/examples/frontdoor/mitm-https/compose.yml down -v
```

## Not this

- Not a general "encrypt your admin panel" tool: browsers without the
  lab CA installed reject these certificates (that rejection is itself
  a signal worth logging, which the front door's access log already
  shows as a handshake failure).
- Not for naming a real service: the CA minted here must never sign
  names your users actually visit. Decoy names only.

## Evidence (verified live)

- `curl -k https://127.0.0.1:8443/` through mitmproxy → maze response (404 for names outside the fiction, the maze home for its own names).
- mitmdump log shows the decrypted session: `GET http://honeypot:8088/` with the maze's response status — termination + decryption + forwarding all exercised.
- Dashboard reachable loopback-only on the example's mapped port while the stack was up; stack removed with `down -v` after verification.
