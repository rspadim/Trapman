# Runbook: propose a fleet topology (real services + honeypot decoys)

You are designing a deployment topology for a honeypot-machine host: real
services that must keep working, a front nginx, and decoy listeners around
them. Invent names and addresses; never use real certificates, keys or
client/brand names. When a real service and a decoy want the same port,
the real service wins it and the decoy moves to a high port.

## Inputs

Your prompt names a brief file (operator description, maybe empty of
specifics) and the target path for the fleet JSON. Start from
`tools/gen-fleet/fleet.example.json` (the static frontdoor example in
`deploy/examples/frontdoor/` is the same topology in rendered form) and
adapt it — do not invent a new schema.

## Discovery inventory

When your prompt says `Discovery inventory: read <path> first`, read that
probe JSON before proposing anything. It is a read-only snapshot of a host
the operator owns (connect/banner/TLS/DNS checks only); treat its facts as
the ground truth for what is real on that host:

- **Listening = real.** A TCP entry with `state: "open"` (a UDP entry with
  `state: "open"`/`"responded"`) is a real service on that host port: build
  the real machine/backend for it and publish that host port for the real
  service. Do not invent a real machine for a service the inventory did
  not show listening.
- **`closed`** means the connection was refused: nothing is listening
  there, so nothing real lives on that port (a decoy may take it).
  **`filtered`** (TCP timeout) and UDP **`no-response`** are indeterminate
  — a firewall or a silent service; they prove neither presence nor
  absence. Never present them as confirmed real services.
- **Banners name the service.** The first line (e.g. an `SSH-…` greeting,
  an SMTP/FTP greeting, a MySQL greeting) identifies the product/protocol
  behind an open port; pick the real machine's `image`/role from that, not
  from the port number alone. Some services (LDAP, PostgreSQL, MQTT…)
  legitimately send no banner unsolicited — an open port with no banner is
  still open.
- **HTTP facts name the web backend.** `http.status`, `http.server` and
  `http.title` identify the site/app serving that port; a TLS port with
  matching `http` facts is the HTTPS instance of it.
- **TLS facts name the vhost.** `tls.subject`/`tls.issuer`/`tls.san`/
  `tls.validTo`/`tls.protocol` describe the installed certificate:
  DNS names in the SAN are candidate real `vhosts[].serverName`s pointing
  at the real backend. `tls.authorized: false` is expected (the probe
  records certificates without trusting them) and says nothing about the
  certificate's validity. Copy names only — never certificate/key material
  (the inventory contains none).
- **Contested ports go to the real service.** If a decoy and a real service
  want the same port, the real (inventoried) service publishes that host
  port and the decoy moves to a high port, per the rules below.

## Output shape

```json
{
  "version": 1,
  "network": { "name": "fleet", "driver": "bridge" },
  "machines": [
    { "name": "app", "role": "real", "image": "nginx:alpine", "internalPort": 80 },
    { "name": "frontend", "role": "frontend" },
    { "name": "honeypot", "role": "honeypot", "protocols": "all" }
  ],
  "published": [
    { "machine": "frontend", "bind": "external", "hostPort": 443, "containerPort": 443, "proto": "tcp" },
    { "machine": "honeypot", "bind": "loopback", "hostPort": 9091, "containerPort": 9091, "proto": "tcp" }
  ],
  "vhosts": [
    { "serverName": "example.com", "kind": "real", "upstream": "app:80" },
    { "serverName": "old.example.com", "kind": "decoy", "upstream": "honeypot:8088" }
  ],
  "streams": [
    { "listen": 22, "to": "honeypot:22" }
  ]
}
```

Rules the validator enforces:

- Machine names are unique slugs; roles are `real`, `honeypot`, `frontend`.
  At most one honeypot (v1), and it must be named `honeypot`. At most one
  frontend. Real machines need an `image`.
- Every published port is explicit: `bind` is `external` or `loopback`,
  ports are integers 1-65535, `proto` is `tcp` or `udp`. Two publishes may
  never collide on `${bind}:${hostPort}/${proto}`.
- The dashboard (containerPort 9091) must always be `loopback`.
- `real` vhosts point at real machines; `decoy` vhosts point at the
  honeypot (conventionally `honeypot:8088`, the maze). Server names are
  unique domains. `tls: true` only where the operator will mint certs.
- `streams[].listen` needs a matching frontend published container port;
  stream targets are `<machine>:<port>`.
- `network.driver` is `bridge` (default) or `macvlan` (needs `parent`).

## Loop

1. Read the brief file from your prompt, and `fleet.example.json`.
2. Write the fleet JSON to the path from your prompt.
3. Run: `node tools/gen-fleet/validate-fleet.mjs <fleet-path>`
4. If it prints errors, fix the JSON and repeat. Maximum 5 rounds per session.
5. Stop when it prints `OK`. Reply with a one-line topology summary
   (machines, what is real, what is decoy). Do not print the whole JSON.
6. The console audits again after your round. If your prompt says you are in
   round 2+, it lists the exact errors: fix only those, re-run the validator,
   and stop at `OK`.

## Constraints

- Write ONLY the fleet JSON file. Reading files is fine; editing anything
  else is not. (Rendering compose/nginx is the console's deterministic job,
  never yours.)
- No real certificates, keys, passwords or client names anywhere in the spec.
- No network shell commands, no package installs, no commits.
