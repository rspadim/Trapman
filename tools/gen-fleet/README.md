# gen-fleet (dev-only)

Proposes a whole deployment topology — real services + front nginx +
honeypot decoys on one host/IP — with an LLM, then renders it
deterministically. The LLM never writes YAML directly: it writes a
validated `fleet.json` spec, and `gen-fleet.mjs` renders
`compose.override.yml` + `nginx.conf` from it.

## Use

```
node tools/gen-fleet/console.mjs --list
node tools/gen-fleet/console.mjs --harness opencode --model <provider/model> --brief brief.md
node tools/gen-fleet/console.mjs --harness claude --dry-run
node tools/gen-fleet/console.mjs            # interactive menu (TTY)
```

Flow: harness follows `RUNBOOK-FLEET.md` (starting from
`fleet.example.json` and any `--brief` you point it at) → console audits
with `validate-fleet.mjs` → generate/audit/fix rounds (`--rounds`,
default 3) → rendered files land in `tools/fleet/out/` for your review.
Nothing is merged into the repo root automatically.

## Discovery mode

Probe a host you own first, then let the loop design the fleet from what
is actually listening there:

```
node tools/gen-fleet/probe.mjs example.com --out tools/fleet/out/inventory.json
node tools/gen-fleet/console.mjs --harness opencode --model <provider/model> --probe example.com
node tools/gen-fleet/console.mjs --harness opencode --model <provider/model> --probe mail.example.com --probe-ports 25,143,993 --allow-private
```

`probe.mjs` is read-only (TCP connect/banner, a minimal HTTP `GET`, a TLS
handshake recording the peer certificate, and one packet each to UDP
53/69/161/51820) and writes an inventory JSON the harness reads first:
real machines are built from the listening services it lists, and
contested ports are assigned to the real service. The interactive menu
asks for an optional probe host after the brief question; blank skips it.

> **Authorization warning:** only probe hosts you own or are explicitly
> authorized to probe. Private/loopback/link-local/reserved targets
> (including hostnames resolving to them) are refused unless you pass
> `--allow-private` for a lab host you own.

Hard rules the validator enforces: real services win contested ports
(the spec says who owns every published port), the dashboard (9091) is
loopback-only, at most one honeypot machine (named `honeypot` in v1),
decoy vhosts point at the honeypot, real vhosts at real machines.

Close to the static version in `deploy/examples/frontdoor/` — that one
is hand-written and readable; this tool is for when the topology itself
is the thing you want drafted.
