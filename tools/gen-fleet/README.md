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

Hard rules the validator enforces: real services win contested ports
(the spec says who owns every published port), the dashboard (9091) is
loopback-only, at most one honeypot machine (named `honeypot` in v1),
decoy vhosts point at the honeypot, real vhosts at real machines.

Close to the static version in `deploy/examples/frontdoor/` — that one
is hand-written and readable; this tool is for when the topology itself
is the thing you want drafted.
