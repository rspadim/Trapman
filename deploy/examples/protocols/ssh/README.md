# SSH: real OpenSSH behind sshpiper + honeypot SSH listener

A stock OpenSSH server (linuxserver/openssh-server, pinned) as the real
service and the honeypot's SSH listener as the decoy, with
[sshpiper](https://github.com/tg123/sshpiper) in front routing by
downstream username + public key: the demo operator lands on the real
sshd, everyone else is forwarded to the decoy. One published address,
two completely different backends — that contrast is the lesson.

## Model notes

- sshpiper is the only service on both networks (`appnet` + `decoynet`);
  the real sshd sits on `appnet` only, the honeypot on `decoynet` only.
- Routing lives in `sshpiper.yaml` (the `yaml` plugin of sshpiperd
  v1.6.4, config shape verified against `--help` / plugin docs):
  user `ops` whose public key matches the mounted `authorized_keys`
  → real sshd, authenticated upstream by sshpiper with the mounted
  demo private key; any other username → catch-all pipe to the
  honeypot with the client's password forwarded unchanged.
- In production neither backend publishes a port: sshpiper's front
  port is the only door. The `12223`/`12224` loopback publishes in
  `compose.yml` exist only for the direct-contrast checks below.
- No `known_hosts` is configured, so sshpiper does not verify upstream
  host keys — tolerable only on these isolated networks. Pin
  `known_hosts` per pipe before anything leaves your machine.
- sshpiper's own host key is generated inside its container; clients
  will see a host-key warning on first connect, as with any new sshd.

## Run it

1. Generate the demo keypair (never commit the private key):

   ```bash
   ssh-keygen -t ed25519 -f demo_id_ed25519 -N "" -C ssh-routing-demo
   ```

2. Export the public key (bash; PowerShell: `$env:SSH_DEMO_PUBLIC_KEY = Get-Content demo_id_ed25519.pub -Raw`):

   ```bash
   export SSH_DEMO_PUBLIC_KEY="$(cat demo_id_ed25519.pub)"
   ```

   On Windows with Docker Desktop, file-permission checks on bind
   mounts are relaxed via `--no-check-perm` in `compose.yml`; on Linux
   you may drop that flag and `chmod 400 demo_id_ed25519 sshpiper.yaml`.

3. Bring the stack up:

   ```bash
   docker compose -f deploy/examples/protocols/ssh/compose.yml up -d --build
   ```

## Prove which side answered

```bash
# 1. Real server through sshpiper (ops + demo key -> real sshd):
ssh -i demo_id_ed25519 -o IdentitiesOnly=yes -p 12222 ops@127.0.0.1 whoami
# → ops
ssh -i demo_id_ed25519 -o IdentitiesOnly=yes -p 12222 ops@127.0.0.1 hostname
# → the real container's hostname (a long hex id), not a decoy persona.

# 2. Everyone else -> honeypot. A password attempt as any other user
#    (or as ops WITHOUT the key) is forwarded to the decoy listener and
#    refused there. With -v you can tell the front door apart from the
#    decoy itself: sshpiper answers with its own banner and a reduced
#    method list; direct to the decoy port the honeypot's own banner
#    and fuller method list show:
ssh -v -o BatchMode=yes -p 12222 randomuser@127.0.0.1 whoami
# → remote software version SSHPiper ...
#   Permission denied (password,publickey).
ssh -v -o BatchMode=yes -p 12224 randomuser@127.0.0.1 whoami
# → remote software version OpenSSH_9.6p1 ...
#   Permission denied (publickey,password,keyboard-interactive).
# Submitting an actual (wrong) password through sshpiper's pipe gets
# the same refusal from the decoy — e.g. supply one non-interactively
# with SSH_ASKPASS_REQUIRE=force and an askpass helper that echoes a
# decoy password; the honeypot only opens its decoy shell to its own
# seeded credential, never to a guess.

# 3. Fronting did not disturb the backend — real sshd directly:
ssh -i demo_id_ed25519 -o IdentitiesOnly=yes -p 12223 ops@127.0.0.1 whoami
# → ops
```

Ports are overridable: `SSH_FRONT_PORT`, `SSH_REAL_PORT`,
`SSH_DECOY_PORT`. The demo key files must exist before `up` (they are
bind-mounted into sshpiper); delete `demo_id_ed25519` when done.

## Tear down

```bash
docker compose -f deploy/examples/protocols/ssh/compose.yml down -v
rm demo_id_ed25519 demo_id_ed25519.pub   # the demo private key goes with it
```

## Evidence (verified live)

Through sshpiper on the published loopback port:

1. `ops` + demo key → real sshd: `whoami` → `ops`, `hostname` → the real container's id.
2. Any other user → honeypot SSH: `Permission denied (password,publickey)` after auth attempts; banner differs by layer (`SSHPiper` at the front, `OpenSSH_9.6p1` direct to the decoy).
3. Direct to the real sshd (its own loopback port) still returns `ops` — routing at the front did not disturb the backend.
