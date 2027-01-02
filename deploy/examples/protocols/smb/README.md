# Samba/SMB: real Samba server + honeypot SMB listener side by side

A real Samba server (official Samba container image, pinned by digest)
and the honeypot's SMB listener on segmented networks. Neither backend
is reachable from the other; the only published port is the honeypot's,
on loopback `127.0.0.1:14445`, as the decoy surface. There is **no
front door** in this example — see "Front shape" below for why, and why
the split is by port/network only.

| Service | Image | Network | Published? |
|---|---|---|---|
| `samba` | `quay.io/samba.org/samba-server@sha256:d987f083…` (index) | `appnet` (alias `samba`) | no |
| `honeypot` | repo-root build, `HP_PROTOCOLS=smb` | `decoynet` (alias `honeypot`) | `127.0.0.1:14445` → 445 |
| `client` | `quay.io/samba.org/samba-client@sha256:5b3cebdb…` (index) | both | no (profile `checks`) |

About the image name: there is no `sambaorg/samba` repository on Docker
Hub (verified 2027-01-01 — the tags/manifest API returns 401
"repository does not exist or may require login"). The Samba project's
own container images (samba-in-kubernetes/samba-container) are published
at `quay.io/samba.org/`. Their tags are floating only (`latest`,
`default-fedora-any`, …; no exact-version tags), so both images are
pinned by the multi-arch index digest of `default-fedora-any`, verified
with `docker buildx imagetools inspect` / `docker manifest inspect`
before pulling:

- server index `sha256:d987f0832cb63baf01f4db9aa5f576600050dcd9af4c3dded7940af6527296f8`
  (amd64 child `sha256:e289bb59…3375`), Samba **4.25.3**;
- client index `sha256:5b3cebdbdb5f16afd708ffa4dc0d1c7764f95305b57a38f82ac816a3adef1bb1`
  (amd64 child `sha256:6c226436…0fbf`), Samba **4.25.3**, ships
  `smbclient` — no packages are installed at runtime, and no service
  here contacts anything outside the Docker networks / loopback.

The real server runs the image's own entrypoint (`samba-container run
smbd`, per the image default) with a sambacc config supplied inline as
a compose `configs:` entry: standalone server mode, one share `EXPORT`
at `/export`, one user `smbuser`. The password in `compose.yml`
(`example-smb-pw`) is a labelled local-demo placeholder — change it
before anything leaves your machine. On start the seed step writes
`/export/hello.txt` (`hello from real samba\n`) into the volume;
re-running recreates the fixture.

The honeypot runs with `TRAP_COMPACT=1`, `TRAP_CONTENTSTORE=1` and a
fixed example `TRAP_SECRET` (same convention as the other examples):
that pins its world — host persona, user pool, seeded weak passwords
and share names (`Shared`, `Data`, `Transfer` for this secret) —
deterministically. A real deployment uses a private, high-entropy
secret, which makes the decoy world unguessable.

## Run it

```bash
docker compose -f deploy/examples/protocols/smb/compose.yml up -d --build
```

No host `smbclient`? Use the `client` service (profile `checks`) on
both networks — every command below is shown in that form, with the
equivalent host form against `127.0.0.1:14445` noted for the honeypot.

## Prove which side answered

Real server (Samba 4.25.3, anonymous enumeration lists the share):

```bash
docker compose -f deploy/examples/protocols/smb/compose.yml --profile checks run --rm client \
  smbclient -L //samba -N
# → Anonymous login successful
#     IPC$   IPC   IPC Service (Samba 4.25.3)
#     EXPORT Disk

# Correct login: directory lists the seeded file, get returns it verbatim
… run --rm client bash -c "smbclient //samba/EXPORT -U 'smbuser%example-smb-pw' \
     -c 'dir; get hello.txt /tmp/hello.txt' && cat /tmp/hello.txt"
# → hello.txt … 22 bytes
# → hello from real samba

# Wrong password → rejected by the real server itself
… run --rm client smbclient //samba/EXPORT -U 'smbuser%wrongpassword' -c dir
# → session setup failed: NT_STATUS_LOGON_FAILURE   (exit 1)
```

Honeypot (negotiates fine with a current client — see the differential
note below — then diverges exactly where a decoy should):

```bash
… run --rm client smbclient -L //honeypot -N
# → RPC fault code DCERPC_NCA_S_UNSUPPORTED_TYPE …   (share enumeration
#   over RPC is intentionally not faked)
# → Anonymous login successful, empty share list, SMB1 disabled

… run --rm client smbclient //honeypot/Shared -N -c dir
# → Anonymous login successful
# → tree connect failed: NT_STATUS_ACCESS_DENIED    (guest gets no tree)

# The real server's credentials mean nothing here:
… run --rm client smbclient //honeypot/EXPORT -U 'smbuser%example-smb-pw' -c dir
# → session setup failed: NT_STATUS_LOGON_FAILURE
```

From the host, the operator-side equivalent reaches the same listener
through the published loopback port:
`smbclient -p 14445 -L 127.0.0.1 -N` (any local `smbclient` works;
nothing in this example installs one on the host).

### Decoy credentials: what was verified, and what was not

The honeypot seeds weak passwords per user (`word + 0..99`,
`src/net/smb.js`) and verifies session-setup proofs cryptographically
for those seeded users — an in-process/derived credential is
`hhaas0 / Office41` for this example's fixed `TRAP_SECRET` (derivable
in-process via `makeWorld(makeSeed(secret), cfg)` +
`__internals.weakPasswordFor(world, login)`, the same helpers the unit
tests use). **Honest live result of that run (pre-NTLMv2-identity fix;
superseded by the 2027-01-02 update under "Evidence" below):** with
the stock `smbclient` 4.25.3 above, that credential — and the real
server's password, and a plainly wrong password — all got the same
`NT_STATUS_LOGON_FAILURE` shape; including with `-m SMB2`, signing
off, and SPNEGO disabled. So in that run: negotiate + anonymous
session setup worked with a current client, but a stock-client login
with a decoy credential did **not** succeed. Treat decoy-credential
login via stock clients as not demonstrated *in that run*; the
failure shape above is the recorded result of that run, and the
current mechanism (server accepts the correct decoy credential,
stock client then refuses our unsigned responses) is documented in
`docs/evidence/smb.md`.

Differential note (from the audit history): older `smbclient` versions
negotiated with the honeypot with no help; the then-current 4.23 client
initially failed negotiation until a fix landed in the honeypot's
Type2/negotiate shape. Verified again here with 4.25.3: the honeypot
now negotiates SMB 3.1.1 correctly (default client dialect range
succeeds end to end through anonymous session setup).

### Cross-talk check

Files stay on their own side. `put`/`get` on the real `EXPORT` works
(writeable share), and that file is not visible on the honeypot; the
honeypot's shares are read-only decoys, and anonymous tree connects
there are refused (`NT_STATUS_ACCESS_DENIED`), so there is nothing to
put into from the other side either:

```bash
… run --rm client bash -c "echo crosstalk-real > /tmp/x.txt && \
  smbclient //samba/EXPORT -U 'smbuser%example-smb-pw' -c 'put /tmp/x.txt crosstalk.txt'"
# → putting file /tmp/x.txt as \crosstalk.txt   (visible on real EXPORT only)
```

## Front shape

**Two ports is the whole design here:** the real smbd stays unpublished
on `appnet` for internal clients (by DNS name `samba`), and the
honeypot's SMB listener is the only published surface (loopback demo
port in this example; the public 445 in a real deployment). No proxy
sits between them deciding per-login, because none can (below).

**Stream by port only — no auth routing exists for SMB, and none is
faked here.** Unlike Redis/MySQL-style plaintext auth, SMB2/3 session
setup is bound to NTLM/SPNEGO proofs and (by default) message signing:
a transparent front door cannot learn whether a credential is correct
without terminating the session crypto, and splicing a signed session
between two backends is not a thing. If one address must serve both
sides, the honest shapes are: stream by port (this example's model —
pick the backend per listening port), or a fully terminating SMB proxy
that re-originates authentication to a real backend (a different
product, with its own trust implications). The honeypot listener is
placed on `decoynet`, published on loopback as the decoy surface; the
real server stays unpublished on `appnet`.

## Tear down

```bash
docker compose -f deploy/examples/protocols/smb/compose.yml down -v
```

## Evidence (verified live)

- Real (Samba 4.25.3): anonymous `-L` lists `IPC$` + `EXPORT`; correct login `get hello.txt` → `hello from real samba` (22 B); wrong password → `NT_STATUS_LOGON_FAILURE`.
- Honeypot: negotiates SMB 3.1.1 with the current client (post-fix; anonymous `-L` reaches the documented RPC share-enumeration fault); guest tree → `NT_STATUS_ACCESS_DENIED`; the real credentials and an in-process-derived decoy credential were both refused by the stock client in this run — recorded as-is, see the differential notes in `docs/evidence/smb.md`. Update 2027-01-02: the refusal mechanism is now pinned to the client's signature check on our unsigned responses (the server accepts the correct decoy password; wrong passwords still draw `LOGON_FAILURE`) — see `docs/evidence/smb.md`.
- Cross-talk: a file put on the real share is visible only there; honeypot shares refused the put.
