# Mail: Dovecot proxy front routing per user to GreenMail or the honeypot

One published address (`127.0.0.1:11443` → Dovecot IMAP), two backends, and
the **userdb decides the backend**: after the front accepts a password,
Dovecot's `imap-login` proxies the session to that user's IMAP server and
logs in there with the same client-supplied credentials.

| Front user | Password (lab placeholder) | Backend | What you see |
|---|---|---|---|
| `alice@example.test` | `alice-lab-pw` | GreenMail IMAP (`greenmail:3143`) | the seeded GreenMail message |
| `milan.novak` | `changeme1` | honeypot IMAP (`honeypot:143`) | honeypot folders INBOX/Sent/Trash |

Pinned images: `greenmail/standalone:2.1.19`
(`sha256:9828726bf372…`), `dovecot/dovecot:2.3.21.1` (`sha256:547d28f9a893…`),
`curlimages/curl:8.11.1` for the client (`sha256:c1fe1679c34d…`), honeypot
built from the repo root. Only the front publishes a port, on loopback;
GreenMail and the honeypot publish nothing. All traffic below is
Docker-internal or loopback.

## Run

```sh
docker compose -f deploy/examples/protocols/mail-director/compose.yml config -q
docker compose -f deploy/examples/protocols/mail-director/compose.yml up -d --build
docker exec hp-mail-director-dovecot-1 doveconf -n   # front config parses
```

Seed Alice in GreenMail, from the client container (REST create, then one
SMTP delivery to her):

```sh
docker compose -f deploy/examples/protocols/mail-director/compose.yml run --rm client sh -c \
  'curl -s -X POST http://greenmail:8080/api/user -H "Content-Type: application/json" \
   -d "{\"login\":\"alice@example.test\",\"email\":\"alice@example.test\",\"password\":\"alice-lab-pw\"}"'
docker compose -f deploy/examples/protocols/mail-director/compose.yml run --rm client sh -c \
  'printf "Subject: Seeded GreenMail mail (alice)\r\nFrom: sender@example.test\r\nTo: alice@example.test\r\n\r\nHello alice, this seed lives only in GreenMail.\r\n" \
   | curl -s --url smtp://greenmail:3025 --mail-from sender@example.test --mail-rcpt alice@example.test -T -'
```

## Checks (verified outputs, trimmed)

1. **Alice via the front → real GreenMail mailbox.**
   `curl -s -u alice@example.test:alice-lab-pw imap://127.0.0.1:11443/INBOX --request "SELECT INBOX" --request "FETCH 1:* (ENVELOPE BODY[HEADER.FIELDS (SUBJECT)])"`
   → `* 1 FETCH … ENVELOPE (… "Seeded GreenMail mail (alice)" …)` (same via
   `imap://dovecot:143/…` from the client container).
2. **Honeypot-routed user via the front → decoy mailbox.**
   `curl -s -u milan.novak:changeme1 imap://127.0.0.1:11443/INBOX --request 'LIST "" *'`
   → INBOX, Sent, Trash; FETCH shows honeypot mail (e.g. "Restart on
   Sunday", from Milan Novak) and **no** GreenMail seed subject.
3. **Alice, wrong password →** `< A002 NO [AUTHENTICATIONFAILED] Authentication failed.`
4. **Alice direct to GreenMail still works** (fronting changed nothing):
   from the client on appnet, `imap://greenmail:3143/INBOX` FETCH shows the
   same seeded subject.

## Where `milan.novak` / `changeme1` come from

The honeypot IMAP only accepts logins its world resolves, so the
honeypot-routed ("bob") user cannot literally be named `bob`. With the
fixed `TRAP_SECRET` in compose.yml and `TRAP_COMPACT=1`, boot the world
in-process from a throwaway Temp script (repo imported read-only):

```js
import { loadConfig } from './src/config.js';        // paths per your checkout
import { makeSeed } from './src/seed.js';
import { makeWorld } from './src/world.js';
import { makeMailStore, decoyPw } from './src/mailstore.js';
const secret = 'mail-director-lab-secret-32chars-minimum!!';   // = compose.yml
const cfg = loadConfig({ TRAP_COMPACT: '1', TRAP_SECRET: secret });
const world = makeWorld(makeSeed(secret), cfg);
const store = makeMailStore(world, { cfg });
const p = world.member('mail', 1, 'mail', 'user', 1);          // milan.novak
console.log(store.resolveLogin(p.login) ? decoyPw(world, p.login) : 'unresolved');
// -> changeme1
```

Change the secret and both this password and the seed mailbox change.

## Honest model, and the simplifications in this lab build

- **The routing tool is Dovecot itself** (imap-login proxy + per-user
  destinations), not custom code. No separate *director* service is
  deployed: with one front and two backends, the per-user destination in
  the front's passwd-file (`dovecot/users`) is the whole routing table —
  a director only earns its keep when many fronts spread users across
  many backends.
- Dovecot 2.3 quirk worth knowing: the fields `imap-login` consumes from
  the passdb result are `proxy`/`host`/`port` (plus `starttls` below);
  `proxy_mbox_host`/`proxy_mbox_port` are carried through the userdb
  stage (`userdb_proxy_mbox_*` in the file, visible via `doveadm user`).
  Both spellings are committed so the routing intent is greppable.
- **Proxy auth is pass-through**: the front checks the passwd-file, then
  presents the *same* client password to the backend. Hence both
  passwords in `dovecot/users` must match their backend accounts
  (Alice's GreenMail password; Milan's derived decoy password).
  Plaintext passwords + `disable_plaintext_auth = no` are lab-only
  (see `dovecot/conf.d/10-auth.conf`).
- **TLS asymmetry**: the honeypot advertises `LOGINDISABLED` until
  STARTTLS, so Milan's destination carries `starttls=yes` and the front
  upgrades that one backend hop. Its deterministic self-signed cert is
  `CA:FALSE`, which OpenSSL/Dovecot cannot pin as a CA anchor, so this
  lab sets `ssl_client_require_valid_cert = no` on the isolated decoynet
  only (expected cert fingerprint for the fixed secret:
  `FA:BE:B6:CC:A8:C2:14:D7:5B:86:E3:88:E9:DD:2F:30:A6:76:AB:A4:6A:49:26:A3:17:92:04:9D:6D:3E:C3:09`;
  verify out-of-band with `openssl s_client -starttls imap` from the
  front container). The front itself serves plain IMAP (`ssl = no`) —
  a real deployment terminates TLS at the front. GreenMail is proxied
  plain inside appnet.
- **SMTP submission fronting is NOT included.** This example routes IMAP
  *reading* only; the seed SMTP delivery goes straight to GreenMail.
  The submission-side story is Postfix transport maps in front of the
  same two backends — a different example, not this one.

## Teardown

```sh
docker compose -f deploy/examples/protocols/mail-director/compose.yml down -v
```

## Evidence (verified live)

Via the Dovecot front (`:11443`):

1. `alice` (routed to GreenMail) → `LIST INBOX/Sent/Trash`, `FETCH` returns the seeded message (`Seeded GreenMail mail (alice)`).
2. `milan.novak` (routed to the honeypot, credentials derived in-process from the fixed secret) → honeypot folders, `FETCH` returns a honeypot letter (`Restart on Sunday`), seed subject absent.
3. `alice` wrong password → `NO [AUTHENTICATIONFAILED]`.
4. Direct to GreenMail (`greenmail:3143`) still returns the same seed — fronting did not disturb the real backend.
