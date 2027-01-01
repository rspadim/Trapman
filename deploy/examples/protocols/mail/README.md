# Mail: real server + honeypot mail trio

[GreenMail](https://greenmail-mail-test.github.io/greenmail) (pinned
`greenmail/standalone:2.1.19`) as the real service and the honeypot's
`SMTP`/`POP3`/`IMAP` listeners as the decoys, on separate Docker
networks. GreenMail is itself a test/demo mail server — one in-memory
SMTP+POP3+IMAP+API image — which makes it a zero-config stand-in here;
in production the same shape works unchanged with Postfix + Dovecot
behind the same stream front (see *Model notes*).

## Run it

```bash
docker compose -f deploy/examples/protocols/mail/compose.yml up -d --build
```

The image seeds **no user**, so create the demo account through the
GreenMail API (the published loopback API port, or `greenmail:8080`
from any container on `appnet`). Until the API answers, it is still
starting; a `400 "User not found"` for the messages endpoint is the
ready signal:

```bash
# wait until this stops failing to connect, then create alice:
curl -X POST -H "Content-Type: application/json" \
  -d '{"email":"alice@example.test","login":"alice","password":"example-alice-pw"}' \
  http://127.0.0.1:18080/api/user
# → {"login":"alice","email":"alice@example.test"}   (HTTP 200)
```

Two wiring details worth knowing:

- **Port offset.** GreenMail's test setup listens inside the container
  on `3025`/`3110`/`3143` (SMTP/POP3/IMAP), not `25`/`110`/`143`; the
  compose file maps them to loopback `13025`/`13110`/`13143` for host
  checks. From `appnet`, clients use `greenmail:3025` etc. directly.
- **Auth.** The image default passes `-Dgreenmail.auth.disabled`
  (auth off by mere presence of the flag). The compose file overrides
  `GREENMAIL_OPTS` with the same defaults minus that flag, so a wrong
  password is refused like on a real Postfix+Dovecot. (The keystore
  password `changeit` in that override is GreenMail's own demo
  default, kept only so the TLS test setup starts; it guards nothing
  beyond this disposable instance.)

If `25025`/`1110`/`1143` are already taken on the host (e.g. by a
root-compose honeypot), override the decoy host ports:
`MAIL_SMTP_PORT=25026 MAIL_POP3_PORT=1111 MAIL_IMAP_PORT=1144` (the
commands below use the defaults; adjust the port numbers to match).

## Prove which side answered

### Real server (alice / example-alice-pw)

```bash
# Send over STARTTLS with auth (self-signed cert → -k):
curl -k --ssl-reqd --user alice:example-alice-pw \
  --mail-from alice@example.test --mail-rcpt alice@example.test \
  -T message.eml smtp://127.0.0.1:13025/

# Read the same message back over POP3 and IMAP:
curl --user alice:example-alice-pw pop3://127.0.0.1:13110/1
curl --user alice:example-alice-pw 'imap://127.0.0.1:13143/INBOX/;UID=1'

# Wrong password is refused (curl exit 67, no message):
curl --user alice:wrongpass pop3://127.0.0.1:13110/1
```

The subject/body sent over SMTP come back byte-for-byte over both
POP3 and IMAP — that roundtrip is the real path. Verified live:
`Subject: roundtrip-proof-001` / `hello-real-body-001` returned by
POP3 `RETR 1`, IMAP `FETCH UID=1`, and the API
(`GET /api/user/alice@example.test/messages`).

### Honeypot trio (decoy login below)

```bash
# Protocol shapes:
openssl s_client -connect 127.0.0.1:25025        # EHLO → 250-STARTTLS pre-TLS,
                                                 #      250-AUTH PLAIN LOGIN post-TLS
openssl s_client -connect 127.0.0.1:1110         # CAPA → +OK … STLS … IMPLEMENTATION Dovecot
openssl s_client -connect 127.0.0.1:1143         # CAPABILITY → IMAP4rev1 STARTTLS LOGINDISABLED …

# Wrong password is refused in each protocol's own shape:
#   SMTP  535 5.7.8 Error: authentication failed
#   POP3  -ERR [AUTH] Authentication failed.
#   IMAP  a1 NO [AUTHENTICATIONFAILED] Authentication failed
```

The compose file pins a fixed demo `TRAP_SECRET`, which makes the
persona (and its secret-derived decoy password) deterministic: for
world member #1, login `pia_bergman`, the accepted decoy password is
`master2025` (derived in-process via `decoyPw(world, login)` from
`src/mailstore.js` — see
[`docs/specs/mail.md` §1.2](../../../../docs/specs/mail.md); in any
real deployment the secret is random and this password is unknowable
without it). The bait is that it works, on all three surfaces:

```bash
curl --user pia_bergman:master2025 pop3://127.0.0.1:1110/1
curl --user pia_bergman:master2025 'imap://127.0.0.1:1143/INBOX/;UID=1'
# → the invented mailbox (From: Pia Bergman <pia.bergman@tarnwick.localhost> …),
#   not a real user's mail.
```

Mail *submitted* to the decoy SMTP (its one accepted use) is captured
and black-holed, never spooled: `250` queued, mailbox counts unchanged
— the documented giveaway in
[`docs/specs/mail.md` §6](../../../../docs/specs/mail.md).

### Same certificate on SMTP and IMAP STARTTLS

The trio presents one shared, secret-derived mail certificate
(`CN=mail.tarnwick.localhost`, SAN `DNS:mail.tarnwick.localhost`)
whenever a client upgrades. Verify the fingerprints match:

```bash
printf 'QUIT\r\n' | openssl s_client -starttls smtp -connect 127.0.0.1:25025 -showcerts 2>/dev/null \
  | openssl x509 -fingerprint -sha256 -noout
printf 'a1 LOGOUT\r\n' | openssl s_client -starttls imap -connect 127.0.0.1:1143 -showcerts 2>/dev/null \
  | openssl x509 -fingerprint -sha256 -noout
# → both sha256 DE:EC:F1:DC:…:8F (at verification time; it follows
#   TRAP_SECRET/domain, so it changes with different demo settings)
```

### No cross-talk

Verified live: after sending to the decoy SMTP, real alice still has
exactly 1 message (the roundtrip one; POP3 `/2` does not exist), and
the decoy mailbox is untouched — POP3 `STAT` `+OK 438 216497` and
IMAP `STATUS INBOX (MESSAGES 438)` before and after (438 grows with
the date; it is a pure function of the world), with empty IMAP
`SEARCH SUBJECT` results for both the real and the submitted
subjects. Submitting on one side never lands on the other, because
the networks are disjoint and nothing routes between them.

## Putting a front door in front

Mail has no SNI/vhost routing and no auth a stream front could peek
at before TLS, so the front shape remains **stream by port**: a
public `25`/`110`/`143` (or an nginx `stream` block) splices scanners
to the decoy, while the real Postfix+Dovecot stays unpublished on
`appnet` for internal clients. STARTTLS stays end-to-end under that
front — the stream passes ciphertext through, and whichever backend
answers presents its own certificate on upgrade (hence the shared
honeypot mail cert above). There is deliberately no auth-based
router in this example; for protocols where one exists, see
[`tools/mitm/`](../../../../tools/mitm/README.md).

## Model notes

- GreenMail stands in for Postfix+Dovecot: same ports-in-front shape,
  same client dialogues, but an in-memory test server with an API for
  provisioning instead of `useradd`/Dovecot config. Nothing in the
  demo depends on GreenMail specifics beyond the `+3000` port offset
  and the `/api/user` provisioning call.
- Placeholder passwords (`example-alice-pw`, the fixed demo
  `TRAP_SECRET`) are for this loopback lab only — change/secret-manage
  them before anything leaves your machine.
- Differential findings against real servers (Postfix/Dovecot shapes,
  acceptable giveaways) are recorded in
  [`docs/evidence/smtp.md`](../../../../docs/evidence/smtp.md),
  [`docs/evidence/pop3.md`](../../../../docs/evidence/pop3.md) and
  [`docs/evidence/imap.md`](../../../../docs/evidence/imap.md), with
  the design trade-offs in
  [`docs/specs/mail.md`](../../../../docs/specs/mail.md).

## Tear down

```bash
docker compose -f deploy/examples/protocols/mail/compose.yml down -v
```

## Evidence (verified live)

- Real roundtrip: user created via API, mail sent over SMTP+AUTH (STARTTLS, `235 OK`), read back verbatim via POP3 `RETR` and IMAP `FETCH` (subject `roundtrip-proof-001`); wrong password refused on SMTP/POP3.
- Honeypot: EHLO pre-TLS advertises STARTTLS, post-TLS `AUTH PLAIN LOGIN`; POP3 `CAPA` includes `STLS`; IMAP greeting `STARTTLS LOGINDISABLED` pre-TLS; wrong auth → `535 5.7.8` / `-ERR [AUTH]` / `NO [AUTHENTICATIONFAILED]`.
- Decoy login derived in-process from the fixed example secret (`pia_bergman` / generated password) accepted on all three protocols (POP3 `STAT +OK 438 …`, IMAP `MESSAGES 438`).
- Certificate: SMTP STARTTLS fingerprint == IMAP STARTTLS fingerprint (`CN=mail.tarnwick.localhost`).
- Cross-talk: mail submitted to the honeypot never appears in the real mailbox (still exactly 1 message) and vice versa.
