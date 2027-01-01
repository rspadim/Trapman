# PostgreSQL auth routing: PgBouncer between real PostgreSQL and the decoy

One published address (the pooler, loopback `16432`), two backends, and the
*login* decides which one answers: the real app user lands on a real
PostgreSQL 16.8, the weak decoy users land on the honeypot's `postgresql`
listener. The front tool is PgBouncer (`pgbouncer/pgbouncer:1.24.1`, pinned;
index digest `sha256:3d6fbf93c72009fc9ecb3e4b9957974ffca3e66cc2641fc85df8fbc2429bb2ba`,
verified with `docker manifest inspect`). The real server is
`postgres:16.8-alpine` (index digest
`sha256:3b057e1c2c6dfee60a30950096f3fab33be141dbb0fdd7af3d477083de94166c`).

## Run it

```bash
docker compose -f deploy/examples/protocols/postgresql-proxy/compose.yml up -d --build
docker compose -f deploy/examples/protocols/postgresql-proxy/compose.yml ps   # db healthy, pooler up
```

All traffic stays on the Docker networks in `compose.yml` (`frontend`,
`appnet`, `decoynet`); the only published port is the pooler on
`127.0.0.1:16432`. The checks below use the bundled `client` profile
(a `psql` container on `frontend`) — or use a host `psql` against
`127.0.0.1:16432` if you have one. Placeholder passwords are in
`compose.yml` / `userlist.txt`; change them before anything leaves your
machine.

## The four checks

```bash
F="deploy/examples/protocols/postgresql-proxy/compose.yml"

# 1. Real app user -> real PostgreSQL (appdb), write + read works:
docker compose -f $F --profile checks run --rm -e PGPASSWORD=example-app-pw \
  client psql -h pooler -p 6432 -U appuser -d appdb -v ON_ERROR_STOP=1 \
  -c "SELECT version();" \
  -c "CREATE TABLE IF NOT EXISTS demo_routing(id int primary key, note text);" \
  -c "INSERT INTO demo_routing VALUES (1,'via-pooler') ON CONFLICT (id) DO NOTHING;" \
  -c "SELECT * FROM demo_routing;"
# → PostgreSQL 16.8 on x86_64-pc-linux-musl, compiled by gcc (Alpine 14.2.0) …
# → CREATE TABLE / INSERT 0 1 / row:  1 | via-pooler

# 2. Decoy user -> honeypot (postgres db), same pooler address:
docker compose -f $F --profile checks run --rm -e PGPASSWORD=password \
  client psql -h pooler -p 6432 -U root -d postgres \
  -c "SELECT version();" -c "SELECT datname FROM pg_database ORDER BY 1;"
# → PostgreSQL 17.2 on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 13.3.0-6ubuntu2~24.04) …
# → datname: postgres, template1, customs_relay, pricing_export   (invented)

# 3. Right user, wrong password -> refused at the pooler:
docker compose -f $F --profile checks run --rm -e PGPASSWORD=wrong-pw \
  client psql -h pooler -p 6432 -U appuser -d appdb -c "SELECT 1"
# → FATAL:  password authentication failed

# 4. User not in userlist.txt -> refused at the pooler, backend never sees it:
docker compose -f $F --profile checks run --rm -e PGPASSWORD=whatever \
  client psql -h pooler -p 6432 -U nosuchuser -d appdb -c "SELECT 1"
# → FATAL:  password authentication failed        (same client-visible text)
#   pooler log distinguishes it:  no such user: nosuchuser
```

`admin`/`password` to database `postgres` (or `template1`) reaches the same
decoy as check 2. For comparison, the real server answers the same 16.8
version string on a direct `appnet` connection — the pooler changes *who
gets routed where*, not what the real server says.

## The honest routing model

- **Routing key is (user in userlist, database → host), not password
  validity.** `pgbouncer.ini` maps `appdb → db` (real, `appnet`) and
  `postgres`/`template1 → honeypot` (decoy, `decoynet`); no `user=` is
  forced, so the client's user name is passed through. A listed user who
  crosses to the wrong leg still fails — at that backend, with its own
  error shape (e.g. `appuser` to `postgres` gets the honeypot's
  `FATAL: password authentication failed for user "appuser"`; `root` to
  `appdb` gets the real server's user-named FATAL). The backend always
  re-authenticates; the pooler adds a gate, not an oracle.
- **Unlisted users learn nothing.** Anyone not in `userlist.txt` is denied
  by the pooler with the same generic `FATAL: password authentication
  failed` as a wrong password (check 4) — there is no way to probe either
  backend through this address without first being a listed user. The
  decoy surface is exactly the listed weak users (`root`, `admin`).
- **MD5 on both legs (forced, and probed).** Client auth is `auth_type =
  md5` against MD5 hashes in `userlist.txt`. That only works if both
  backends speak MD5:
  - *Real PostgreSQL:* the server runs with
    `-c password_encryption=md5`, and `init-appuser.sql` re-stores the
    entrypoint-created `appuser` password as MD5 on first init. The init
    script is necessary because the image entrypoint creates
    `POSTGRES_USER` on a temporary server that never sees the main
    server's `-c` option — without it the password lands as SCRAM-SHA-256
    (observed in `pg_authid.rolpassword`) and the pooler fails with
    `cannot do SCRAM authentication: wrong password type`. The image's
    `pg_hba` still says `scram-sha-256` for host lines; PostgreSQL falls
    back to MD5 auth for MD5-stored passwords, which is what the pooler
    answers. (`down -v` resets the volume so the init script re-runs.)
  - *Honeypot:* a raw `StartupMessage` probe (no SSLRequest) against the
    listener built with this example's `TRAP_SECRET` returned
    `AuthenticationMD5Password` (`R`, code **5**, 4-byte salt), and direct
    MD5 handshakes confirmed `root`/`password` and `admin`/`password`
    accepted, `root`/`admin123` rejected. So the stored MD5 hashes answer
    both legs and no plaintext password sits at the pooler. Caveat: pick a
    different secret and the listener may answer *cleartext* (code 3)
    instead — an MD5 hash cannot answer a cleartext challenge, so the
    pooler would then need plaintext userlist entries. That is why the
    secret below is fixed.
- **Fixed example secret = deterministic decoy.** `TRAP_SECRET:
  example-postgresql-proxy-fixed-secret-0001` pins the honeypot world:
  same fabricated version (17.2 / Ubuntu gcc string above), same invented
  database names, same MD5 auth method, every restart. Anyone can rebuild
  the same decoy from the public value — correct for a demo, never for a
  real deployment.
- **Demo simplifications, stated plainly:** session pooling (matches the
  honeypot's session-stateful decoy; use transaction pooling for real
  throughput), `server_tls_sslmode = disable` (the honeypot's certificate
  is fabricated/self-signed), no client TLS, and MD5 userlist entries are
  password-equivalent for MD5 auth — treat `userlist.txt` as a secret
  file. The pooler service overrides the image entrypoint because it
  renders `pgbouncer.ini` from env vars and would overwrite the mounted
  config; the binary runs directly on the committed `pgbouncer.ini`.

## Tear down

```bash
docker compose -f deploy/examples/protocols/postgresql-proxy/compose.yml down -v
```

## Evidence (verified live)

- `appuser/example-app-pw` @ `appdb` via PgBouncer → real `PostgreSQL 16.8 … x86_64-pc-linux-musl`; `CREATE`/`INSERT`/`SELECT` roundtrip (`1|via-pooler`).
- `root/password` @ `postgres` via PgBouncer → honeypot `PostgreSQL 17.2 … gcc (Ubuntu 13.3.0…)`; invented `pg_database` rows (`customs_relay`, `pricing_export`).
- `appuser` wrong password → single `FATAL: password authentication failed`; unknown user → pooler-side refusal (`no such user` in pooler log).
- Honeypot auth method for the example's fixed secret: MD5 (R code 5), which the MD5-forced real user matches.
