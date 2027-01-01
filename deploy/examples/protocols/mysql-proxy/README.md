# MySQL auth routing: real vs honeypot behind ProxySQL

One published port, two backends. ProxySQL terminates the client login
against its own user table (`proxysql.cnf`) and routes by the
authenticated frontend user:

- `appuser` → hostgroup 0 → real MySQL 8.0.46 (`db`, on `appnet`)
- `root` → hostgroup 1 → honeypot MySQL listener (on `decoynet`)

Neither backend publishes a port. Only ProxySQL's client port is on
loopback (`127.0.0.1:16033`); its admin interface (6032) is not
published at all.

## Run it

```bash
docker compose -f deploy/examples/protocols/mysql-proxy/compose.yml up -d --build
```

(Give MySQL ~20s for first-boot init.) `proxysql.cnf` is hand-written
for this example — there is no generator to re-run. After editing it,
recreate the front door:

```bash
docker compose -f deploy/examples/protocols/mysql-proxy/compose.yml up -d --force-recreate proxysql
```

Passwords are placeholders: `appuser`'s password must match
`MYSQL_PASSWORD` in `compose.yml`, and `root`'s must be the password
the honeypot accepts for `root` (see below).

## Prove which side answered

With a MySQL client on the host:

```bash
# 1. Real user → real server:
mysql -h 127.0.0.1 -P 16033 -u appuser -pexample-app-pw -e "SELECT VERSION(); SHOW DATABASES;"
# → 8.0.46, and appdb among the databases.

# 2. Decoy user → honeypot:
mysql -h 127.0.0.1 -P 16033 -u root -pletmein -e "SELECT VERSION(); SHOW DATABASES;"
# → a different 8.0.x (8.0.40 in the verification run), and the
#   honeypot's invented databases (metrics, billing, … in that run).
#   The exact version/database list is seed-dependent; the contrast
#   with check 1 is the point.

# 3. Known user, wrong password → denied at ProxySQL:
mysql -h 127.0.0.1 -P 16033 -u appuser -pwrongpw -e "SELECT 1"
# → ERROR 1045 (ProxySQL Error: Access denied …)

# 4. Unknown user → denied at ProxySQL, never reaches a backend:
mysql -h 127.0.0.1 -P 16033 -u nosuchuser -pwhatever -e "SELECT 1"
# → ERROR 1045 (ProxySQL Error: Access denied …)
```

No MySQL client on the host? Run a one-shot client container on the
frontend network instead (project/network names default to
`mysql-proxy_appnet` from the folder name):

```bash
docker run --rm --network mysql-proxy_appnet mysql:8.0.46 \
  mysql -h proxysql -P 6033 -u appuser -pexample-app-pw -e "SELECT VERSION(); SHOW DATABASES;"
```

That is how the checks above were verified for this example.

### The decoy password is seed-dependent

The honeypot accepts one seeded weak password per login, derived from
its secret/world seed. In the verification run `root` accepted
`letmein` (checked directly against the honeypot first); other runs
have accepted `admin123` for `root`. If `root` is denied here, find
the accepted password for your instance (a weak-pool password for that
login), put it in the `root` row of `proxysql.cnf`, and recreate
ProxySQL as above — ProxySQL re-authenticates upstream with the same
credentials, so the frontend and backend passwords must be the same
string.

`proxysql.cnf` also defines an `admin` frontend user routed to
hostgroup 1, as a second decoy-login pattern. Caveat, verified live:
the bundled honeypot has no `admin` backend account (its accounts are
`root` plus generated names), so `admin` passes ProxySQL's frontend
check and is then rejected by the honeypot backend with `ERROR 1045`.
`root` is the working decoy login in this build; making `admin` work
end-to-end would need an `admin` account on the honeypot side.

## The routing model, honestly

Routing is decided by ProxySQL's `mysql_users` table, before any
backend sees the connection. ProxySQL verifies the frontend password
locally against that table, then logs into the chosen backend with
the same username/password. Consequences:

- A user who is not in the table (check 4), or a known user with a
  wrong password (check 3), is denied **at the proxy** and never
  reaches either backend. Unknown-user probing is therefore not
  captured by the honeypot — that is the boundary of what ProxySQL
  user-table routing can decide pre-auth: it can only route logins it
  already knows credentials for.
- A login that passes the frontend table is routed by its
  `default_hostgroup`, and only reaches the honeypot if ProxySQL can
  also authenticate upstream with those credentials — which is why
  the decoy row must carry the honeypot's seeded password.
- The monitor is disabled in `proxysql.cnf` (`monitor_enabled=false`):
  it has a single credential pair for all backends, which neither the
  real nor the decoy server shares, so it would only flap both
  servers offline.

If you need unknown-user attempts to reach the decoy, that takes a
different front door (e.g. the port-based stream passthrough in
`deploy/examples/protocols/mysql/`), not user-table routing.

## Tear down

```bash
docker compose -f deploy/examples/protocols/mysql-proxy/compose.yml down -v
```

## Evidence (verified live)

- `appuser` + correct password via ProxySQL → real `8.0.46`, `SHOW DATABASES` includes `appdb`.
- `root` + the instance's seeded decoy password (`letmein` on the verification instance; world-derived, varies by secret) via ProxySQL → honeypot `8.0.40`, invented databases (`metrics`, `billing`, …).
- `appuser` + wrong password and unknown users → `ERROR 1045` from ProxySQL itself, no backend reached.
- Images: `mysql:8.0.46@sha256:7dcddc01…`, `proxysql/proxysql:2.7.1@sha256:cd866337…`.
