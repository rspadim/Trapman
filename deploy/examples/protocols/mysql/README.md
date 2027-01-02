# MySQL: real server + honeypot listener

A stock MySQL 8.0 (pinned) as the real service and the honeypot's MySQL
listener as the decoy, on separate Docker networks. Same client, two
ports, two completely different backends — that contrast is the lesson.

## Run it

```bash
docker compose -f deploy/examples/protocols/mysql/compose.yml up -d --build
```

(Give MySQL ~20s for first-boot init.)

## Prove which side answered

```bash
# Real server (appuser / example-app-pw from compose.yml):
mysql -h 127.0.0.1 -P 3307 -u appuser -pexample-app-pw -e "SELECT VERSION(); SHOW DATABASES;"

# Decoy (wrong password is refused in native shape):
mysql -h 127.0.0.1 -P 23306 -u root -pwhatever -e "SELECT 1"   # ERROR 1045

# Decoy with a seeded weak password — the bait is that it works:
mysql -h 127.0.0.1 -P 23306 -u root -padmin123 -e "SHOW DATABASES;"
# → the invented databases (sales, appdb, …), not the real ones.
```

Decoy passwords are derived from the honeypot's world secret, so they are not reproducible
across fresh volumes — the mysql-proxy example pins a fixed secret for exactly this reason;
here the seeded weak passwords simply vary by instance (check the honeypot log for accepted
decoy logins). Change the placeholder passwords before anything leaves your machine;
both services here are demos.

## Putting a front door in front

MySQL has no SNI/vhost routing, so a front door chooses by **port**:

- Public `3306` → honeypot (stream passthrough, or publish the decoy
  directly as here). Scanners meet the fake server.
- Real MySQL stays on `appnet` with no published port; internal clients
  reach it directly (container DNS name) or through ProxySQL if you
  want one public address with auth capture — ProxySQL is the existing
  tool for that job (it terminates client auth and re-authenticates
  upstream), the same pattern `tools/mitm/README.md` maps for the
  other auth protocols.

What *not* to do: point the public port at the real server and the
decoy at a high port "for realism" — scanners find the real one first
and the decoy teaches you nothing.

## Tear down

```bash
docker compose -f deploy/examples/protocols/mysql/compose.yml down -v
```

## Evidence (verified live)

- Real (`appuser` correct): `VERSION()` → `8.0.46`, `appdb` present.
- Honeypot (wrong password): `ERROR 1045 (28000): Access denied` — native shape.
- Honeypot (seeded weak password, e.g. `root`/`admin123` class): login succeeds into invented databases (`sales`, `appdb`, …), never the real ones.
- Differential vs MySQL 8.0.46: greeting version differs cosmetically (world-derived); authed bad SQL is byte-identical (`1064 … near 'SELEC BADSQL'`).
