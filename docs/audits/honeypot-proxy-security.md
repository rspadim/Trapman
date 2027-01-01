# Security audit — tools/honeypot-proxy

Scope: `gen-proxy.mjs`, `validate-routes.mjs`, `reload.sh`,
`routes.example.json`, `README.md`, `test/honeypot-proxy.test.js`.
Threat model: `routes.json` is LLM-drafted (semi-trusted); generated
`nginx.conf`/`compose.yml` face the internet; `reload.sh` runs on the operator host.
Method: code read, `node --check`, `bash -n`, existing tests (10/10 pass), render-to-memory probes (not deployed). No code changed.

## HIGH

### H1. `cert`/`key` are interpolated raw into nginx.conf — config injection

`validate-routes.mjs:81-86` only requires a non-empty string. `gen-proxy.mjs:122,137` render `ssl_certificate ${cert};` /
`ssl_certificate_key ${key};` verbatim, twice for TLS ports (default server + route). Probe accepted (validator `[]`, rendered):

```json
"cert": "/etc/nginx/certs/a.pem;\n location /dash/ { proxy_pass http://honeypot:9091; proxy_set_header Host localhost; }\n #"
```

That injects a public location proxying the dashboard (9091 checks in
the validator never see it; the dashboard's token/`Host: localhost`
check (`src/dashboard.js:25`) is the only remaining barrier, and the
injected `proxy_set_header Host localhost` satisfies it). A variant
`alias /etc/nginx/certs/` serves the private key. Spaces, tabs,
quotes, `${...}`, `../../` paths are also accepted (breakage/arbitrary
in-container paths). This breaks the "validated spec ⇒ safe render"
promise (`README.md:47-49,148`).

Fix: strict allowlist, e.g. `^/etc/nginx/certs/[A-Za-z0-9][A-Za-z0-9._-]*$`
for both, `cert !== key`, sensible extensions; or renderer takes the
basename and always prefixes `/etc/nginx/certs/`. Add injection tests.

### H2. Streams can raw-proxy TCP to `app:<any port>` — bypasses HTTP routing

`validate-routes.mjs:107-108` checks streams only against the service
allowlist (default `app,honeypot`, `:14`); no kind/port pin.
`gen-proxy.mjs:73-88` renders an unconditional stream `server`, and
`:155-159,179` publishes its listen port on the frontend.
Probes accepted: `{listen:22,to:"app:2375"}`, `to:"app:22"`,
`to:"app:9090"`, rendered as `server app:2375 resolve;` + published
port. If the operator's real `app` container exposes admin/debug/DB
ports on its own network namespace, a crafted spec publishes them
internet-side, bypassing vhost/default-server/TLS/`limit_conn`.
With a widened CLI allowlist, `to:"frontend:443"` also accepted.

Fix: streams must target `honeypot` only by default; extra services
require operator-supplied per-port allowlist (`service:port` pairs via
CLI opts), never `app`/`frontend` by service name alone.

### H3. HTTP upstream *port* is unpinned (service pin only)

`validate-routes.mjs:28-41,73-78` pin real→`app`, decoy→`honeypot`,
and reject port 9091/out-of-range, but any other port passes:
probes `app:2375`, `app:22`, `app:9090` (real) accepted and rendered
raw (`gen-proxy.mjs:107`). An LLM spec can point a public vhost's
HTTP proxy at the real app's internal admin port.

Fix: default port map for HTTP routes (e.g. real `app:[80]`,
decoy `honeypot:[8088]`), extendable only via operator CLI opts.
Apply the same idea to H2 for streams.

## MEDIUM

### M1. Dashboard reachable from sibling containers (shared bridge)

Generated compose defines no networks (`gen-proxy.mjs:161-225`): all services share the default bridge. The honeypot image binds the dashboard on `0.0.0.0` inside the container (`Dockerfile:18`, built by `gen-proxy.mjs:190-194`), so loopback publishing (`:220`, `127.0.0.1:9091:9091`) stops host/internet exposure but not container-to-container reachability: a compromised real `app` (or the frontend, via H1) can reach `honeypot:9091` directly. Token + local-`Host` checks mitigate; they are not isolation. README acknowledges the shared network (`README.md:144-146`) but claims enforcement "by construction" (`:148`).

Fix: two networks — `frontend↔app`, `frontend↔honeypot`; attach
`app` to neither honeycomb network, `honeypot` only to the latter
(host loopback publish still works). Document the residual: frontend
itself can always reach 9091 at L3; config is its control.

### M2. reload.sh: wrong-container discovery, TOCTOU, flag-shaped argument

`reload.sh:19` takes the first `docker compose ps -q frontend` ID from
the *current* directory/project (no project/service-label check,
`head -n 1` hides extra replicas): run elsewhere it can reload
another project's frontend; passed the `app` nginx container it
reloads the wrong service. `:17,26,31` do not reject a leading-dash
`FRONTEND` (quoted, fixed trailing argv — impact is docker-exec flag
confusion/wrong target, not shell injection; no `eval`). `:26-31`
tests then reloads in two execs: the mounted file is host-writable
despite `:ro`, so a manual edit between `nginx -t` and
`nginx -s reload` loads untested config (master re-reads on HUP;
nginx keeps old workers on emerg, hence MEDIUM not HIGH).

Fix: reload by service from the bundle (`docker compose -f <bundle>/compose.yml exec -T frontend ...`),
verify exactly one container with labels
`com.docker.compose.project=honeypot-proxy`/`service=frontend`
(`docker inspect`), reject `FRONTEND` not matching
`^[A-Za-z0-9][A-Za-z0-9_.-]*$`, and test+reload in one exec with a
sha256 of `/etc/nginx/nginx.conf` checked unchanged across the gap
(or reload from an in-container candidate file).

### M3. Upstream-name collisions pass validation, break deployment

`gen-proxy.mjs:31-34` sanitizes `serverName` (`[^a-z0-9]`→`_`), so
`a-b.example.com` and `a.b-example.com` on one listen both render
`upstream v_a_b_example_com_80` (probe: duplicate names). The
validator never checks this (`validate-routes.mjs:58-92`); nginx
rejects duplicate upstreams — fail-closed at `nginx -t`/startup, but
a "validated" spec that cannot deploy, and colliding real/decoy
pairs invite manual "fixes" under pressure.

Fix: validator dedupes rendered upstream names, or renderer uses a
unique deterministic suffix (`v_r<i>_<port>`). Add a collision test.

### M4. Real wildcard vhosts fail open for unlisted subdomains

`DOMAIN` allows `*.example.com` for any kind
(`validate-routes.mjs:10,61`); no wildcard/overlap checks. A real
`*.example.com` route sends *every* unlisted subdomain to `app`
(nginx: exact > wildcard > default), contradicting "anything not
explicitly mapped falls to the decoy" (`README.md:5-6`). Opposite-kind
wildcard+exact overlaps on one listen are accepted silently.

Fix: reject `*.` for `kind:"real"` unless an explicit operator opt-in;
error or warn on wildcard/exact pairs of opposite kinds per listen.

### M5. Private key can land in git in the top-level layout

`tools/honeypot-proxy/.gitignore:1` ignores only `out/`. README
(`:71-74`) suggests copying the bundle to `tools/honeypot-proxy/`,
where `./certs/privkey.pem` (mounted by `gen-proxy.mjs:177`) is not
ignored (root `.gitignore` has `.env` only). Generated files embed
only cert *paths* — no secret values — but committing the key is a
one-step accident.

Fix: add `certs/` and `*.pem`/`*.key` to the bundle `.gitignore`;
state key file mode/placement expectations in README.

## LOW

- **L1 Non-string `serverName` crashes the validator.**
  `validate-routes.mjs:61` regex-coerces, then `:69` calls
  `.toLowerCase()` — probes with array/number/bool/object all throw
  `TypeError` instead of returning errors; the validator CLI calls it
  outside its try block (`:166`) and dumps a stack trace (gen CLI
  catches it, `:283`, still fail-closed). `upstream:["app:80"]` is
  accepted by coercion. Fix: `typeof` checks for
  `serverName`/`upstream`/`to`/`cert`/`key` before regex/lowercase;
  wrap CLI validation.
- **L2 `--out-dir` is unrestricted and follows symlinks.**
  Spec fields are never used as paths (fixed output filenames,
  `gen-proxy.mjs:279-280` — good), but the operator/LLM-supplied
  `--out-dir` (`:245,251-254`, `mkdirSync` recursive, plain
  `writeFileSync`) can overwrite `compose.yml`/`nginx.conf` in any
  writable directory, incl. through a symlinked dir/file. Fix:
  canonicalize, refuse symlink components, optionally require the
  target under cwd or an explicit flag; write via temp+rename.
- **L3 Empty allowlist silently becomes the default.**
  `validate-routes.mjs:22-25`: `--allowlist ,` (or API `[]`) falls
  back to `[app,honeypot]` (probe confirmed). Fix: distinguish
  "not supplied" from "supplied empty"; supplied-empty denies all
  (CLI: exit 2).
- **L4 Assorted validation slack.** No size/count caps
  (routes/streams/decoyPorts) — huge specs render huge configs;
  domain labels >63 chars and leading/trailing hyphens accepted
  (`:10`); `cert===key` and whitespace-only certs accepted (`:81-86`,
  subsumed by H1 fix); `cert`+`key` with `tls` absent pass silently
  and render nothing (dead config); decoy `proto:"udp"` may reuse a
  frontend TCP port number (`:130` checks TCP only — legal in
  compose, but confusing); stream blocks have no `limit_conn`
  (`gen-proxy.mjs:81-88`); TLS default server reuses the *first* TLS
  route's cert (`:118,122`), presenting e.g. the real cert to
  unknown-SNI probes.

## Test gaps (`test/honeypot-proxy.test.js`)

Validator tests (`:18-80`) cover duplicates, service pin, 9091 in three positions, cert presence, stream collision/unknown-service — but not: cert/key injection or path charset, stream→`app`, upstream port pinning, upstream-name collisions, wildcard semantics, non-string types, `--allowlist` empty. Render tests (`:82-111`) are regex assertions only — no `nginx -t`, no `docker compose config`. `reload.sh` has no tests. Add negative tests for L1/H1–H3/M3–M4 first; the probes above are ready-made cases.

## Verified not vulnerable (probes rejected)

- `serverName`: newline, `;`, space, `}`, uppercase, underscore,
  trailing dot, `*.com`, bare `_` — anchored `DOMAIN` (`:10`) holds.
- `upstream`/`streams[].to`: `;`/newline/space suffixes, uppercase
  service, `app:0`, `app:65536`, huge ports; `09091` correctly
  detected as 9091. String/float/bool/null/negative `listen` and
  decoy ports rejected; `tls` non-boolean rejected.
- Dashboard 9091 direct: blocked as upstream, listen, stream
  listen/target, and decoy host/container port (tcp and udp).
  Compose renders it only as hardcoded `127.0.0.1:9091:9091`
  (`gen-proxy.mjs:220`); no spec field reaches compose except
  validated integers and the `tcp|udp`/`loopback|external` enums —
  images, `network_mode`, `extra_ports`, env are not spec-controlled.
- Routing defaults: explicit `default_server` per HTTP listen port
  rendered (`gen-proxy.mjs:117-131`), including empty-routes
  fallback to port 80 decoy; stream/HTTP listen collisions rejected.
- `reload.sh` quoting is correct and `nginx -t`-gated (modulo M2);
  host tool never reads cert/key files (paths only, in-container).
