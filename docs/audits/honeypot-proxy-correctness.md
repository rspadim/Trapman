# Audit: honeypot-proxy correctness/robustness (tools/honeypot-proxy)

Scope: `gen-proxy.mjs`, `validate-routes.mjs`, `reload.sh`, `routes.example.json`,
`test/honeypot-proxy.test.js`. Method: temp specs rendered to a temp dir (repo
untouched except this report), `nginx -t` in `nginx:alpine` (1.31.11) for edge
specs, `docker compose config`, CLI probes, a stub-`docker` harness for reload.sh.

Snapshot note: files were edited by a concurrent session mid-audit (~12:42-12:43
local). Findings are against the end snapshot (`gen-proxy.mjs` sha256 `490b72d8…`,
`validate-routes.mjs` `a05a300a…`, `reload.sh` `9b0a3c70…`); several audit-start
criticals were fixed concurrently — see "Verified OK / fixed" at the end.

## High

### H1. Empty spec + `decoyPorts` hostPort 80 double-binds the host port
- Refs: `validate-routes.mjs:158` (`frontendPorts` from routes/streams only),
  `gen-proxy.mjs:63` and `:161` (both fall back to port 80 when routes+streams empty).
- Repro: `{"version":1,"decoyPorts":[{"hostPort":80,"containerPort":8088}]}` →
  validator `[]`; compose publishes frontend `"${HP_BIND:-127.0.0.1}:80:80"` AND
  honeypot `"${HP_BIND:-127.0.0.1}:80:8088"`. `docker compose config -q` passes;
  `up` fails (host port 80 already allocated). Same hole only when both lists empty.
- Fix: validator adds 80 to `frontendPorts` when routes and streams are both empty,
  and/or renderer publishes nothing when `frontendPorts` is empty (nginx still
  listens 80 inside the container, unpublished).

### H2. Valid long `serverName` (>64 chars) renders nginx that fails `nginx -t`
- Refs: `validate-routes.mjs:10` (no label/total length limits), `gen-proxy.mjs:95-104`
  (http block has no `server_names_hash_bucket_size`).
- Repro: 253-char name (63-char labels — valid DNS), single real route on 80 →
  validator `[]`; `nginx -t`: `emerg: could not build server_names_hash, you should
  increase server_names_hash_bucket_size: 64`.
- Fix: add `server_names_hash_bucket_size 256;` to the http block; also validate
  label 1-63 chars / total ≤253 in DOMAIN.

### H3. reload.sh explicit-container argument is broken (regression in snapshot)
- Refs: `reload.sh:20` (`FRONTEND="${1:-${FRONTEND:-frontend}}"`), `reload.sh:26`
  (`docker compose ps -q "${FRONTEND}"` treats the value as a *service* name);
  documented usage `reload.sh:10-12`, `README.md:122` (`<frontend-container>`).
- Repro (stub docker): with container `myfrontend`/`aaa111` existing,
  `reload.sh myfrontend` → `expected exactly one 'myfrontend' container … found 0`,
  exit 1. Only the no-arg service path works.
- Fix: if `$1`/`FRONTEND` is given, treat it as a container: `docker inspect` it,
  require label `com.docker.compose.service=frontend` (logic already at `:33-37`)
  and skip the `ps -q` lookup; keep service lookup only for the default.

## Medium

### M1. Non-atomic, unconditional overwrite of the output pair
- Refs: `gen-proxy.mjs:311-313` (`mkdirSync`, then `writeFileSync(compose)`,
  then `writeFileSync(nginx)`); `README.md:76-78` tells operators to hand-edit the
  rendered compose placeholder `app` service.
- Repro: pre-create `out/nginx.conf` as a directory with sentinel `compose.yml` →
  exit 1 `EISDIR`, but sentinel compose already overwritten: new compose + stale/
  missing nginx.conf (inconsistent bundle; a torn write also corrupts in place).
  Re-running gen after editing the placeholder app silently discards that edit.
- Fix: write both files to temp names in out-dir, fsync, rename both (compose
  last); refuse to overwrite existing files without `--force` (or back up to `.bak`).

### M2. Custom `--out-dir` silently produces a wrong honeypot build context
- Refs: `gen-proxy.mjs:193-197` (hardcoded `context: ../../..`, assumes
  `tools/honeypot-proxy/out` depth); CLI accepts any `--out-dir` (`:271-274`).
- Repro: render example to a temp dir → `docker compose config` resolves build
  context to the temp parent (`…\Temp`) — no Dockerfile there; `up --build` fails.
  `test/honeypot-proxy.test.js:108` asserts the constant, enshrining the bug.
- Fix: emit `path.relative(outDir, repoRoot)` computed from `HERE` (`:256`), or
  fail/warn when out-dir depth ≠ expected; update the test to assert the resolved path.

### M3. `--allowlist` replaces (not extends) defaults — surprising breakage
- Refs: `validate-routes.mjs:22-28` (explicit list replaces `DEFAULT_ALLOWLIST`),
  `gen-proxy.mjs:275-279`.
- Repro: `--allowlist sshd` on a spec with a real `app` route →
  `service app not in allowlist [sshd]`. Empty-list deny-all is now correct
  (`:27`, CLI guards), but replace-semantics are undocumented (`README.md:43`).
- Fix: union the CLI/API list with `[app, honeypot]` for HTTP routes (streams
  already have `--stream-allow`), or state replace-semantics in usage + error text.

### M4. cert/key without `tls:true` are silently ignored (plain HTTP served)
- Refs: `validate-routes.mjs:112-115` (pair present + tls absent/false passes),
  `gen-proxy.mjs:137-139,156` (cert/key and certs mount only rendered if `tls`).
- Repro: route `{listen:443, upstream:"app:80", cert:…pem, key:…pem}` (no tls) →
  errors `[]`; renders `listen 443 default_server;` plain HTTP, 0 ssl_certificate
  lines, no certs volume. Operator typo (`tls` misspelled/omitted) fails open to HTTP.
- Fix: error when cert/key present and `tls !== true` ("cert/key require tls:true").

### M5. reload.sh residual TOCTOU; misleading failure messages
- Refs: `reload.sh:39-50` (sha before/after `nginx -t`, then reload in a separate
  exec — file changed between sha check `:44` and master processing the signal at
  `:50` is loaded untested; M1's non-atomic writes widen this).
- Also: stopped/absent frontend — `ps -q` may return the stopped id, then `:39`
  `docker exec sha256sum` dies under `set -e` with a raw docker error; if `-t`
  itself fails to exec, `:41` falsely claims "previous config still running".
- Fix: single exec gate — `docker exec <cid> sh -c 'test "$(sha256sum …)" = "$SHA" && nginx -s reload'`;
  check `{{.State.Running}}` after discovery and say "container not running".

### M6. reload.sh is not executable in git
- Ref: `git ls-files -s tools/honeypot-proxy/reload.sh` → `100644 …` (blob updated,
  mode not). Fresh-clone `../reload.sh` (`README.md:122`) → Permission denied on Linux.
- Fix: `git update-index --chmod=+x tools/honeypot-proxy/reload.sh`.

### M7. README stale vs. snapshot semantics
- Refs: `README.md:33` (wildcards "allowed" — real wildcards now banned,
  `validate-routes.mjs:72-74`, decoy-wildcard overlap rule `:123-132` undocumented);
  `README.md:38,43-45` (allowlist suffices for streams — `--stream-allow` now
  required, `validate-routes.mjs:150-152`); no mention of `--upstream-ports`,
  `--stream-allow`, or network segmentation (`gen-proxy.mjs:182,229-243`).
- Fix: one README pass aligning spec table, CLI flags, reload usage (with H3).

## Low

### L1. Case-sensitivity false rejects; compose-valid names refused
- Refs: `validate-routes.mjs:10` (lowercase-only DOMAIN — `Example.COM` rejected;
  the `.toLowerCase()` dup key at `:82` is dead code), `:11` (service regex rejects
  `my_app:22` and uppercase, both valid compose service names), `:57,75,166-168`
  (`TCP`/`UDP`/`LOOPBACK`/`Decoy` rejected). `proto:""` silently becomes tcp (`:166`).
- Fix: lowercase-normalize proto/bind/kind and serverName at render; accept
  `[a-zA-Z0-9._-]` services (lowercasing not needed — nginx/compose handle case).

### L2. Hyphen-edge (and otherwise DNS-invalid) labels accepted
- Ref: `validate-routes.mjs:10`. Repro: `-foo-.com` → errors `[]`, passes `nginx -t`.
- Fix: per-label pattern `[a-z0-9]([a-z0-9-]*[a-z0-9])?` (with L1 casing + H2 lengths).

### L3. Unknown-field tolerance swallows typos of real fields
- Refs: `validate-routes.mjs:5-6` (deliberate). Repro: `defaultaction:"404"` +
  `decoyports:[…]` → errors `[]`, both silently dropped (default stays decoy,
  decoy ports unpublished). `internalPort`-style fields (gen-fleet vocabulary)
  likewise pass through with no consistency check against `upstream` ports —
  partly mitigated now by port pinning (`:95-100`).
- Fix: warn/error on near-miss keys (edit-distance vs known keys) while keeping
  free-form annotations under explicit `note`/`comment` keys.

### L4. CLI polish: `=` form, flag-value consumption, error context
- Refs: `gen-proxy.mjs:259-295`, `validate-routes.mjs:189-207`.
  `--input=x` → "unknown flag" exit 2; `--input --out-dir` consumes `--out-dir`
  as the value then errors misleadingly (still nonzero); repeated flags last-wins
  silently; gen's invalid-JSON error lacks the filename (validator `:211` has it);
  `--stream-allow/--upstream-ports` entries are unvalidated (`gen-proxy.mjs:280-287`
  vs `validate-routes.mjs:97,150` — safe direction, confusing UX). `--help`
  anywhere exits 0 even with garbage flags (`:261`).
- Fix: support `--flag=value`; reject values starting with `--`; include filename
  in gen's catch (`:316`); validate `svc:port` shape of the two new flags.

### L5. Bundle-level nits
- `gen-proxy.mjs:168` fixed project `name: honeypot-proxy` — two bundles on one
  host collide. No `restart:` on frontend/app (`:171-191`) — after host reboot
  only honeypot returns. Custom `--stream-allow` services (e.g. `sshd`) are not
  emitted in compose (only app/honeypot exist) — nginx `-t` passes via `resolve`,
  runtime 502s until hand-added; emit a stub service or warn. `ipv6=off`
  resolvers (`:70,99`) mean AAAA-only upstreams never resolve (spec also forbids
  IP/IPv6 upstreams, so this is design-limited).

### L6. Test gaps (test/honeypot-proxy.test.js)
- No coverage: reload.sh (any path), H1 empty-spec decoy80, H2 long names, M4
  cert-on-plain, L1/L2 casing/labels, M1 partial-write/overwrite, M2 out-dir
  context (asserted wrong at `:108`), CLI `=`/missing-value forms. Add cases
  alongside fixes; consider a stub-docker reload test like the audit harness.

## Verified OK / fixed during audit

- Exactly one `default_server` per HTTP listen socket in both modes
  (`gen-proxy.mjs:119-133`, unique sorted ports `:62`); `404` renders no
  `v_default_*` upstream; TLS ports reuse the first TLS route's cert (`:120-124`).
  Example, empty-spec, TLS-only-404 all pass `nginx -t` (certs mounted).
- Stream block: no `default_server` keyword, but listens are unique
  (`validate-routes.mjs:144-145`) and each `proxy_pass` is absolute
  (`gen-proxy.mjs:82-91`) — no ambiguity.
- Same upstream target reused by many vhosts is fine: one upstream block per
  route (`:108-110`); example `app:80` ×2 passes `-t`. `resolve`+`zone` renders
  correctly; IP/IPv6 upstreams are unreachable via spec (regex `:11` rejects them).
- Cross-checks present: stream↔http listen (`:144`), decoy TCP↔frontend
  http+stream (`:175`), decoy duplicates incl. proto (`:172`), dashboard 9091 in
  every position (`:43-45,80,143,169`), TLS/plain mixing (`:116-120`).
- Determinism: rendering the example twice is byte-identical (verified); ports
  sorted (`gen-proxy.mjs:62,157-161`). Reordered routes change byte order only.
- Fixed in snapshot (was broken at audit start, re-verified fixed):
  cert/key nginx injection & space paths (whitelist `validate-routes.mjs:104-110`;
  previously-injectable spec that passed `nginx -t` is now rejected);
  upstream-name collisions `foo-bar.com` vs `foo.bar.com` (`:86-88`; previously
  `emerg: duplicate upstream`); stream→app and arbitrary upstream ports pinned
  (`:95-100,150-152`); reload multi-container `head -n1` (exactly-one + label
  check `reload.sh:26-37`, sha recheck `:39-48`); empty allowlist deny-all;
  app/honeypot network segmentation. Suite: 11 pass, 0 fail (`node --test`).
