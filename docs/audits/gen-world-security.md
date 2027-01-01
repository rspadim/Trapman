# Security audit: tools/gen-world/ (dev-only world generation)

Scope: `console.mjs`, `generate.mjs`, `validate.mjs`, `RUNBOOK.md`,
`harnesses.json`, `README.md`, plus `.gitignore`/`.dockerignore` lines for
`tools/`. Operator-run on the dev machine; excluded from the Docker image
(verified: `.dockerignore:6` = `tools`); runtime honeypot never runs this code.
No real harness generation was run. Checks: `node --check` (all pass), `--list`,
`--dry-run`, grep, and in-memory `validate()` calls on crafted bundles.

Snapshot note: mid-audit `console.mjs` grew (219 lines, `--brief`/`--refs`/`--url`),
untracked `crawl.mjs` appeared, `RUNBOOK.md`/`.gitignore` changed. Refs are to current
files; `crawl.mjs` is covered in F8 (`console.mjs:15,171-178`). Re-audit after it lands.

Threat model: operator trusted; harness/LLM output and candidates treated as
untrusted. Flaws needing operator-supplied input are marked conditional.

## Findings (severity order)

### F1 HIGH — Harness runs unsandboxed; "touch no other file" is prompt-only
- `console.mjs:63-67` spawns the harness with `cwd: ROOT`, `stdio: 'inherit'`,
  full inherited environment, no sandbox/permission flags. No template in
  `harnesses.json:5-93` passes any restriction (no `--allowedTools`, sandbox,
  approval, or read-only mode); enforcement depends entirely on each harness's
  local defaults. `RUNBOOK.md:64-67` ("Write ONLY the candidates file... No
  network access, no other commands") and the prompt (`console.mjs:157`) are
  instructions to the model, not controls.
- After each round the console only checks that the candidates file exists and
  validates (`console.mjs:198-205`). There is no pre/post snapshot, `git status`
  diff, or hash check of the tool's own files. A harness can edit
  `validate.mjs`/`generate.mjs`/`harnesses.json`, add `.git/hooks`, modify
  `src/`, read `../.env`, or write anywhere the user can — and the console will
  then spawn the possibly-modified `generate.mjs` from disk (`console.mjs:212`),
  giving a tampered validator a second execution.
- Fix: pass each harness's least-privilege flags in templates (read/write path
  allowlist, no shell or validator-only shell, no network where supported);
  scrub env (F7); snapshot hashes of `tools/gen-world/*.mjs` + `git status`
  before/after and abort on unexpected changes; ideally run the harness in a
  throwaway worktree and import only the candidates file.

### F2 MEDIUM — `shell: true` on win32: argument/cmd injection chain
- `console.mjs:65-66`: `spawn(argv[0], argv.slice(1), { shell: IS_WIN })`.
  With a shell, argv is flattened into a `cmd.exe` line. Reachable inputs:
  `--model` substituted unvalidated (`console.mjs:56-58`, `sub()` at `:52-54`
  has no charset check); `opt.candidates` embedded raw in the prompt
  (`console.mjs:157`); and worst, round-2+ prompts embed validator errors
  (`console.mjs:187`) whose messages interpolate candidate-controlled strings —
  bad-slot tokens (`validate.mjs:26`), duplicate weakPasswords (`:92`), bad
  serviceVersion keys (`:101`) — all of which may contain `& | " %VAR%`,
  newlines, or `>` (`[^}]*` in the slot regex). `--dry-run` (verified) prints
  the flattened, unquoted command, e.g. a candidates path `a&calc;.json`
  lands verbatim in the shell line. Operator-typed `--model` alone is
  self-injection (conditional); the candidates-derived path is reachable from
  untrusted generated content.
- Fix: `shell: false` everywhere (resolve `.cmd` shims explicitly, see F4);
  validate `--model` against `^[A-Za-z0-9._\-/:+]+$`; reject shell metachars
  in `--candidates`/`--out`/`--brief`/`--refs`; strip control chars from error
  strings before putting them in a prompt; print argv JSON-quoted in dry-run.

### F3 MEDIUM — Probes execute shell strings built from names; `--list`/`--dry-run` are not inert
- `console.mjs:34-44`: `execAsync(\`where ${name}\`)` and
  `execAsync(\`${name} --version\`)` interpolate `name` = `run[0]` from
  `harnesses.json` or the `--command` template (`console.mjs:49,128-132`)
  with no validation. `detect()` runs before the `--dry-run` return
  (`console.mjs:132` vs `:191`) and before `--list` output, executing
  `--version` on every found binary. "Dry run: nothing executed" is false for
  probes (verified: a custom `node` command was probed), and a first token
  containing `&`/`|`/quotes reaches `cmd.exe`. The crawl (F8) also runs before
  the dry-run check.
- Fix: use `execFile` with argv (`where`/`command -v` equivalents), validate
  `run[0]` to a bare-name/path charset with no metachars or spaces, skip all
  probing (and crawling) under `--dry-run`, and don't run `--version` for
  `--command` templates.

### F4 MEDIUM — Bare-name PATH resolution, probe/spawn mismatch (binary planting)
- `probe()` returns the resolved `where` path, but spawn re-resolves the bare
  `argv[0]` (`console.mjs:65`); the two resolutions can differ. On Windows the
  search includes the cwd/PATH shim dirs (npm `.cmd` shims are the norm here):
  a fake `codex.cmd`/`opencode.exe` planted in the workspace by a previous
  harness run (F1) or earlier in PATH gets executed by the next probe/run.
- Fix: spawn the absolute path returned by the probe; refuse resolutions
  inside the workspace; with `shell:false`, handle `.cmd`/`.bat` shims via
  `cmd.exe /d /s /c` with strictly quoted args or `node` shim entrypoints.

### F5 MEDIUM — Arbitrary write paths for `--candidates`/`--out` (and crawl `--out`)
- `console.mjs:102-104,156,212` and `generate.mjs:67-68`:
  `resolve(ROOT, opt.out)` accepts absolute, `../`, and UNC paths;
  `mkdirSync(dirname, {recursive:true})` creates directories anywhere;
  `writeFileSync` truncates and follows symlinks. `--out` can therefore point
  at `src/content/world-corpus.json` (skipping the manual-review step the tool
  advertises), at source files, or through a harness-planted symlink/junction
  at the default corpus path. Operator-supplied flags make this conditional,
  but wrappers/automation and symlink planting widen it.
- Fix: confine candidates/corpus to allowlisted dirs (`tools/gen-world/`,
  optionally `src/content/` only at explicit promotion time); `lstat`/`realpath`
  reject symlinked target or parents; refuse to overwrite non-corpus files;
  write via temp file + atomic rename.

### F6 MEDIUM — Validator brand/secret checks are bypassable (verified ACCEPT)
`validate.mjs:7-10` (14 brands), `:58-61` (`\bbrand\b`, exact
`BEGIN PRIVATE KEY`, `AKIA[0-9A-Z]{16}`), `:16-20` (walk scans string
*values* only). Verified in-memory ACCEPTs: Greek-omicron homoglyph brand
(`goοgle`), zero-width-space brand (`goo\u200bgle`), plural `microsofts`
(no `\b` after `t`), HTML-entity brand (`&#103;oogle`),
`-----BEGIN RSA PRIVATE KEY-----` (not the exact substring), lowercase
`begin private key`, `ghp_…` token, brand carried in an object *key*
(`{"google": "…"}` under an extra field), punycode domain
`xn--microsft-3ya.test` (with matching emails), `<script>alert(1)</script>`
body. The 14-brand list also omits many real brands; anything missed here is
served to attackers / committable once promoted (F9).
- Fix: NFKC-normalize + strip `Cf`/combining marks and map confusables before
  brand matching; match brand stems (allow trailing `s`); scan keys as well as
  values; reject `xn--` labels; broaden secrets: all PEM headers
  case-insensitive (`BEGIN .*PRIVATE KEY`), `ghp_`/`github_pat_`, `sk-`, `AIza`,
  `xox[bap]-`, JWTs, URL credentials, `password\s*=` assignments. Keep the
  human-review gate as the real control; validator is a sieve, say so in docs.

### F7 MEDIUM — `--llm` endpoint handling; env secrets leak to the harness
- `generate.mjs:39-55`: URL/key/model from env; `fetch` to the arbitrary URL
  with `authorization: Bearer <key>`, default redirect-following, no timeout,
  no scheme/host check (`http://` sends the key in cleartext; a redirect or
  plain-HTTP LAN endpoint receives it), unbounded `res.json()` body (memory
  DoS from a hostile/slow endpoint), Content-Type unchecked.
  Positives: key is never logged and HTTP error bodies are not echoed
  (`generate.mjs:52` prints status only).
- Cross-leak: if `GENWORLD_LLM_KEY` is exported in the shell, the harness runs
  later inherit the full env (`console.mjs:65-66`, no `env` option) — a
  prompt-injected agent can read/print it. `README.md:37-38` also puts the key
  inline in a shell command (history/process-list exposure).
- Fix: require `https:` (except explicit localhost), `redirect: 'manual'`/
  `'error'`, `AbortSignal.timeout(...)`, stream-cap the response (e.g. 1 MiB),
  reject URLs with userinfo; scrub `GENWORLD_*`/`*_KEY`/`*_TOKEN`/`*_SECRET`
  from the harness child's env; document reading the key from a secret store.

### F8 MEDIUM — New crawl surface (`crawl.mjs`, `--url/--brief/--refs`)
- SSRF guard is seed-only: `isPrivateHost` (`crawl.mjs:13-23`) is checked once
  (`:90`) but `redirect: 'follow'` (`:29`) can bounce a public seed to
  loopback/link-local metadata hosts; IPv6 literals (`::1`, `fe80::`) return
  `false` from the check (`isIP(h) !== 4`), `*.localhost` is missed, and DNS
  is never resolved/pinned (rebinding). Body is fully buffered (`:32`) before
  the content-type check (`:113`); `&#x…;` entities with huge code points make
  `String.fromCodePoint` throw (`:62-63`, uncaught). Seed credentials in the
  URL persist into `index.md` (`:131`) and the console's error line
  (`console.mjs:177`). `--crawl-depth/--crawl-max` are unvalidated numbers
  (`console.mjs:117-118`; NaN/negative/huge accepted). Crawling (network +
  writes) happens before the `--dry-run` return (`console.mjs:171-191`).
  Crawled text is fed to the unsandboxed harness (F1): indirect prompt
  injection from a hostile reference site is the main risk — "inspiration
  only" instructions (`crawl.mjs:133`, `RUNBOOK.md:46-47`) do not stop it.
- Fix: validate every hop (manual redirects, re-check host each time), resolve
  DNS and reject private A/AAAA, cover IPv6 + `*.localhost`, https-only for
  public hosts, reject userinfo, cap bytes while streaming, cap depth/pages,
  skip crawl on `--dry-run`. Positives: same-origin link expansion, robots
  handling, per-fetch timeout, page delay, gitignored default output (F9).

### F9 LOW — Validator crashes and unbounded inputs; no schema allowlist
- Verified: `dbTables[0].columns: "id"` crashes `validate()` —
  `cols.some is not a function` (`validate.mjs:80-82` never checks
  `Array.isArray`); a 50k-deep nested extra object crashes `walk`
  (`validate.mjs:16-20`, recursion); the size cap (`:47`) runs only *after*
  full parse + `JSON.stringify`, and counts UTF-16 code units, not bytes.
  `console.mjs:203` and `generate.mjs:60` likewise read whole files before any
  cap. Unknown top-level/nested fields are allowed, and `__proto__` keys pass
  and are preserved verbatim into the corpus (verified
  `{"__proto__":{"polluted":1}}` round-trips through `JSON.stringify`);
  duplicate JSON keys are last-wins at parse and normalized away on rewrite
  (low risk unless a future consumer re-parses raw text differently).
- Fix: stat/stream-cap raw bytes (256 KiB) before parse; `Array.isArray`
  guards everywhere; iterative walk with depth/count/string-length caps;
  reject `__proto__`/`constructor`/`prototype` keys at any depth; enforce a
  field allowlist (note RUNBOOK's `shares` is accepted today — decide).

### F10 LOW — Control characters / CRLF / HTML pass the validator
Verified ACCEPT: `subject: "Hi\r\nBcc: …"`, serviceVersion `"x\r\n220 fake
banner"`, `<script>…` body, `{{slot}}` in a subject (slot checks run on bodies
only, `validate.mjs:40`). Harmless in a JSON file on disk; dangerous at sinks.
- Fix now: ban C0/C1 controls (except `\n\t` in bodies) in subjects, titles,
  versions, passwords, names; run `checkSlots` on every string.

### F11 LOW — Gitignore coverage is exact-path only
Verified with `git check-ignore`: defaults `tools/gen-world/candidates.json`,
`world-corpus.json`, and (new) `refs-snapshots/` are ignored; but
`candidates2.json`, `candidates.json.bak`, custom `--out`/`--candidates`
paths, crawl `--out` elsewhere, and `src/content/world-corpus.json` are not.
Editor backups and harness-renamed copies can be committed by `git add .`;
the promoted corpus is committable by design, so F6 bypasses become history.
- Fix: ignore `tools/gen-world/candidates*`, `*corpus*.json` variants and
  `*.bak/*.tmp` under `tools/gen-world/`; add a pre-commit secret/brand scan
  for `src/content/`; treat brief/refs material as secret-adjacent by default.

### F12 LOW — Unbounded rounds/timeout; orphan processes; log spoofing
`--rounds`/`--timeout` have only lower bounds (`console.mjs:124-125`; same in
interactive `:89`): `--rounds 100000` burns harness quota indefinitely.
`spawn` timeout on win32+shell kills the shell, not necessarily harness
grandchildren, which can keep writing candidates after the round ends
(mitigated partly because `generate.mjs:60-66` re-validates what it writes).
Version strings, validator errors, and the printed command (`:77,135,190,208`)
echo candidate/binary-controlled text incl. ANSI escapes/newlines to the
operator terminal.
- Fix: cap rounds (≤10) and timeout (≤3600s); kill the process tree
  (`taskkill /T` / Job Object); strip control chars before logging.

## What is already sound
`.dockerignore` excludes all of `tools/`; the `generate.mjs` subprocess uses
`shell:false` argv arrays (`console.mjs:212-213`); the LLM key is env-only, never
logged, error bodies not echoed; `generate.mjs` re-validates before writing;
crawl adds same-origin limits, robots, timeouts, gitignored output. No
`src/content/` exists yet — nothing consumes the corpus today.

## Preconditions before phase-4 runtime consumption (`world.js`/`corpusPick`)
1. Re-validate at load, fail closed to an empty/default world; cap file bytes,
   item counts, string lengths, and nesting at load.
2. Allowlist-strip unknown fields; reject `__proto__`/`constructor` keys deep.
3. Escape per sink: no corpus string into HTML/`innerHTML`, SMTP headers,
   protocol banners, or logs without CRLF/control stripping (F10) — the
   honeypot serves these strings to attackers and operators.
4. Slot substitution: fixed slot allowlist (reject `constructor`/`toString`
   style names), slot *values* (attacker-influenced names/hosts) escaped and
   charset-constrained at substitution time.
5. Re-run the improved brand/secret scan (F6) over the promoted file in CI;
   keep the manual review + promotion step explicit and auditable.
