# Audit: gen-world tool correctness/robustness

Scope: `tools/gen-world/console.mjs`, `generate.mjs`, `validate.mjs`, `RUNBOOK.md`, `harnesses.json`. No code edited. Snapshot note: `console.mjs`/`RUNBOOK.md` changed mid-audit (10:40, adding `--brief/--refs/--url`; new `crawl.mjs` out of scope except console call sites). Refs below are to the current 219-line `console.mjs`; loop findings re-verified on it. Method: full read + Node reproductions (example-bundle mutations, stub harnesses writing only to `%TEMP%`, spawn-timeout sentinel, `--list` runs).

## High

### H1. Windows `shell:true` fragments the prompt and executes cmd metacharacters — `console.mjs:63-71,56-61`
REPRODUCED. `spawn(argv[0], argv.slice(1), {shell: IS_WIN})` concatenates args unquoted (Node DEP0190 printed every run). Replica (`node echo-argv.mjs <prompt>` containing `&`, quotes, `%PATH%`): `shell:true` delivered the prompt as 7 separate argv tokens and cmd executed `&` as a separator (`'y' is not recognized`); `shell:false` delivered it intact. End-to-end stub: harness reported "invoked with args: 34" — the one-string prompt arrived as 34 words. Impact varies by harness parser (join positionals vs first-arg-only vs error), but `&`/`%VAR%`/`"`/`;` in round-2 prompts (validator errors embed candidate strings, e.g. quoted passwords `validate.mjs:92`, plus paths) are mangled or executed. argv[0] with spaces also breaks: `C:\Program Files\...` failed as `'C:\Program' is not recognized`. Fix: stop `shell:true` with arg arrays. Resolve the real executable; spawn `.exe` directly (`shell:false`); for `.cmd` shims invoke the shim's Node entry or one properly quoted `cmd.exe /d /s /c` string (quote every arg). Note `shell:false` alone cannot launch `.cmd` shims. Regression test: prompt with `& %PATH% "quotes" spaces` must arrive as one argv element.

### H2. Stale `candidates.json` falsely accepted — `console.mjs:198-208`
REPRODUCED end-to-end twice. Pre-seeded valid candidates (example copy), noop harness exits 0 writing nothing → "Candidates valid (round 1/1)", corpus written, exit 0. Nothing records pre-round existence/mtime/hash; loop only does `existsSync` + parse. Also fires after a crashed/timed-out round followed by a noop round (H3/H7). Fix: move any existing file aside per round (`.prev`) or record `(mtimeMs,size,hash)` and require change; treat unchanged as not-created; optionally wait for size/mtime stability after close (H3).

### H3. Spawn `timeout` kills only the shell; grandchildren survive and race the next round — `console.mjs:63-71`
REPRODUCED with sentinel test mirroring `runArgv` (`shell:true`, `timeout:1000`, inherit): close reported `code=null signal=SIGTERM` at ~1s, grandchild chain kept running and wrote its sentinel at ~4s. Windows timeout kills cmd.exe, not the harness tree behind a `.cmd` shim or agent subprocesses. Console then spawns round N+1 while round-N orphan may still write the same file — torn reads/wrong-round attribution. `close` also discards `signal`, so timeout is misreported as exit code 1 (`:69,194`). Fix: kill tree on timeout (`taskkill /PID <pid> /T /F` with detached spawn; POSIX `process.kill(-pid)`); capture `(code,signal)`; feed distinct "timed out after Ns" error next round.

### H4. `validate()` throws instead of returning errors — `validate.mjs:80-82,47,16-20`
REPRODUCED. (a) `dbTables[0].columns="id"` → uncaught `TypeError: cols.some is not a function` (`:81`; string length nonzero so `.some` evaluates). (b) 50,000-deep JSON (parseable) → `RangeError: Maximum call stack size exceeded` at `:47` `JSON.stringify`; recursive `walk` (`:16-20`) would also overflow. In console, throw escapes `validate(bundle)` (`console.mjs:205`) to `main().catch` — loop aborts, no fix round fed back. RUNBOOK agent likewise gets stack trace, not `INVALID:` lines. Fix: `Array.isArray(cols)` guard; iterative `walk` with explicit stack + depth cap; try/catch size check returning a normal error; catch validator throws in console loop as round errors.

### H5. Detection flaky/slow, failures silently masked — `console.mjs:34-50`
REPRODUCED intermittently in this shell (Node v24.10.0/win32): three consecutive `--list` runs reported all 18 harnesses "not found" (~11s); a later run found opencode/claude/codex but took ~15s wall at ~0.03s user CPU. Sequential replica of `probe()` reliably detected them. Causes: `Promise.all` launches 18×(`where`+`--version`) spawns (`:48-50`); hard 5s/8s timeouts (`:37,42`); all errors swallowed (`catch{path=null}` `:38,44`), including timeouts and observed `where` exit-0-with-empty-stdout treated as not-found with no retry (`:35-37`). Parent session's interactive-terminal check passes, so this is load-sensitive — precisely why headroom is needed. Fix: cap probe concurrency (3–4) or sequential `where` lookups, retry once on timeout/empty, raise lookup timeout, surface probe errors (verbose flag), and probe `--version` lazily for the selected harness only. Also cosmetic: `found:true` even if `--version` fails/hangs (`:40-45`), and first `where` line here is the extensionless npm shim, not executed `.cmd`.

### H6. Falsy JSON top level (`null`/`false`/`0`/`""`) crashes loop — `console.mjs:203-206`, `validate.mjs:109-111`
REPRODUCED end-to-end: stub exits 0 writing `null` → parse succeeds, `if(bundle)` skips validation, `lastErrors` stays `[]`, "valid" branch crashes in `summary(null)`: `Cannot read properties of null (reading 'letters')`, exit 1, no fix rounds. (Corpus safe: `generate.mjs` re-validates.) Fix: parse-success sentinel; always `validate()` on successful parse (already returns must-be-object for falsy, `validate.mjs:46`); null-safe `summary` (`bundle?.letters`).

### H7. Nonzero harness exit discards valid candidates — `console.mjs:192-197`
REPRODUCED: stub writes valid candidates then exits 3, `--rounds 1` → exit 1, though `validate.mjs` on the file prints OK. Agent CLIs often exit nonzero after writing output (warnings/partial failure); file is never audited. Exit-0-no-write falls to stale check (H2); timeout appears here as code 1 (H3). Fix: fingerprint file pre-spawn (H2); after close, if changed, audit regardless of code — accept if valid, else feed audit errors merged with exit code; final audit attempt before giving up (`:211`); consider separate crash-retry vs audit-round budgets.

### H8. Fictional-TLD check accepts TLDs ending in test/example/local — `validate.mjs:11,53-54`
REPRODUCED PASS (emails adjusted): `foo.contest`, `foo.notlocal`, `foo.myexample`. Regex `/(test|example|localhost|invalid|local)$/` lacks a dot anchor, matching final-label suffixes — defeats the core fictional-domain guarantee. Fix: `/\.(test|example|localhost|invalid|local)$/`; also tighten labels current regex allows (`-.test`, >63-char labels): `/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/`.

### H9. Size cap counts UTF-16 code units, not bytes — `validate.mjs:47`
REPRODUCED: extra field of 200,000×`é` → stringify length 202,575 (< 262,144 cap) but 402,577 UTF-8 bytes, PASS. Factor ~3× BMP, ~2× astral; whitespace-stripped stringify also undercounts source file. Same class as upstream Trapman limiter bug. Fix: `Buffer.byteLength(JSON.stringify(bundle),'utf8')` (after H4 guard), or bound raw file bytes at CLI/console read; return early on oversize instead of generating follow-on errors.

## Medium

### M1. Object keys unscanned; unknown fields preserved into corpus — `validate.mjs:56-66`, `generate.mjs:67-68`
REPRODUCED PASS: `{"Microsoft":"x"}`, `{"BEGIN PRIVATE KEY":"x"}`, `serviceVersions:{"microsoft":"1.0"}`. `walk` collects only string values (`:17`) so brand/secret/email checks miss keys; nothing rejects unknown fields and `generate.mjs` writes bundle verbatim — key-smuggled secrets are promoted. Fix: scan keys too; reject unknown fields per schema or strip them before writing.

### M2. Schema gaps: `from`, `kind`, `shares`, subject slots, array `serviceVersions` — `validate.mjs:29-42,98-104`
REPRODUCED PASS: letter missing `from`; `from:"not-an-email"`; baitDoc missing `kind`; subject `"{{Bad Slot}}"` (slots checked only in bodies `:40`); `serviceVersions:["OpenSSH_9.6"]` (array keys `"0"` pass slug). `shares` (RUNBOOK/example) entirely unvalidated. Contradicts RUNBOOK `:23` "validator enforces all of them"; runtime phase 4 will consume these fields. Fix: required string `from` matching email regex + exact domain; non-empty `kind`; slot-check heads if runtime substitutes there; plain-object `serviceVersions`; validate or drop `shares`.

### M3. Email-domain rule vs RUNBOOK; invalid-domain masking/spurious errors — `validate.mjs:52-65`
REPRODUCED: (a) `ops@mail.alderport.test` PASS vs RUNBOOK `:26` "exactly that domain" — `:64` allows any subdomain. (b) Missing/invalid domain disables email check (`if(domain&&…)` `:64`): `ops@evil.com` with no domain yields only domain error (still invalid overall, but masked). (c) Domain `"alderport.test "` yields domain error plus spurious per-letter email errors (untrimmed compare `:52`). (d) ASCII-only regex (`:62`) misses non-ASCII-TLD/quoted-local-part emails. Fix: trim once; email-check only when domain valid; require `host===domain`; dedupe per-string email errors.

### M4. Brand/secret gaps and common-noun false positives — `validate.mjs:7-10,58-61`
REPRODUCED false negatives PASS: `Microsoft365`, `google_cloud`, `Windows Server`, `BEGIN RSA PRIVATE KEY`, AKIA+17 chars. `\bbrand\b` misses word-char-flanked brands; 14-word list omits Windows/iPhone/Gmail/AWS/Meta/Tesla/Nvidia etc. `BEGIN [RSA|EC] PRIVATE KEY` evades exact substring; `\bAKIA[0-9A-Z]{16}\b` misses longer tokens. REPRODUCED false positive: orchard "apple trees" rejected (`apple/amazon/oracle/adobe/intel` are common nouns). Fix: letter-boundary lookarounds with `iu`, e.g. `(?<!\p{L})brand(?!\p{L})` (catches digit/underscore flanks, spares "intelligence"); widen secret patterns (`BEGIN [A-Z ]*PRIVATE KEY` i-flag, AKIA lookarounds, consider `ghp_`/`sk-`/`xox[bpas]-`/JWT); treat common-noun brands as explicit policy decision; document list as best-effort if not expanded.

### M5. `--llm` path: `response_format` rejection, array content, fence corruption, no timeout — `generate.mjs:43-55`
REPRODUCED replicas of `:53-55`. (a) Endpoints rejecting `response_format` return 400; `:52` throws status only (body discarded), never retries without it. (b) `message.content` as parts array `[{type:"text",…}]` is truthy → `text.replace` TypeError. (c) the fence regex at `:55` deletes triple-backtick sequences anywhere: an in-string fence example (code + three backticks + json + … + three backticks + text) is silently corrupted by deleting the fences (data corruption, not just parse failure — reproduced); uppercase fence + JSON leaves the word JSON behind → parse fail; prose preamble fails. (d) No fetch timeout/AbortSignal. (e) Non-JSON 200 body → bare SyntaxError. Fix: normalize string|parts; strip only leading/trailing fence lines or extract first-brace…last-brace; include truncated error body, retry once without `response_format`; `AbortSignal.timeout`; stage-labelled parse errors.

### M6. Type coercion, code-unit lengths, whitespace-only strings — `validate.mjs:34,38-39,50-51,77-82,91`
REPRODUCED PASS: `columns:[null]`→`"null"`, `columns:[true]`→`"true"`, letter `id:true`→slug `"true"` (regex coercion); 40-emoji body passes 80-char letter minimum (80 code units); whitespace-only name/industry/subject pass. Inverse: emoji subjects >200 code units rejected though <200 chars. Fix: `typeof==='string'` guards before regex/length (already done for weakPasswords); count code points `[...str].length`; trim before minimums.

### M7. `--dry-run` not side-effect free — `console.mjs:132,171-178,191`
Detection runs first (`:132`), executing `where` and every found harness's `--version` (possible auto-update/network) before dry-run return (`:191` "nothing executed"). With `--url`, crawl (`:171-178`) does real fetches and writes `refs-snapshots/` before that return. REPRODUCED ordering symptom: `--dry-run --brief <missing>` exits 2 without printing command. Fix: short-circuit dry-run before detection/crawl (print argv from templates), or skip crawl under dry-run; document true semantics.

### M8. Missing flag values silently change behavior — `console.mjs:105-123,156,212`, `generate.mjs:25-36`
REPRODUCED: `--timeout`/`--rounds` valueless exit 2 (NaN guards `:124-125` save those). Others take `argv[++i]=undefined`: `--candidates`→`resolve(ROOT,undefined)` throws post-detection; `--out`→throws at `:212` only after harness ran; `--brief/--refs` silently ignored (generation proceeds brief-less); `--url` pushes `undefined` to `crawlSeed`; `--command` undefined falsy→interactive/usage fallthrough, `--command ""` crashes (`.match` null `:129`). `generate.mjs`: same undefined class, unknown tokens inc. `--bogus`/`-h` silently become input path (`:32`), `--llm --input` silently ignores input (`:60`). Fix: `value(flag)` helper requiring next token; error on `--llm`+`--input`; unknown `--flags` are errors, not filenames.

## Low

### L1. Interactive parsing — `console.mjs:82-96`
`Number()` accepts `"0x2"`→harness 2, `"1e1"`→index 9; `"1.5"`/`"abc"`→`invalid selection` aborts program, no retry. Rounds `"1e2"`=100 / `"999999"` pass positive-integer check — typo starts unbounded expensive loop. Confirm cancels only on exact `n`/`no`; any garbage proceeds (`:94-95`). No EOF/close path (try/finally only): closed readline surfaces as generic fatal (`:219`), not clean cancel. Fix: `/^\d+$/` + range checks, re-prompt loop, cap rounds/timeout, EOF=cancel.

### L2. `--model` silently dropped when template has no model args — `console.mjs:56-61,128-131,180`
goose/amp/cline/openclaw/continue/kiro ship `modelArgs:[]`; custom template hardcodes `[]`. `--model X` ignored, yet log prints `(model: X)`. Fix: warn/exit when model given but template cannot take it; document `{model}` substitution for custom commands (tokens currently never substituted).

### L3. Stray `}}` passes slot balancing — `validate.mjs:22-27`
REPRODUCED PASS: `"}} {{name}} …"` and `"{{name}}}"` (open-count==token-count check ignores unmatched closers), contra RUNBOOK `:29-30`. (Triple-brace `{{{name}}}` is caught — verified.) Fix: scan consuming valid tokens, assert no `{{`/`}}` remains.

### L4. Unbounded error feedback; hardcoded max-5 vs `--rounds` — `console.mjs:157,186-187,208-209`
All validator errors printed (`:208`) and embedded in next prompt (`:187`); validator has no cap (per-string brands + per-occurrence duplicate emails) — thousands of errors can blow prompt/cmdline limits (compounds H1). Prompt hardcodes "(max 5 rounds)" (`:157`) regardless of `--rounds` (1→harness may still burn 5 internal iterations; 10→contradictory prompts). Fix: cap/dedupe fed-back errors (first 50 + "…N more"); interpolate actual rounds.

### L5. Brief/refs/URL integration minors (console sites only) — `console.mjs:92-93,116-118,148,162-178`
`--crawl-depth/--crawl-max` unvalidated (`:117-118`): valueless→`NaN`, huge/negative straight to `crawlSeed` (`:173`). Interactive URLs comma-split (`:92-93`) breaks comma-bearing URLs; `--url a b` rejects `b` despite `[--url <url> ...]` usage. `--brief` accepts a directory (`existsSync` only `:163` vs refs `isDirectory` `:168`). One bad URL `process.exit(1)` (`:177`) aborts run despite usable refs. Interactive URLs append to CLI ones (`:148`) — double crawl; blank answers can't clear CLI brief/refs. Fix: bounded-int validation, whitespace split, `isFile()` for brief, warn-and-continue on partial crawl failure.

### L6. Validator minor bucket — `validate.mjs:29-36,98-104,113-115`
Duplicate ids checked only within kind (RUNBOOK `:33` ambiguous — clarify/enforce globally if single namespace). Invalid ids still added to seen-set (`:36`), suppressing duplicate reports. `serviceVersions:{}` passes. CLI ignores extra args (`:114`); main-module guard (`:113`) silently no-ops via symlink invocation (realpath mismatch) — exotic.

### L7. Schema/docs drift — `RUNBOOK.md:23,25-27`, `generate.mjs:13-19`
RUNBOOK claims validator enforces all rules (counterexamples H8/M2/M3) and "exactly that domain" (M3). Three schema sources disagree: `shares` in RUNBOOK/example, absent from `--llm` PROMPT (LLM corpora never include it), unenforced; PROMPT fixes six `serviceVersions` keys, validator accepts any/none. Fix: single schema source; generate PROMPT/RUNBOOK from it; enforce exactly it.

## Verified working / mitigations

- Example bundle passes `validate.mjs` and console→`generate.mjs` pipeline (stubs).
- `generate.mjs` re-validates before writing (`:61-66`): H6 can't corrupt corpus, only the loop.
- Unknown args exit 2 with usage; valueless `--timeout/--rounds` exit 2 (reproduced). Single `--command` detection works.
- Email suffix check is dot-anchored (`validate.mjs:64`): `fakealderport.test` fails it.
- `{{{name}}}` caught as bad slot (tested).

## Reproduction index

- Imported-`validate()` mutations of example (baseline PASS): TLD-suffix domains, subdomain email, missing `from`/`kind`, subject slots, string/`[null]`/`[true]` columns, boolean id, stray `}}`, 40-emoji body, key-smuggled brand/secret, array `serviceVersions`, `Microsoft365`/`google_cloud`/`Windows`, `BEGIN RSA PRIVATE KEY`, AKIA+17, trailing-space domain, whitespace-only fields, 200k×`é` (402,577 bytes PASS), deep nesting throw.
- CLI: string-columns → TypeError stack; 50k-deep JSON → RangeError `validate.mjs:47`.
- Console stubs (temp only): noop+preseeded valid → false accept (H2); write-valid-exit-3 → discarded (H7); write-`null` → `summary` crash (H6); prompt arrived as 34 tokens (H1).
- Spawn replica: `shell:true` splits prompt/executes `&`; timeout grandchild wrote sentinel after close (H3).
- Detection: `--list` ×3 all-not-found ~11s, later correct ~15s; sequential replica found opencode/claude/codex (H5).
- `generate.mjs:55` replicas: fence corruption/failures, array-content TypeError (M5).
