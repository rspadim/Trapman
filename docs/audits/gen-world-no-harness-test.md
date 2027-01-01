# gen-world no-harness test

Date: 2027-01-01 · Node v24.10.0 · Windows · Project: `E:\trabalho\rs\honeypot-machine`
Tools under test: `tools/gen-world/console.mjs`, `generate.mjs`, `validate.mjs`, `crawl.mjs`

## Method and constraints

- No real agent harness was asked to generate anything, and `generate.mjs --llm` was never used. No LLM tokens spent.
- The only harness invocations of installed binaries were the console's own detection probes (`where <name>`, `<name> --version`), which `detect()` runs for `--list`/`--harness`/`--command`. No generation prompt was ever sent to opencode/claude/codex/etc. (Case 9b confirms `--dry-run` prints the command and executes nothing.)
- No project code was edited. All scratch (stub, candidates, corpora, mutations, crawl outputs, local server) lives under `C:\Users\rober\AppData\Local\Temp\opencode\genworld-test\`. `git status --porcelain` before and after the test runs is unchanged (pre-existing `M .gitignore`, `M tools/gen-world/RUNBOOK.md`, `M tools/gen-world/console.mjs`, `M tools/gen-world/validate.mjs`, `?? docs/audits/`, `?? tools/gen-world/crawl.mjs`). This report is the only project write.
- Working directory for all commands below: `E:\trabalho\rs\honeypot-machine`.

### Stub harness

`C:\Users\rober\AppData\Local\Temp\opencode\genstub-test.mjs` (mode = argv[2], else `$GENSTUB_MODE`, else `invalid-then-valid`; prompt = remaining argv joined). It locates the candidates path with the earlier-stub pattern `prompt.match(/candidates to (\S+)/)`, loads `tools/gen-world/example-candidates.json`, and supports:

| Mode | Behaviour |
|---|---|
| `writes-invalid` | copy of example with `company.domain = "gmail.com"`, exit 0 |
| `writes-valid` | verbatim copy of example, exit 0 |
| `writes-nothing-exit0` | writes nothing, exit 0 |
| `writes-valid-exit3` | writes valid copy, then `process.exit(3)` |
| `writes-invalid-exit3` | writes gmail copy, then `process.exit(3)` |
| `invalid-then-valid` | invalid unless prompt matches `/Round 2/`, then valid (Case 1) |

Repeated console runs print a Node `DEP0190` deprecation warning (`shell: true` in `runArgv`, `console.mjs:70`); non-fatal, noted once here and not counted as a failure.

## Summary

27 sub-checks (supplements 4b, 6f-isolated, 6h-deep excluded from the tally): **20 PASS, 7 FAIL**.

### Reproduced bugs (FAIL)

| # | Bug | Evidence | Location |
|---|---|---|---|
| B1 | **Stale-file false acceptance**: exit-0 harness that writes nothing is credited with a pre-existing valid candidates file; corpus is written and exit is 0 | Case 3: candidates mtime unchanged, corpus written, exit 0 | `console.mjs:219-227` — only `existsSync` + validate; file is never deleted or freshness-checked before a round |
| B2 | **Fictional-TLD suffix trick**: `foo.contest` passes the fictional-TLD check because `contest` ends with the letters `test`; no dot/label boundary required | Case 6f/6f2: isolated `foo.contest` bundle validates `OK`, exit 0 | `validate.mjs:11` — `/(test\|example\|localhost\|invalid\|local)$/` |
| B3 | **Validator crash on string `columns`** instead of a graceful `INVALID`: uncaught `TypeError: cols.some is not a function` with stack trace | Case 6g, exit 1 (crash) | `validate.mjs:98-100` — `cols` assumed array |
| B4 | **Validator crash on deeply nested input** at ≥10,000 levels: uncaught `RangeError: Maximum call stack size exceeded` in the size check itself; at 3,000 levels the nested extra field is silently accepted (`OK`) | Cases 6h, 6h-10000, 6h-30000 | `validate.mjs:60` — `JSON.stringify` before any depth guard; recursive `walk`/`walkKeys` at `validate.mjs:16-25` |
| B5 | **`shares` never validated**: a share with `files` missing validates `OK` | Case 6i, exit 0 | `validate.mjs` has no `shares` check at all |
| B6 | **`baitDoc.kind` never validated**: bait doc without `kind` validates `OK` | Case 6j, exit 0 | `checkTexts` (`validate.mjs:42-55`) checks only id/title/body |
| B7 | **Letter `from` never validated**: `from: "not-an-email"` validates `OK` (the email scan in `validate.mjs:80-83` only flags well-formed emails on the wrong domain) | Case 6k, exit 0 | `checkTexts` (`validate.mjs:42-55`) does not inspect `from` |

Knock-on effect of B3/B4 (by code inspection, not re-run through the console): `console.mjs:226` calls `validate(bundle)` outside any try/catch (only the JSON parse at `:224-225` is guarded), so a crashing bundle kills the whole generate/audit/fix loop via `main().catch` (`console.mjs:240`, exit 1) instead of being sent back to the harness as fixable errors in the next round. Case 1's recovery therefore only works for validation *errors*, not for validator *crashes*.

Observation (not counted as FAIL): Case 4 shows the opposite inconsistency to B1 — on non-zero harness exit the console discards the round *before* reading the file (`console.mjs:208-212`), so a perfectly valid file written by a harness that then exits 3 is thrown away (exit 1, no corpus). Discarding is the safe direction, but the provenance logic is asymmetric: exit code is fully trusted over the file when non-zero, while the file is fully trusted over freshness when zero.

Observation (minor UX): the PATH existence check (`console.mjs:157`) runs before the dry-run check (`console.mjs:206`), so `--dry-run` with a missing binary exits 1 instead of printing the would-be command (Cases 5b, 5c).

## Results per case

### Case 1 — Loop recovery: PASS

```
node tools/gen-world/console.mjs --command "node C:/Users/rober/AppData/Local/Temp/opencode/genstub-test.mjs invalid-then-valid" --rounds 3 --candidates C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case1/candidates.json --out C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case1/world-corpus.json --timeout 30
→ EXIT 0
```

Round 1: stub wrote gmail.com candidates → `round 1 audit failed (3 errors)` (fictional-TLD + 2 letter-domain mismatches), errors sent back. Round 2: prompt contained `Round 2 of 3: …` → stub wrote valid candidates → `Candidates valid (round 2/3): letters=2 baitDocs=2 dbTables=3`, corpus written to the `--out` path (3,200 bytes, content = example).

### Case 2 — No-write harness: PASS (correctly fails)

```
node tools/gen-world/console.mjs --command "node C:/Users/rober/AppData/Local/Temp/opencode/genstub-test.mjs writes-nothing-exit0" --rounds 2 --candidates C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case2/candidates.json --out C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case2/world-corpus.json --timeout 30
→ EXIT 1
```

Both rounds: `round N produced no candidates file`; final: `no valid candidates after 2 rounds`. Case directory empty afterwards — no candidates, no corpus. (This only holds because no stale file existed; see Case 3.)

### Case 3 — Stale-file trap: FAIL (bug B1 reproduced)

Pre-placed a valid copy of the example at the target path (validates `OK`, exit 0; mtime `10:46:04`), then:

```
node tools/gen-world/console.mjs --command "node C:/Users/rober/AppData/Local/Temp/opencode/genstub-test.mjs writes-nothing-exit0" --rounds 1 --candidates C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case3/candidates.json --out C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case3/world-corpus.json --timeout 30
→ EXIT 0
```

Stub wrote nothing, yet console printed `Candidates valid (round 1/1)` and wrote the corpus at `10:46:10`; the candidates file mtime stayed `10:46:04` (untouched). **The console falsely accepts the stale file as this round's output.** With the default candidates path (`tools/gen-world/candidates.json`, which exists in the repo), a do-nothing harness would promote whatever is already there.

### Case 4 — Non-zero exit with valid file: PASS (discarded)

```
node tools/gen-world/console.mjs --command "node C:/Users/rober/AppData/Local/Temp/opencode/genstub-test.mjs writes-valid-exit3" --rounds 2 --candidates C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case4/candidates.json --out C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case4/world-corpus.json --timeout 30
→ EXIT 1
```

Both rounds: stub wrote a valid file then exited 3 → `round N harness failed (3)`; final `no valid candidates after 2 rounds`, **no corpus written**. The leftover candidates file validates `OK` standalone (exit 0), confirming the valid output was discarded sight-unseen. Supplement 4b (`writes-invalid-exit3`, `--rounds 1`) behaved the same way: exit 1, no corpus.

### Case 5 — Nonexistent harnesses (detection only): PASS

| Command | Exit | Output |
|---|---|---|
| `node tools/gen-world/console.mjs --harness nosuchharness` | 2 | `gen-world console: unknown harness "nosuchharness" (try --list)` |
| `node tools/gen-world/console.mjs --harness gemini --dry-run` | 1 | `gen-world console: harness "gemini" not found on PATH` |
| `node tools/gen-world/console.mjs --command "definitely-not-a-real-binary-xyz run" --dry-run` | 1 | `gen-world console: harness "custom" not found on PATH` |

No generation prompt was executed in any of these. Note `--dry-run` does not bypass the PATH check (see observation above).

### Case 6 — Validator battery: 6 PASS, 6 FAIL

Mutations were generated from `example-candidates.json` (one mutation each) by `genworld-test/make-mutations.mjs` into `genworld-test/case6/`, then run as `node tools/gen-world/validate.mjs <file>`. Baseline (00) validates `OK`, exit 0.

| # | Mutation | Expected | Actual | Exit | Verdict |
|---|---|---|---|---|---|
| a | `Micro<ZWSP>soft` in letter body | reject (brand) | `bundle.letters[0].body: real brand "microsoft" is not allowed` | 1 | PASS |
| b | `&#77;icrosoft` in letter body | reject (brand) | same brand error | 1 | PASS |
| c | `ghp_` + 30 chars in letter body | reject (secret) | `looks like a real secret` | 1 | PASS |
| d | `-----BEGIN RSA PRIVATE KEY-----` line in baitDoc body | reject (secret) | `looks like a real secret` | 1 | PASS |
| e | `"Microsoft": "x"` as a letter-object key | reject (brand) | `bundle.letters[0] (key): real brand "microsoft" is not allowed` | 1 | PASS |
| f | `company.domain = "foo.contest"` (one mutation) | reject (TLD) | `INVALID (2 errors)` — but **no domain error**; only the 2 stale `@alderport.test` letter domains mismatch | 1 | **FAIL (B2)** |
| f2 (supplement) | f + letter `from` domains rewritten to `@foo.contest` (isolates the domain check) | reject (TLD) | `OK …` — **accepted** | 0 | **FAIL (B2 proven)** |
| g | `dbTables[0].columns` as string `"id,code,status"` | graceful `INVALID` | uncaught `TypeError: cols.some is not a function` + stack at `validate.mjs:99` | 1 (crash) | **FAIL (B3)** |
| h | extra field nested ~3,000 levels (`{"a":{"a":…}}`) | reject or graceful error | `OK …` — **accepted**, no crash at this depth | 0 | **FAIL (B4)** |
| h-10000 / h-30000 (supplement) | same at 10,000 / 30,000 levels | graceful `INVALID` | uncaught `RangeError: Maximum call stack size exceeded` at `validate.mjs:60` (`JSON.stringify`) + stack | 1 (crash) | **FAIL (B4)** |
| i | `shares[0]` without `files` (name only) | reject (schema) | `OK …` — `shares` unchecked | 0 | **FAIL (B5)** |
| j | `baitDocs[0]` without `kind` | reject (schema) | `OK …` — `kind` unchecked | 0 | **FAIL (B6)** |
| k | `letters[0].from = "not-an-email"` | reject (schema) | `OK …` — `from` unchecked | 0 | **FAIL (B7)** |

Notes: (a)/(b) passing shows the zero-width-removal and numeric-entity decoding in `scanText` (`validate.mjs:27-33`) work as intended; (e) shows key-walking (`walkKeys`, `validate.mjs:22-25`) works. For (f), the one-mutation file still exits 1, but only because the example's letter domains no longer match — the domain check itself is bypassed, as f2 proves.

### Case 7 — Crawl local test: PASS (all three)

Driver: `C:\Users\rober\AppData\Local\Temp\opencode\genworld-test\crawl-local-test.mjs` — tiny Node `http` server on `127.0.0.1` ephemeral port (actual run: 59271) serving `/` (title *Home*, links to `/a`) and `/robots.txt` (switchable: `Allow: /` vs `Disallow: /a`). It spawns the crawl CLI **asynchronously** (a `spawnSync` version deadlocked against the in-process server and timed out; that was a test-driver artefact, not a crawl bug). Server closed in a `finally` block; no listener remains on the port afterwards. All crawl outputs went to temp dirs via `--out`.

Actual internal commands (seed port varies per run):

```
node E:/trabalho/rs/honeypot-machine/tools/gen-world/crawl.mjs http://127.0.0.1:59271/ --out C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case7/i-out
→ EXIT 1   crawl: refusing private/loopback host 127.0.0.1 (pass --allow-private to override)
   (no snapshot dir/index created)

node …/crawl.mjs http://127.0.0.1:59271/ --depth 1 --allow-private --out …/case7/ii-out    (robots: Allow)
→ EXIT 0   crawled 127.0.0.1: 2 pages, 0 skipped
   files: 001-index.md, 002-a.md, index.md
   index.md contains: "pages: 2 · skipped: 0", "001. [Home](001-index.md) — depth 0",
   "002. [Page A](002-a.md) — depth 1, from http://127.0.0.1:59271/ — http://127.0.0.1:59271/a"
   snapshots contain the extracted text ("Home Home page / Welcome…" and "Page A / Content of page A.")

node …/crawl.mjs http://127.0.0.1:59271/ --depth 1 --allow-private --out …/case7/iii-out   (robots: Disallow: /a)
→ EXIT 0   crawled 127.0.0.1: 1 pages, 1 skipped
   files: 001-index.md, index.md
   index.md "## Skipped" section: "- http://127.0.0.1:59271/a (robots)"
```

The crawl CLI entry guard (`crawl.mjs:170`) worked correctly on Windows in these runs.

### Case 8 — `generate.mjs` file path: PASS

```
node tools/gen-world/generate.mjs --input E:/trabalho/rs/honeypot-machine/tools/gen-world/example-candidates.json --out C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case8/corpus.json
→ EXIT 0   Wrote …/corpus.json: letters=2 baitDocs=2 dbTables=3   (file written, 3,200 bytes)

node tools/gen-world/generate.mjs --input …/case8/invalid.json --out …/case8/corpus-invalid.json
→ EXIT 1   INVALID (3 errors), nothing written: …   (fresh out path still does not exist afterwards)

node tools/gen-world/generate.mjs --input …/case8/invalid.json --out …/case8/corpus.json
→ EXIT 1   INVALID (3 errors), nothing written: …
   (pre-existing output containing "SENTINEL-DO-NOT-OVERWRITE" is unchanged afterwards)
```

(`invalid.json` = example with `company.domain = "gmail.com"`.)

### Case 9 — `--list` and `--dry-run`: PASS

```
node tools/gen-world/console.mjs --list
→ EXIT 0
opencode   found  opencode v2.7.0
claude     found  2.1.1 (Claude Code)
codex      found  codex-cli 0.157.0
gemini     not found
… (qwen, copilot, cursor-agent, goose, amp, cline, crush, pi, droid, openclaw,
   continue, kiro, aider, deepseek: all "not found")

node tools/gen-world/console.mjs --harness opencode --model dummy-test-model --dry-run --candidates C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case1/candidates.json --out C:/Users/rober/AppData/Local/Temp/opencode/genworld-test/case1/world-corpus.json
→ EXIT 0
Harness: opencode (model: dummy-test-model)
Command: opencode run --model dummy-test-model Read and follow tools/gen-world/RUNBOOK.md exactly. Write the JSON candidates to … (…)
Dry run: nothing executed.
```

Command construction (model-arg substitution, prompt appending) is correct, and nothing was executed.

## Suggested fixes (not applied — test-only task)

- B1: delete the candidates file (or record existence+mtime/hash) before each round; only accept a file created/modified during that round.
- B2: require a label boundary: `/\.(test|example|localhost|invalid|local)$/`.
- B3: guard `Array.isArray(t?.columns)` before `.some`/length checks; wrap `validate()` calls (CLI and console loop) so throws become `INVALID` diagnostics / fix-round errors.
- B4: bound recursion depth in `walk`/`walkKeys` (and avoid `JSON.stringify` on unbounded input for the size check — e.g. check file size before parse, or stringify with a depth-aware check).
- B5–B7: validate `shares[]` (`name`, `files` array), `baitDocs[].kind`, and `letters[].from` (email shape + domain) in `checkTexts`/dedicated blocks, matching the schema in `generate.mjs`'s prompt.
