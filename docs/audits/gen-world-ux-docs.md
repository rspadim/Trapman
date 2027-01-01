# Audit: gen-world usability / docs / contract fidelity

Scope: `tools/gen-world/` (console, README, RUNBOOK, harnesses.json, generate, validate, new crawl.mjs) + root README "Generating world content" + PLAN.md §6. Read-only probes only (`--list`, `--dry-run`, `--help`, validate samples); no generation run.
Snapshot: files changed *during* the audit (sequential probing, git guard, `--brief/--refs/--url` crawl, model charset, stronger validator scans landed concurrently). Refs are to the final tree (console.mjs 240 lines). Original parallel probing flaked on Windows (2/8 `--list` correct); now fixed, see Verified OK.

## High

**H1. `--dry-run` is not dry.** It crawls (network + writes `refs-snapshots/`) before the dry-run return: crawl loop console.mjs:185-192 precedes :206 "nothing executed". It also requires a found harness (:157 before :206; `--harness gemini --dry-run` → exit 1, verified) and valid brief/refs (:177,182). Fix: dry-run check before crawl; print would-crawl plan; don't require detection for a preview.

**H2. Stale candidates silently accepted.** Loop checks only `existsSync(candidatesAbs)` after exit 0 (:219-227). Default path persists between runs, so a no-op/refusing harness lets the console validate the *previous* file and emit its corpus. Git guard (:213-218) excludes candidates by design. Fix: delete or hash/mtime-snapshot candidates before round 1, require change per round. Regression: stub case T12.

**H3. `--model` silently dropped for 6 templates + `--command`.** `buildArgv` (:60-64) substitutes model only via `modelArgs`; empty for goose/amp/cline/openclaw/continue/kiro (harnesses.json:39-83) and custom (`modelArgs:[]`, :144). Docs imply `--model` always works. Fix: exit 2/warn when `model && !modelArgs.length`. Adjacent: charset check (:139 `[A-Za-z0-9._\-/:]`) rejects opencode's `provider/model#variant` form (`#` excluded; verified exit 2) — allow `#` or document.

**H4. Not all 18 templates are headless; docs claim they are.** Tool README:47-50, root README:146 ("runs one headless"). Only amp/cline/continue/kiro are flagged best-effort (harnesses.json:2); cursor-agent/crush/deepseek are equally doubtful (table below) — bare TUI binaries + positional prompt will hang until `--timeout`. Fix: verify each via `<binary> --help`, correct/remove, mark experimental in `--list`/README.

**H5. Every invocation probes all 18 harnesses (~11 s here).** `detect()` (:146) precedes selection; sequential now (:48-54) but measured `--list` 11.0-11.3 s and `--harness opencode --dry-run` 11.7 s on Windows. Fix: CLI mode probes only the requested harness/`--command` token; full scan only for `--list`/interactive/non-TTY hint.

## Medium

**M1. Missing flag values fall through; crawl numbers/flag unvalidated.** Parser takes `argv[++i]` unchecked (:121-133). Verified: trailing `--harness/--model/--command ""` behave as absent (TTY opens menu; non-TTY usage exit 2, no message); `--candidates` missing → `resolve(ROOT,undefined)` throws to catch-all (:240 exit 1). `--crawl-depth abc`/`--crawl-max 0` unchecked (:137-139 validates only timeout/rounds/model) silently degrade crawl to seed-only/0 pages (crawl.mjs:130,146). Crawl error says "pass --allow-private" (crawl.mjs:117) — a flag console rejects as unknown, so private refs are impossible. Fix: per-flag required-value exit 2; validate crawl ints; add `--allow-private` or fix text.

**M2. Five flags undocumented in prose.** `--brief/--refs/--url` (repeatable)`/--crawl-depth/--crawl-max`: only USAGE (:27) + code defaults depth 2/max 20 (:116). Absent from tool README, root README:146-152, PLAN:125-132. Undocumented: crawl writes `refs-snapshots/<host>/` (:188-190), first crawl failure aborts exit 1 (:191), max counts pages+skipped, depth 0 = seed only (crawl.mjs:130,146), interactive URLs comma-split (:105-106). RUNBOOK:39-48 covers only the harness side. Fix: semantics+defaults table in tool README; one line in root README and PLAN §6.

**M3. Interactive: no recovery, silent overrides, blind confirm, Ctrl-C undefined.** Invalid/not-found pick (→:95-98) and invalid rounds after model question (:101-102) throw to :240 exit 1 — no re-prompt. TTY = `stdin.isTTY` only (:158). TTY+flags: menu answers override CLI `--model/--rounds/--brief/--refs/--url` (:161-162; default rounds 3 kills CLI `--rounds 5`) while `--candidates/--out/--timeout` persist. Confirm (:107-108): anything but `n/no` runs; screen shows no command/paths/timeout/refs after 6 questions (:86-110). No SIGINT handler anywhere; during inherited-stdio spawn (:70) Ctrl-C behavior is undefined. Fix: re-prompt loop + `q`, settings/command preview before confirm, warn on overrides, SIGINT handler (exit 130).

**M4. Permission flags missing (templates shape-correct, see table).** opencode lacks `--auto`, claude lacks `--permission-mode/--allowedTools`, codex lacks `-s/--sandbox`/`--skip-git-repo-check`. Depending on operator config the harness may stall/be denied exactly the write+validator steps the loop needs; README:47-53 silent. Fix: add least-privilege flags with documented trust trade-off, or document required user config.

**M5. Three divergent schemas: PROMPT vs RUNBOOK vs validate().** generate.mjs:9-23 PROMPT has no `shares`, domain ".test" only (validator: 5 TLDs, validate.mjs:11,67), fixed 6-key serviceVersions implied. RUNBOOK:11-33 shows shares/from/kind but validator never shape-checks `shares`, doesn't require `from`/`kind` (checkTexts = id/head/body only, :42-55), weakPasswords/serviceVersions optional (:104,116), unknown fields pass. Undocumented limits hit only via wasted rounds: head 3-200 (:51), company.name ≥3/industry (:63-64), snake must start `[a-z]` (:13), columns ≥1 (:99), ids unique per-kind only (:43), ≤256 KiB (:60), slots `{{[a-z][a-z0-9_]*}}` — RUNBOOK:29-30 omits start-letter. `--llm` path can therefore never emit shares. Fix: single authoritative shape (exported const/synced texts), decide shares validate-or-drop, add limits to RUNBOOK. Tool README:19-20 points at the divergent PROMPT.

**M6. Docs overclaim validator enforcement.** RUNBOOK:23 "enforces all", README(tool):14-15/root:146 "no real brands/secrets" vs fixed 14-brand list (validate.mjs:7-10; OpenSSH/Postfix in example:46-51 pass) and finite secret patterns (:78-79 AKIA/ghp_/xox/PRIVATE KEY). Emails: RUNBOOK:26 "exactly that domain" vs subdomains allowed (:82), all strings+keys scanned (:69-84). Fix: list actual checks; note example product names are versions.

**M7. Nested loop budgets unstated/confusing.** Prompt (:171) imposes RUNBOOK ≤5 validator-fix rounds *per session*; console adds ≤`--rounds` sessions (default 3) each repeating it (:200-202) → up to 15 runs, stated nowhere. Crash rounds reuse "candidates failed the audit" wording (:202) when no file exists (:209). Fix: budget diagram in RUNBOOK/README; distinct crash vs audit prompts.

**M8. Git guard weaker than prompt promise.** Null outside git/without git → silently disabled (:79-84); baseline is a path set so edits to already-dirty files are invisible, only newly-dirtied abort (:216); candidates outside repo break relative compare (:215). Undocumented (README:63-67). Fix: warn on null baseline; document best-effort scope.

## Low

- **L1 Exit codes/defaults prose-absent.** Actual: help/list/cancel=0; unknown arg, bad timeout/rounds/model, unknown harness, missing brief/refs=2; harness-not-found, crawl-fail, no-valid, generate-fail, invalid interactive=1; non-TTY=2 (:135-191,232-240). `--list` silently wins over `--harness/--dry-run` (:148-151). Timeout is per-round×rounds (:207), not total. `--flag=value` unsupported (verified); `-h` works (:134) but USAGE omits it; duplicates last-wins; names case-sensitive (:155). Defaults (code-only :115-117): rounds 3, timeout 600 s, candidates `tools/gen-world/candidates.json`, out `tools/gen-world/world-corpus.json`. Fix: table in tool README.
- **L2 Quoting.** Printed command is `argv.join(' ')` unquoted (:205): verified `--candidates "tools/gen world/cand.json"` prints a broken-looking command (also in prompt validator call :171); actual spawn uses `shell:IS_WIN` (:70) so printed≠executed. Fix: `JSON.stringify` per argv. (Round-2 error sanitization :202 is good.)
- **L3 `--command` placeholders.** Tokenizer (:143) strips quotes, no escapes; `{prompt}` in template is literal *and* appended (:63), `{model}` substituted only in modelArgs (:62) — harnesses.json:2 doesn't warn. `--command`+unknown `--harness` silently uses custom (:155). Fix: document or reject placeholders/combos.
- **L4 generate.mjs UX.** No `--help`: `--help` treated as filename (ENOENT exit 1, verified), no-args → `open ''` exit 1 (:25-36,60); `--llm` silently beats `--input` (:60); positional input (:32) and `--out` default (:26) undocumented in README:30-39. Missing-env `--llm` error is clear (:40-41) — keep. Fix: usage handling like validate.mjs:131-133.
- **L5 Root/PLAN framing.** Root:144 "offline" false for cloud harnesses/`--llm`/`--url` crawl. Root:154/PLAN:122 imply runtime consumption; tool README:42-43 correctly says inert until phase 4. PLAN:129-130 misattributes `--command` template to harnesses.json; PLAN:118 "JSON schema" — none exists (M5).
- **L6 Nits.** `padEnd(10)` misaligns cursor-agent/openclaw (:91,149,166). `summary()` counts only 3 lists (validate.mjs:127-129) vs RUNBOOK:56-57 company+counts. `--version` via shell (:42) drives H5 fragility.

## Harnesses vs reality

Installed here (opencode v2.7.0, claude 2.1.1, codex-cli 0.157.0), verified with `opencode run --help`, `claude --help`, `codex exec --help`:

| harness | template | verdict |
|---|---|---|
| opencode | `opencode run`+`--model` (harnesses.json:5-8) | Correct: `run [flags] [<message...>]`, `--model/-m`. Format `provider/model#variant` rejected by H3 charset. Missing `--auto` (M4). |
| claude | `claude -p`+`--model` (:10-13) | Correct: `-p/--print`, positional prompt, `--model`; `-p --model x <prompt>` valid. Missing permission flags (M4). |
| codex | `codex exec`+`--model` (:15-18) | Correct: `exec [OPTIONS] [PROMPT]`, `-m/--model`. Missing sandbox/skip-git flags; verify non-git dirs (this repo is git). |

Other 15 (none installed here). "Verify" = run shown `--help` where binary exists, then fix template:

| harness | template | assessment / verify |
|---|---|---|
| gemini | `gemini -p`+`--model` (:20-23) | Plausible; `-p` may consume prompt as its value → `gemini -p --model m <prompt>` ordering risk. `gemini --help`. |
| qwen | `qwen -p`+`--model` (:25-28) | As gemini (Gemini-CLI fork). `qwen --help`. |
| copilot | `copilot -p`+`--model` (:30-33) | Plausible; likely needs tools-approval flag to write. `copilot --help`. |
| cursor-agent | bare+`--model` (:35-38) | **Implausible**: no print flag, likely TUI. `cursor-agent --help` (expect `-p/--print`). |
| goose | `goose run -t` (:40-42) | Plausible legacy `-t/--text`; model dropped (H3). `goose run --help`. |
| amp | `amp --execute` (:45-47) | Plausible one-shot mode; self-flagged best-effort (:2). `amp --help`. |
| cline | bare `cline` (:50-52) | **Implausible**: TUI. `cline --help` (look for task/print). |
| crush | `crush run`+`--model` (:55-58) | **Uncertain**: `run` may not exist. `crush --help`, `crush run --help`. |
| pi | `pi -p`+`--model` (:60-63) | Plausible (`-p/--print`, `--model provider/id`). `pi --help` (does `-p` take a value?). |
| droid | `droid exec`+`--model` (:65-68) | Plausible CI mode; likely needs auto-permission flag. `droid exec --help`. |
| openclaw | `openclaw agent --message` (:70-73) | Plausible; needs configured gateway, model dropped. `openclaw agent --help`. |
| continue | bare `cn` (:75-77) | **Implausible headless**: likely TUI. `cn --help`. |
| kiro | `kiro-cli chat --no-interactive` (:80-83) | Partial; prompt form + trust-tools flag unverified, model dropped. `kiro-cli chat --help`. |
| aider | `aider --message`+`--model` (:85-88) | Flags right; missing `--yes` likely stalls approvals. `aider --help`. |
| deepseek | `deepseek run`+`--model` (:90-93) | **Implausible**: no known first-party `deepseek run` CLI — probable placeholder. Verify existence; remove/mark. |

Structural limit: builder always appends prompt last (:63) — fine for boolean flags (claude/opencode/codex) or `-p <prompt>` with nothing between, wrong when the headless flag consumes the next argv and modelArgs intervene. If verification shows such harnesses, extend template schema (e.g. `promptFlag`) rather than reordering hacks.

## Verified OK (current tree)

`--help` exit 0; `--list` reliably finds the 3 installed (sequential :48-54); dry-run argv shapes match `--help` for installed three (modulo H1/L2); `validate.mjs example-candidates.json` → OK exit 0; validator now: UTF-8 byte cap (:60), key scan + NFKC/zero-width/entity folding (:22-33,69-79), broader secret patterns (:78-79); round-2 sanitization (:202); git guard aborts newly-dirtied paths (:213-218); consistent 1-vs-2 exit split in code (L1).

## Missing test suite (design)

Zero coverage today: `package.json:12` runs `node --test test/*.test.js`, no gen-world test exists. console.mjs auto-runs `main()` (:240), exports nothing → black-box subprocess tests (they test the real contract; preferred). validate() is importable (:57,127) for unit cases.

Placement (repo conventions: flat `test/*.test.js`, `mkdtemp(join(tmpdir(),…))` as test/adapt.test.js:21, posix guards as test/audit.test.js:308):
- `test/gen-world.test.js` — auto-globbed by `npm test`, host and dev container (compose.yml:65-73).
- `test/gen-world-stub.mjs` — stub harness (name avoids `*.test.js` collection), driven via `--command "node <abs> …"` (no .cmd/.sh shims).

Stub pattern: reads prompt from last argv, extracts candidates path ("candidates to <path>"), logs argv to `$GW_STUB_LOG`, answers `--version` ("stub 1.0"), mode via `$GW_STUB_MODE`: `ok` (write example fixture), `invalid-then-ok` (counter file), `always-invalid`, `garbage`, `noop` (exit 0 write nothing), `crash` (exit 3), `sleep`, `touch-extra`. Console spawned via `process.execPath` with temp `--candidates/--out` (one case: tmpdir containing a space).

Cases:
- **T1** `--help`/`-h` exit 0, usage shows defaults (after L1). **T2** unknown arg, `--harness=x` exit 2; every missing-value flag (all 13) exit 2 naming it (M1). **T3** `--rounds 0|-1|2.5|abc`, `--timeout 0|abc`, `--crawl-depth abc`, `--crawl-max 0` exit 2. **T4** `--model prov/model#var` accepted; `"a b;rm"` exit 2 (H3). **T5** unknown harness exit 2 vs listed-but-absent exit 1. **T6** `--list` precedence; `--list` sees fake PATH binary.
- **T7 Dry-run:** stub log absent (not invoked), exit 0, modelArgs substituted; spaces-in-paths printed command round-trips (L2); `--dry-run --url` writes/crawls nothing (H1); absent-harness dry-run = documented outcome. **T8 ok rounds=1:** exit 0, corpus==candidates, invoked once. **T9 invalid-then-ok rounds=2:** exit 0, twice invoked, 2nd prompt contains exact validator errors (stub log). **T10 always-invalid rounds=2:** exit 1, no `--out`. **T11 crash rounds=2:** exit 1, twice invoked. **T12 noop + pre-existing valid candidates:** exit 1, no corpus (H2 regression). **T13 garbage:** round-2 prompt has "not valid JSON". **T14 sleep+`--timeout 1`:** exit 1 promptly (only timing case).
- **T15 git guard:** temp copy of tools/ inside temp git repo — `touch-extra` → exit 1 naming file; candidates-only → ok (M8; host/container both, git needed). **T16 `--command`:** node-stub ok-flow; `""` exit 2; `--model` warns/exits; `+--harness nope` errors (H3/L3). **T17** model with modelArgs-[] template exits/warns (H3). **T18 paths:** absolute candidates/out under spaced tmpdir; relative resolves under ROOT when spawner cwd ≠ ROOT.
- **T19 validate() unit table:** 5 TLDs pass/`.com` fails; subdomain email pass/foreign fail; brand in value+key fail, zero-width "Micro​soft" fail, "apples" pass; AKIA/`ghp_`/`BEGIN…PRIVATE KEY` fail; slots `{{1x}}`/`{{_x}}`/unbalanced fail, `{{a1}}` pass; head 2/201 fail; body 79/80, 39/40 boundaries; dup ids within-kind fail, cross-kind pass; table `_x`/`1x`, dup/empty columns fail; weakPw dup/<4/>64 fail, absent pass; serviceVersions non-object/bad-key/empty-value fail, absent pass; `shares:"x"` → assert post-M5 decision; >256 KiB fail; example fixture passes.
- **T20 generate.mjs:** valid→exit 0 corpus+newline; invalid→exit 1 nothing written; `--help` per L4; `--llm` no-env→exit 1 naming 3 env vars, no network (short-circuit :40-41); PROMPT↔RUNBOOK parity (`shares`, 5 TLDs) until single-source (M5).
- **T21 harnesses.json contract:** parses, unique names, `run` non-empty/no spaces in `run[0]`, modelArgs [] or exactly one `{model}`, no placeholders in `run`, expected 18-name list.
- **T22 interactive:** blank pick→first found; invalid pick/rounds re-prompt; not-found pick re-prompts; `n`→exit 0 cancelled, stub untouched; SIGINT→documented clean exit. Needs TTY: preferred refactor — export `interactive()` behind main-guard with injectable streams (PassThrough fake readline, zero deps); alternative POSIX `script -qec` in container. Windows stdlib has no PTY → host manual checklist until refactor.

Where: **container** (`docker compose run --rm dev npm test`, Linux, no harnesses/network): T1-T21 (T7 `--url` stubbed/locally-asserted, T15 needs git binary — present). **Host only:** Windows .cmd/`where` detection regression (10× `--list` all-found, H5), `--command` quoting (L2/L3), T22 manual PTY, live `--help` snapshots for installed three (gate `GW_LIVE_HARNESS=1`, never CI). **Never automated:** real generation — manual smoke checklist in tool README.

## RUNBOOK edits for a fresh agent

1. Add missing limits or state optionality: heads 3-200, name ≥3, snake start-letter, columns ≥1, slot start-letter, per-kind id uniqueness, 256 KiB, `from/kind` unchecked, shares unvalidated, weakPw 4-64/no-dups, serviceVersions slug-keys (M5). 2. Replace blanket brand/token bans with checked lists; note example product names are versions (M6). 3. State nested budget ≤5×sessions and round-2+ error provenance (M7). 4. Clarify "no network" (RUNBOOK:66) binds shell commands, not model connection or reading crawl snapshots (:41-42). 5. "Path given in your prompt" instead of hardcoded `refs-snapshots/<host>/index.md` (:42) — prompt path is `relative(ROOT,…)` (:188).
