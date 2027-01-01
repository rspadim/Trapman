# gen-world (dev-only)

Generates the fictional world content **before the honeypot starts**: letters,
bait documents, table sketches, service versions and a weak-password pool that
the deterministic runtime then derives everything else from.

## Rules

- This tool runs on the operator machine. It is **never in the Docker image**
  (`tools/` is in `.dockerignore`) and the honeypot **never calls an LLM**.
- LLM output is a draft. Nothing reaches `src/content/` without passing
  `validate.mjs` **and** a human review.
- Everything invented: no real brands, people, domains or secrets. The
  validator enforces fictional domains/emails and rejects brand names and
  secret-looking strings.

## Workflow

1. Draft candidates with any LLM (or by hand), following the schema in
   `generate.mjs` (`PROMPT`). `example-candidates.json` is a valid sample.
2. Validate:

   ```
   node tools/gen-world/validate.mjs <candidates.json>
   ```

3. Write the reviewed corpus:

   ```
   node tools/gen-world/generate.mjs --input <candidates.json> --out <corpus.json>
   ```

   Or let any OpenAI-compatible endpoint draft it (key stays on the operator
   machine, in env vars only):

   ```
   GENWORLD_LLM_URL=... GENWORLD_LLM_KEY=... GENWORLD_LLM_MODEL=... \
     node tools/gen-world/generate.mjs --llm --out <corpus.json>
   ```

4. Promote the reviewed file to `src/content/world-corpus.json`.
   Consuming it from `world.js` is phase 4 work; until then the upstream
   generator remains authoritative and this corpus is inert reference data.

## Console (CLI + interactive)

`console.mjs` drives whichever local agent harness is installed — OpenCode,
Claude Code, Codex, Gemini, Qwen Code, Muse, Cursor Agent, Goose,
Amp, Cline, Crush, Pi, Droid, OpenClaw, Continue, Kiro, Aider, DeepSeek or a
custom `--command` template —
feeding it `RUNBOOK.md` as the task. The harness keeps its own account/model
login; this tool handles no API keys. Templates live in `harnesses.json`
(edit them when a harness changes its headless flags).

```
node tools/gen-world/console.mjs                                  # interactive menu (TTY)
node tools/gen-world/console.mjs --list                           # detected harnesses
node tools/gen-world/console.mjs --harness opencode --model <m>   # scripted run
node tools/gen-world/console.mjs --harness claude --dry-run       # print the command only
node tools/gen-world/console.mjs --command "myagent run"          # custom template
```

Flow: the console runs a generate -> audit -> fix loop for up to `--rounds`
rounds (default 3): the harness writes `candidates.json` following the
runbook, the console audits it with `validate.mjs`, and failures go back to
the harness with the exact errors. On success it runs `generate.mjs` into
the corpus. Review the corpus by hand before promoting it.

## Why not generate at runtime?

Determinism (same secret → same world), passivity (the container blocks all
outbound traffic anyway), cost (an attacker must not be able to burn tokens),
and fingerprinting (fresh LLM prose reads as LLM prose). Static, reviewed
corpus + seeded selection keeps all four properties.
