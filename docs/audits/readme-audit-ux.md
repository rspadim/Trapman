# README.md — audience/UX audit (upstream maintainer + blue-team operator)

Scope: working-tree `README.md` (518 lines) read in full vs upstream `origin/main`
(571 lines) and issue #98. Every item quotes the line + replacement text.

## P1 — fix before this README is what a PR reviewer lands on

### 1. First screen presents unmerged fork code as the product; review status is 460 lines down

L5–9: "**An endless honeypot maze…**, extended into a full honeypot machine: the original
HTTP maze, plus **24 passive listeners speaking native protocols**…"
L11–15 credits Champike and links #98, but never says the listeners are *not upstream*:
per #98 they are open PRs, eight were closed without comment, and the author offers to
drop any protocol. A maintainer arriving via a PR sees "full honeypot machine" in the
present tense and the humility only at L462–467 ("land upstream as individually
reviewable PRs" — which also reads as a schedule, not a request).

Replacement for the L11–15 blockquote (keep it where it is, add one sentence):

> This is a fork of [colombo-77/Trapman](…) by [Champike Munasinghe](…). The maze, its
> world and its writing are upstream's; the native-protocol listeners, front-door tooling
> and world-generation tools are this fork's additions. **None of the 24 listeners is
> merged upstream yet**: they are proposed one per protocol in the upstream
> [series issue #98](…), where each can be reviewed, merged or dropped independently —
> several PRs were closed without comment and can be reopened if there is interest.
> This fork's `main` is the integrated whole, ahead of that decision.

### 2. Two clone URLs contradict each other; the Cloudflare path silently installs upstream

L39 clones `rspadim/Trapman.git`; L414 clones `colombo-77/trapman.git`. The deploy flow
is upstream's (HTTP-only `deploy/setup.sh`): following it on this fork produces a maze
with no listeners, no front door, and none of the settings the README documents — with
no warning. Either this is intentional ("public deploy = upstream code") and must say
so, or it is a leftover.

If intentional, replace L363–366 opening with: "`deploy/setup.sh` is upstream's and
deploys upstream Trapman (HTTP maze only — no native listeners, no front door). For the
fork's listeners on a public host, use [front-door protocols.md](…) with Docker; the
upstream-validated server recipe below applies to the maze alone."
If not intentional, L414 becomes `rspadim/Trapman.git` and L448's security link and
L433's `git pull` update story must be re-pointed at the fork.

### 3. "Full honeypot machine / real handshake" drops upstream's honesty about interaction level

Upstream's subtitle (origin/main L5–7) is precise: "a deterministic, low-interaction
honeynet… there is no shell and no real system behind it". The rewrite deletes
"low-interaction" everywhere (the word "tarpit" survives only inside a news headline,
L492) and substitutes magnitude language: "full honeypot machine" (L5), "real Noise
handshake" (L94), "'real honeypot machine' mode" (L358). For the blue-team reader this
overstates fidelity: every listener is an emulation that never relays, drops, or
black-holes (the README says so only deep inside tables). One clause restores parity:

L5–9 insert after "native protocols": "— all of them low-interaction emulations: fake
shells, fake files, handshakes that complete into a tunnel to nowhere, and a proxy
decoy that never relays —".

### 4. Upstream-earned fame is foregrounded before fork status settles

L21–24 puts the film, How-To Geek/HN and the 1,329-host upstream map above Contents —
all pre-fork fame atop a retitled README (L3). Move film/news below Contents, or prefix:
"Upstream Trapman in the news:" — one word keeps borrowed credibility honest.

## P2 — structure, duplication, discoverability

### 5. The listeners table and credentials table duplicate ~24 rows each

L69–94 (port + persona) and L144–169 (credential + wrong behaviour) cover the same
protocols twice; L101–140 restates both in prose. ≈50 lines to cross-read. Merge: keep
L144–169, add port/persona columns, delete L69–94 (keep its intro as section head).

### 6. Cloudflare section (L361–435, 75 lines + a 17-line mermaid) is upstream's deploy story

It is inherited, trimmed from upstream's ~172 lines, and still the longest single-protocol
section in a fork README whose delta is not in it (see item 2). For the maintainer it is
pure drag; for the operator it deploys code without the fork's features. Collapse to the
item-2 pointer plus the three upstream facts that remain fork-true (grey-cloud DNS,
dashboard loopback, own company name), and link the full recipe as "upstream's server
recipe, unchanged". Also delete the second verbatim protocols.md pointer (L189–191
repeats L96–99 word for word); keep one, in The three proxies.

### 7. The wiring finale (#97) — the structural keystone of the series — is never named

`grep 97 README.md` hits only mermaid hex colours. #98's design ("wiring PR #97 lands
last… only meaningful once the modules exist") is exactly what a reviewer needs to
sequence the series, and L462–467 gestures at it ("wiring last") without a link.
Add to L464: "…plus the wiring PR [#97](https://github.com/colombo-77/Trapman/pull/97)
(`src/app.js`/`config.js`/dashboard integration), which lands last by design."

### 8. Root-level guidance files exist but are unfindable from the README

- `CONTRIBUTING.md` — never mentioned. L471 says "upstream welcomes small PRs" but a
  contributor landing on the fork gets no pointer to either repo's rules.
- `SECURITY.md` — L446–448 gives the upstream advisory URL in prose ("see upstream
  SECURITY.md") but links neither file; "open an issue on this fork" has no URL, so it
  resolves to whichever repo the reader thinks they're in. Link both:
  "[SECURITY.md](SECURITY.md) (fork surface) · upstream advisories (upstream surface)".
- `PLAN.md` (the fork's own plan, titled "honeypot-machine — project plan") — unlinked.
  Either link it as fork-internal planning or the reader assumes README is the plan.
- `.env.example` — named at L352 as a code span, not a link; it is the only pointer to
  `HP_BIND` and port overrides.
- `docs/specs/*.md` (10 per-protocol specs) — wholly unlinked; L239 mentions only
  `docs/audits/`. One line in Architecture: "Per-protocol design specs live in
  [docs/specs/](docs/specs/); audits in [docs/audits/](docs/audits/)."
- `deploy/examples/frontdoor/README.md` — the bundle's own how-to is unlinked while its
  protocols.md sibling is linked twice. Link the README at L178–182 beside it.
- `tools/honeypot-proxy/README.md` / `tools/gen-world/README.md` — L331–345 names
  subpaths (`RUNBOOK.md`, `routes.example.json`) but not the READMEs a newcomer starts at.
- `scripts/soak.mjs`, `scripts/client.js` — unlinked (minor; `suspect-net.mjs` is linked
  by name only, L109/L345).

### 9. "Run one protocol" — the reviewer's most likely first command — is undiscoverable

Quick start shows only `HP_PROTOCOLS=all` (L54) and the settings table says "comma
list" (L320) without token names. The valid tokens (`ssh`, `postgresql`, `proxy-decoy`,
`tds`, … per `src/config.js:57`) appear nowhere in prose; L321's "`HP_PGSQL_PORT`
aliases PostgreSQL" implies yet another spelling. Add under Bare (after L57):
"`HP_PROTOCOLS=ssh,smb` starts just those listeners (tokens: `ssh telnet dns smtp …` —
full list in Settings). Docker equivalent: `HP_PROTOCOLS=ssh docker compose up`."

### 10. Test evidence is presented as timeless facts about code the reader may not have

L452–456 ("754 tests… 95 PASS / 4 WARN last run… 21/21 PASS"): no date/branch, and 754
is the *integrated fork* count — a single-protocol PR shows a fraction, inviting a
"tests missing" misreading. Also L62 `npm run suspect` (maze) vs L455 `suspect-net.mjs`
(wire) are near-identical names used interchangeably (L109, L345, L478). Fix:
date-stamp/scope it ("Fork `main` today: 754 pass/1 win32 skip; per-PR branches carry
their slice; last runs in [docs/audits/](docs/audits/)") and disambiguate once at L61–63.

### 11. Section order buries the fork's proposition; Contents omits the newest material

Fork sections graft well on top, but series framing sits at L462 (~90% depth). Fold it
into the item-1 blockquote (delete the section) or move it under Quick start. Contents
(L26–32) wraps to ~7 lines under banner (L1) + network map (L24): a 30-second scan
reaches Quick start at file line 34. Move L24's map to Dashboard (L287, its home).

### 12. Fork vs upstream is indistinguishable inside the reference tables

Architecture (L267–280) and Settings (L291–324) mix upstream/fork rows unmarked
(`src/proxyproto.js` beside `src/trap.js`; `HP_*` beside `TRAP_*`). The PR series
carries the file-change truth L513–515 requires, but the README should mark fork-new
rows with one glyph ("† added by this fork; see #98") — cheapest: one sentence under
the Architecture table, applied to both tables.

## P3 — tone, jargon, polish

### 13. Undefined jargon for a first-time reader

- **AE-2** (L117, L274, L453): never expanded. First use: "password ZIPs (WinZip AE-2 —
  AES-256 encrypted)".
- **"halfway honeypot"** (L179): coined, undefined; the sentence then explains it, but
  the term itself is used nowhere else — drop it or define once: "the 'halfway honeypot'
  (real application behind, decoy in front)".
- **sid**: not used in prose (good — L103 spells out "session id"), but L104's "keyed
  `[hidden:…]` marks" assumes the reader knows "keyed censor"; add "(HMAC-marked)" once.
- **Censor** as a noun (L104, L442): defined only by behaviour. One gloss at L104:
  "the censor — the redactor that replaces secret values with keyed marks".
- "seeded deny subset" (L147), "IPC$" (L153) etc. are wire-accurate; leave. "tarpit/
  giveaway/runs" are consistent upstream vocabulary; keep.

### 14. Voice: upstream prose intact; fork prose competent but flatter

Retained upstream sections keep the literary voice ("The best reports hurt a little",
L479). Fork-added reference prose (Credentials L123–140, Tools L331–345) is accurate
but manual-like and acronym-heavy ("RESP2/RESP3, seeded dataset, dangerous commands
inert", L80). Acceptable in tables; in narrative fork sections, L106 ("A scanner
hitting SSH, then FTP, then SMB is one tracked visitor") shows the cadence L123–131
should steal instead of leading with classification. No rewrite beyond items 1–3.

### 15. Emoji: diagrams shout, prose whispers

Mermaid nodes carry ~20 emoji (L202–209, L253–264, L376–383) with no text alternative,
while prose has almost none; the diagrams largely re-draw adjacent tables (maze L218–220,
architecture L267–280). Cheapest fix: drop emoji from labels, keep colour classes — or
ensure each node's info exists in prose (true for maze/architecture, *false* for the
Cloudflare diagram, the only place the DNS→nginx→Trapman order is drawn). Item 6 helps.

### 16. Small factual/consistency nits

- L36/L358–359: Docker default posture (loopback-only) is implied, never stated once.
  Add at L45: "Nothing is reachable off-loopback until you publish it (LAN section)."
- L434–435 parenthetical "(On this fork's Docker deployment…)" apologises inside
  upstream's update instructions — a symptom of item 2; resolve top-down.
- L517 "audited the same way" claims parity with Champike's named sidekicks; safer:
  "built the same way: tests first, no dependencies, no egress".
- Licence (L513–515) correctly upstream-only with NOTICE retained; add "Fork additions
  © the fork contributors, under the same Apache 2.0" — silence reads as either claim.

## What already works (keep)

Fork blockquote (L11–15), series/Ideas register (L462–484), Safety candour (L437–448),
`protocols.md` linking, front-door honesty ("a surface reducer, not a firewall",
L181–182 — replicate at top, item 3), 30-line Quick start.

## Verdict

Ship after fixes. Structurally sound — upstream voice preserved, fork additions
accurate, credit/licence honoured — but the first screen sells merged-product certainty
for an unmerged proposal series, and two clone URLs disagree about which codebase the
reader gets. Items 1–3 + 7–8 are an hour's editing; items 5–6 (table merge, Cloudflare
collapse) are the only real cuts. Ordering and framing, not substance.
