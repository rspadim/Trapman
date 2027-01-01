# README links/rendering audit — `README.md` (working tree, 518 lines)

Scope: links, anchors, mermaid, tables, raw HTML, Contents list in the uncommitted
README rewrite. Read-only on README/source. No web fetching: external URLs judged by
format and repo-ownership consistency only.

Method: GitHub slugification re-implemented (lowercase; drop punctuation/emoji;
spaces→hyphens; duplicates would get `-1` suffixes) over all 25 headings; every
`(#anchor)`, relative `(path)` and `<img src>` target checked on disk; all 5 markdown
tables cell-counted; all 3 mermaid blocks extracted and rendered with a local
`mmdc` 12.2.0 (available) — all 3 parse and labels/emoji extract correctly from the
SVG (local version may differ from GitHub's bundled mermaid, see F5).

## Internal-link totals

| Kind | Checked | Broken |
|---|---|---|
| Anchor links `(#…)` | 18 | 0 |
| Relative file/image targets | 6 | 0 |
| **Total internal** | **24** | **0** |

Duplicate heading slugs: none (25 headings, 25 distinct slugs), so no `-1` suffixes.

## External links (format only, 21 checked, 0 malformed)

All are `https://…` with syntactically valid hosts/paths/queries; no placeholders
(`example.com` at L365/L377 is prose/diagram text, not a link). Repo-name casing
`Trapman` vs `trapman` (L11 vs L414/L447) is immaterial: GitHub URLs are
case-insensitive. Ownership is consistent throughout — upstream attribution,
series issue `#98`, advisories and discussions point at `colombo-77/Trapman`
(L11, L14, L447, L466, L501) and the reader clone at L39 points at the fork
`rspadim/Trapman` (matches this repo's `fork` git remote) — with one exception (F1).

## Findings (severity order)

### F1 — MEDIUM — Cloudflare deploy clones upstream, not this fork (L414)
`sudo git clone https://github.com/colombo-77/trapman.git /opt/trapman` silently
installs upstream Trapman, contradicting the fork clone at L39 and losing everything
this README describes (24 listeners etc.); the `deploy/reset.sh` invoked at L421
exists in this fork. Fix: change L414 to
`sudo git clone https://github.com/rspadim/Trapman.git /opt/trapman`
(or state explicitly that §"Deploy on a server with Cloudflare" is upstream-only).

### F2 — LOW — Contents omits 3 of 19 H2 sections (L26–L32)
Contents lists 16 of the 19 H2s, in correct document order, but omits
`## Ideas for later` (L469), `## In the news` (L486; reachable only via "more" at
L22) and `## Thanks` (L503). Not broken links — anchors all resolve. Display labels
also differ from heading text at L29–L31 ("Settings", "On your LAN",
"Cloudflare deployment", "Upstream series"): cosmetic only. Optional fix: insert
`· [Ideas for later](#ideas-for-later) · [In the news](#in-the-news) · [Thanks](#thanks)`
before `[Licence](#licence)` at L32, or leave as a deliberate shortlist.

### F3 — LOW — Empty third header cell in Settings table (L293)
`| Name | Default | |` renders an empty `<th>`; all 30 rows have the same 3 columns.
Fix: `| Name | Default | Meaning |`.

### F4 — LOW (cosmetic) — Emoji VS16/ZWJ sequences in mermaid labels
`♾️` (L209, U+267E+FE0F), `🗄️` (L258), `🖥️` (L253/L378), `☁️` (L376) have
text-style defaults and may render monochrome on some platforms; `🧑‍💻` (L383,
ZWJ sequence) may split into 🧑+💻 where colour ZWJ is unsupported. All extract
correctly from local mmdc SVG output. Optional fix: drop the VS16 (bare
♾/🗄/🖥/☁) or accept the variation.

### F5 — LOW/INFO — Hexagon `{{"…" }}:::class` depends on mermaid ≥10.6 (L209)
The `{{"♾️ …and on<br/>every clue opens another kind"}}:::endless` form is the
newest syntax in the file; if GitHub's bundled mermaid ever lagged, diagram 1
alone would degrade to a syntax-error box. Local mmdc 12.2.0 renders it correctly
(label verified in SVG). No change unless GitHub-side breakage is observed.

### F6 — INFO — Unverifiable-by-format external targets (no action)
`…/security/advisories/new` (L447) and `…/Trapman/discussions` (L501) are correctly
formed GitHub paths with correct ownership; existence/enablement cannot be judged
without fetching, which was out of scope. News/video/social links (L12, L21–L22,
L488–L498, L509) are all well-formed `https` URLs (incl. HN `item?id=…` and an
11-char YouTube `watch?v=…` id).

## Verifications with no findings

### 1. Anchors & relative files
All 18 `(#anchor)` links resolve under GitHub slugification, including the
punctuation-stripping cases: `#what-you-get-the-24-listeners` ← `What you get: the
24 listeners` (L67) and `#settings-environment` ← `Settings (environment)` (L291).
Relative targets all exist on disk: `docs/banner.svg` (L1, `<img src>`),
`docs/network-map.svg` (L24), `deploy/examples/frontdoor/protocols.md` (L99, L191),
`LICENSE` (L513), `NOTICE` (L514). `SECURITY.md`/`CONTRIBUTING.md` exist in the
repo but are not linked (only mentioned in prose at L448) — no broken reference.
Backticked in-text repo paths were also spot-checked: all real paths exist; the
only misses are runtime/server paths (`data/secret`, `/etc/…`, `/handover/`).

### 2. Mermaid (blocks at L195, L243, L368 — all render under mmdc 12.2.0)
- Every node/edge label is double-quoted; no unquoted parentheses, semicolons or
  pipes anywhere in the blocks (script-checked); quotes/brackets balanced.
- `classDef` lines use valid properties only (`fill`, `stroke`, `stroke-width`,
  `color`, `stroke-dasharray:5 4` at L200).
- `<br/>` inside quoted labels (L202, L208–L209, L253–L263, L376, L380) renders as
  real line breaks (`<br />` in SVG).
- Cylinder `[("…")]` (L258–L261) and hexagon `{{"…"}}` (L209) both parse; stadium
  `(["…"])` (L202, L383) parses; dotted labelled edges `-. "…" .->` (L261, L264,
  L376) parse.
- `subgraph S["🖥️ Your server"]` + `direction TB` (L378–L382) is well-formed; node
  `N` first referenced at L377 lands inside the cluster in the rendered SVG
  (centre 541,251 vs cluster rect 441–1029 × 160–336), so the cross-boundary
  Cloudflare→nginx edge is correct.
- `*`/`:`/`=` inside quoted labels (`src/net/*` L255, `*.example.com` L377,
  `TRAP_CAPTURE=1` L261) are safe; middots/ellipsis/em-dashes are plain UTF-8.

### 3. Tables
All 5 tables have consistent column counts in every row and valid `|---|`
separators: 24-listener (L69–L94, 3 cols × 26 rows), credentials (L144–L169,
3 × 26), architecture paths (L267–L280, 2 × 14), settings (L293–L324, 3 × 32),
DNS (L396–L399, 4 × 4). No cell contains an unescaped pipe (zero `\|` needed and
none present); backtick code spans inside cells (e.g. `HP_<PROTO>_PORT` L321,
`start(ctx) -> close` L270) contain no pipes.

### 4. Raw HTML / GitHub sanitizer
Only three raw-HTML constructs, all sanitizer-safe: banner
`<p align="center"><img src="docs/banner.svg" alt="…" width="100%"></p>` (L1 —
alt present, relative src resolves), `<sup>1</sup>` (L509). No `<details>`/
`<summary>`, `<script>`, `<style>` or anchors. Angle-bracket placeholders
(`<domain>`, `<slug>`, `<PROTO>` at L108/L114/L215/L221/L321) are all inside
backtick code spans and render literally.

## Bottom line
No broken internal links, no broken tables, no mermaid syntax errors. One real
content bug (F1, upstream clone URL at L414); the rest are cosmetic/optional.
