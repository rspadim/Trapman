# replay — app-level tcpdump for the honeypot logs

`replay.mjs` is a dev-only, operator-side analysis tool. It reads the JSONL
logs the app already decoded (`data/events.jsonl`, `data/capture/<day>.jsonl`)
and prints them `tcpdump`-style. It is the decoded equivalent of a packet
capture: no privileges, no network, no packet decoding. For raw packets use
host `tcpdump` on the wire instead.

Zero dependencies — Node ≥ 20 standard library only.

## Usage

```
node tools/replay/replay.mjs <events.jsonl> [more.jsonl ...] [options]
node tools/replay/replay.mjs --compare <a.jsonl> <b.jsonl> [options]
```

Multiple input files merge into one view, sorted by `ts`. With several traps
merged, the shared group identity is `ip` (`sid` is secret-derived per trap,
so equal sids across traps mean nothing — `ip` is the join key).

## Modes

- `--format tcpdump` (default): one line per event, sorted by `ts`:

  ```
  2027-01-01T12:03:11.041Z proto=ssh ip=203.0.113.9 sid=ab12cd34 AUTH FAIL user=[hidden:…] path=/ssh/login status=401
  ```

  Missing fields render as `-`. `host=`, `credMark=` (the one-way mark
  already in the log), `bytes=` and `techniques=` appear when present.
  An auth attempt (same tolerant detection as `src/net/stats.js`) renders as
  `AUTH OK` / `AUTH FAIL` / `AUTH -`; anything else shows the logged
  method/event/action verb.

- `--format summary`: per-proto event counts with auth attempts / auth-ok,
  top 10 IPs, top 10 sids, top 10 paths, first/last timestamp, span,
  distinct hosts, and a techniques histogram when the field is present.

- `--format svg`: animated growth chart — cumulative distinct hosts over
  time (distinct paths when no event carries a `host`), in ≤ 60 time
  buckets, drawn as SVG bars with SMIL `<animate>` on bar heights so the
  growth animates when the SVG is embedded with `<img>` (e.g. on GitHub).
  Writes to `--out FILE`, or stdout without it.

- `--compare a b`: summary side-by-side per proto (a, b, delta `b-a`),
  totals, and span a vs b.

## Filters

All filters combine (AND) and match exactly, in every mode:

| Flag | Meaning |
|---|---|
| `--proto X` | protocol as logged (case-insensitive), e.g. `ssh` |
| `--sid X` | session id as logged |
| `--ip X` | IP as logged (`ip`, else `srcIp`) |
| `--since WHEN` / `--until WHEN` | inclusive bounds: ISO date (`2027-01-01T00:00:00Z`) or epoch (10-digit = seconds, otherwise milliseconds) |
| `--run X` | run id or name from a marker line (below) |
| `--limit N` | tcpdump mode only: cap lines, then a `… N more` trailer |
| `--out FILE` | write output to a file instead of stdout |
| `-` | read stdin |

Examples:

```sh
node tools/replay/replay.mjs data/events.jsonl --proto ssh --since 2027-01-01T00:00:00Z
node tools/replay/replay.mjs data/events.jsonl --format summary
node tools/replay/replay.mjs data/events.jsonl --format svg --out growth.svg
node tools/replay/replay.mjs --compare data/events.jsonl data/capture/2027-01-01.jsonl
```

### Runs

`Telemetry.startRun` (`src/telemetry.js`) appends marker lines
`{"ts":…, "run":{"id":"r…","name":"…","from":<ms>}}` to `events.jsonl`.
`--run <id|name>` selects events whose `ts` falls in that run's interval
`[from, next run's from)`. Events before the first marker belong to the
implicit first run (`--run first`, a.k.a. `Run 1`). Marker lines themselves
are not events and never appear in the output. `--since`/`--until` need no
markers and work on any log.

## Input tolerance

One JSON object per line; field spellings vary per protocol (`method` /
`event` / `action`, `user` / `username`, `credMark` / `passMark`, …) and are
read tolerantly. Blank lines are skipped. Unparsable lines — including a
torn final line from a crash — are skipped and counted on stderr
(`replay: skipped N bad line(s)`); they do not fail the run.

## Exit codes

- `0` — ok
- `2` — usage error / no input
- `1` — unreadable input file or unwritable `--out` file

## Limits

- The tool shows only what the log already contains. Payloads in capture
  files are already redacted by the app; replay adds no decoding and no
  un-redaction. User/credential values are the censored marks recorded in
  the log — do not point it at unredacted input you would not print.
- Files are read whole into memory (fine for operator-side log analysis;
  don't feed it multi-GB captures). SVG buckets are time-based, ≤ 60.
- Events without a valid `ts` sort last in tcpdump mode and are excluded
  when a time/run filter is active; summary `First`/`Last`/`Span` ignore them.
