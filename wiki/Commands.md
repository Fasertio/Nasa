# Commands

Every `nasa` invocation is `nasa.exe <SUBCOMMAND> [OPTIONS]`. This page
covers `scan`, `resume`, `sessions list`, and `sessions rm`: the full
`--help` output for each, what it does, and real example runs. If this
page ever drifts from what your binary prints, trust `--help`.

```
Usage: nasa.exe <COMMAND>

Commands:
  scan      Run a scan: discover hosts, enumerate shares, triage files, and write reports
  resume    Resume a paused or interrupted session
  sessions  Inspect or clean up session databases
  help      Print this message or the help of the given subcommand(s)
```

## `scan`

Discovers hosts, enumerates their SMB shares and ACLs, triages the files
inside each share against a rule set, and writes report files. Every
`scan` run checkpoints into a session database as it goes, so an
interrupted run (`Ctrl+C`, a crash) can be picked back up with `resume`
instead of starting over.

```
Usage: nasa.exe scan [OPTIONS] <--domain <DOMAIN>|--targets <TARGETS>|--cidr <CIDR>>

Options:
      --domain <DOMAIN>                AD domain to query for computer objects (e.g. `corp.local`). Composable with `--cidr`; mutually exclusive with `--targets`
      --dc <DC>                        Domain controller to bind against; defaults to `--domain` itself. Only meaningful together with `--domain`
      --username <USERNAME>            Username for explicit credentials (requires `--password` and `--domain`). Omit both to use the current Windows session's identity
      --password <PASSWORD>            Password for explicit credentials (requires `--username`)
      --targets <TARGETS>              Plain target-list file (one hostname/IP per line), as an alternative to `--domain`/`--cidr` discovery. Conflicts with both
      --cidr <CIDR>                    Sweep every usable host address in a CIDR range (e.g. `10.0.0.0/24`) for SMB reachability, independent of AD. Composable with `--domain`
      --allow-large-sweep              Lifts the default safety cap that rejects `--cidr` ranges larger than a `/16` (65536 addresses). Only meaningful with `--cidr`
      --threads <THREADS>              Number of hosts scanned concurrently [default: 20]
      --rules <RULES>                  Path to a custom classifier rule TOML file. Defaults to the ruleset embedded in this binary
      --output-dir <OUTPUT_DIR>        Directory the report files are written into [default: nasa-report]
      --formats <FORMATS>              Comma-separated list of report formats to emit [default: html,csv,json]
      --max-file-size <MAX_FILE_SIZE>  Files larger than this (in bytes) are classified by name/extension/path only; their content is never read [default: 10485760]
      --skip-content                   Share enumeration and ACL audit only -- no file is visited, content or otherwise (makes --max-file-size a no-op)
      --include-admin-shares           Include administrative shares (`ADMIN$`, `IPC$`, `C$`, ...) in enumeration
      --session-db <SESSION_DB>        Path to the session database this scan checkpoints into. Defaults to `.nasa-session.sqlite3` inside `--output-dir`
      --no-banner                      Suppress the startup ASCII art banner
  -h, --help                           Print help
```

`--domain`, `--targets`, and `--cidr` form a required choice (give at
least one). `--domain` and `--cidr` can be combined in the same
invocation — their discovered hosts are merged; `--targets` is a
separate mode and conflicts with both.

### Examples

A fixed host list, HTML/CSV/JSON (the default) written to `report1`:

```sh
nasa.exe scan --targets hosts.txt --output-dir report1 --threads 5
```

```
nasa: 1 host(s) scanned, 0 share(s) discovered (0 excessive), 0 finding(s) -- reports written to report1
nasa: session a6c06b48-fbac-4340-9c70-9a215b42c02e completed
```

A direct subnet sweep, share/ACL audit only, 10 concurrent hosts:

```sh
nasa.exe scan --cidr 127.0.0.0/30 --skip-content --output-dir report2 --threads 10
```

```
nasa: paused -- 2 host(s) scanned so far, 0 share(s) discovered (0 excessive), 0 finding(s) -- partial reports written to report2
nasa: session ac76c6c3-9e89-4317-b2f2-c6ef4d27e23e paused, resume it with:
    nasa.exe resume ac76c6c3-9e89-4317-b2f2-c6ef4d27e23e
```

(A scan reports itself as `paused` rather than `completed` whenever one
or more hosts failed outright instead of finishing cleanly — those
hosts are retried on resume.)

A host list with a custom rule file and CSV-only output:

```sh
nasa.exe scan --targets hosts.txt --rules my-rules.toml --formats csv --output-dir report3
```

```
nasa: 1 host(s) scanned, 0 share(s) discovered (0 excessive), 0 finding(s) -- reports written to report3
nasa: session 51ef2534-ada8-4dbf-b4cb-8ad34ce4729d completed
```

### Writing a custom ruleset

`--rules <PATH>` points `scan` at a TOML file instead of the ruleset
embedded in the binary. It replaces the default set rather than
adding to it, so if you want the defaults plus your own rules, start
from a copy of the default rule file and extend it rather than writing
one from scratch.

Each rule is one `[[ClassifierRules]]` table:

```toml
[[ClassifierRules]]
RuleName = "SshPrivateKeyFileName"
EnumerationScope = "FileEnumeration"
MatchAction = "Snaffle"
MatchLocation = "FileName"
WordListType = "Exact"
WordList = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
Triage = "Black"
```

Fields:

- **`RuleName`** — a unique identifier, referenced by `RelayTargets`
  elsewhere in the file and shown in the `rule_name` field of findings.
- **`EnumerationScope`** — when the rule runs: `ShareEnumeration` (once
  per discovered share), `FileEnumeration` (once per file, by
  name/extension/path only, no file reads), or `ContentsEnumeration`
  (once per file with its content read, bounded by `--max-file-size`).
- **`MatchAction`** — what happens on a match: `Snaffle` (emit a finding
  at the rule's `Triage` level), `Discard` (stop considering this item,
  emit nothing — useful for filtering out obvious noise early),
  `Relay` (hand the match to the rule names in `RelayTargets` instead
  of emitting directly), or `CheckForKeys` (parse the match as an X.509
  certificate and escalate to `Red` if it embeds a private key).
- **`MatchLocation`** — what `WordList` is matched against: `ShareName`
  (share rules only), `FileName`, `FileExtension` (no leading dot),
  `Path` (the full file path), or `FileContentAsString`.
- **`WordListType`** — how each `WordList` entry is compared:
  `Exact` (case-insensitive equality), `Contains` (case-insensitive
  substring), or `Regex` (each entry is a regex pattern).
- **`WordList`** — the strings/patterns to match, per `WordListType`.
- **`Triage`** — required unless `MatchAction = "Relay"`: one of
  `Black`, `Red`, `Yellow`, `Green`.
- **`RelayTargets`** — list of `RuleName`s to forward a match to.
  Required (and only meaningful) when `MatchAction = "Relay"`.

A malformed rule file (bad TOML, a missing required field, `Relay`
without `RelayTargets`, or a non-`Relay` rule without `Triage`) fails
at startup with an error naming the problem, before any scanning
begins.

Two more examples, straight from the embedded default ruleset:

A share-name match, no relay needed:

```toml
[[ClassifierRules]]
RuleName = "ShareNameSensitiveAdmin"
EnumerationScope = "ShareEnumeration"
MatchAction = "Snaffle"
MatchLocation = "ShareName"
WordListType = "Contains"
WordList = ["secure", "confidential", "secret", "private", "vault", "restricted"]
Triage = "Red"
```

A regex match against share names:

```toml
[[ClassifierRules]]
RuleName = "ShareNameSysvolAdjacent"
EnumerationScope = "ShareEnumeration"
MatchAction = "Snaffle"
MatchLocation = "ShareName"
WordListType = "Regex"
WordList = ["(?i)^sysvol[-_].*", "(?i).*[-_]sysvol$", "(?i)^netlogon[-_].*"]
Triage = "Red"
```

### Reading the report output

`--output-dir` (default `nasa-report`) gets up to three report formats,
selected with `--formats` (default `html,csv,json`):

```
executive-summary.csv
excessive-privilege-shares.csv
findings.csv
hosts.csv
report.html
report.json
```

**`report.html`** is a single self-contained file (no external
assets — open it from a share or email it) with:

- **Executive summary** — hosts scanned, shares discovered, how many
  carry an excessive-privilege ACE, and a findings count by triage
  severity.
- **Excessive-privilege share table** — one row per offending ACE:
  host, share, path, the offending principal, whether it grants read
  and/or write, and whether it came from the share-level or NTFS
  security descriptor.
- **Findings table** — one row per triage result: host, share, path,
  rule name, triage level, and a 200-character content preview. The
  table is interactive: filter by severity (checkboxes for
  Black/Red/Yellow/Green), extension, host, or share; free-text search
  with inline highlighting; click a column header to sort; 25/50/100/All
  rows per page; per-row ★ Flagged / ✓ Done toggles (saved in your
  browser's local storage only, not written back into the file); copy
  UNC path / parent path buttons; a best-effort "open parent folder"
  link (depends on your browser allowing `file://` UNC navigation).
- **Per-host breakdown** — hostname, DNS name, OS string, share count,
  excessive-share count, and finding count, one row per host.

The severity colors follow the same Black → Red → Yellow → Green order
everywhere in the report: Black is certain compromise if real (a
private key, an `NTDS.DIT`, a password-vault dump), Red needs a human
to confirm it, Yellow is worth a pass once Black/Red are clear, and
Green is background noise (the default rule set never emits Green
findings — only a custom `--rules` file that chooses to `Snaffle` at
that level would).

**CSV files**, one per report table:

- `executive-summary.csv` — one row: `hosts_scanned`,
  `shares_discovered`, `shares_with_excessive_privileges`,
  `findings_black`, `findings_red`, `findings_yellow`, `findings_green`.
- `excessive-privilege-shares.csv` — one row per offending ACE: `host`,
  `share`, `path`, `principal`, `read`, `write`, `acl_source`
  (`Share`/`Ntfs`).
- `findings.csv` — one row per finding: `host`, `share`, `path`,
  `rule_name`, `triage`, `snippet` (the same 200-character preview as
  the HTML report).
- `hosts.csv` — one row per host: `host`, `dns_name`,
  `operating_system`, `share_count`, `excessive_share_count`,
  `finding_count`.

**`report.json`** is the same data as one structured file (the
executive summary plus the three detail tables), for feeding into
another tool or script rather than reading by eye.

## `resume`

Resumes a paused or interrupted session, scanning only the hosts it
hadn't finished yet.

```
Usage: nasa.exe resume [OPTIONS] <SESSION_ID>

Arguments:
  <SESSION_ID>  Id of the paused/interrupted session to resume, or the literal `latest` to resume the most recently updated `running`/`paused` session in `--session-db` without looking its id up first

Options:
      --session-db <SESSION_DB>  Path to the session database the session lives in. Defaults to `nasa-report/.nasa-session.sqlite3`
      --username <USERNAME>      Username for explicit credentials, required if the session being resumed used `--username`/`--password` (must match the username on record)
      --password <PASSWORD>      Password for explicit credentials (requires `--username`). Never stored -- re-supplied fresh at every resume
      --threads <THREADS>        Overrides the concurrency recorded by the original scan
      --no-banner                Suppress the startup ASCII art banner
  -h, --help                     Print help
```

A changed `--rules` file (or a different embedded default, after a
rebuild) is detected at resume time and rejected with a hard error
naming both rule-set hashes, rather than silently mixing two rule sets
into one report.

### Examples

Resume the single paused session in a database by id:

```sh
nasa.exe resume ac76c6c3-9e89-4317-b2f2-c6ef4d27e23e --session-db report2\.nasa-session.sqlite3
```

```
nasa: paused -- 2 host(s) scanned so far, 0 share(s) discovered (0 excessive), 0 finding(s) -- partial reports written to report2
nasa: session ac76c6c3-9e89-4317-b2f2-c6ef4d27e23e paused, resume it with:
    nasa.exe resume ac76c6c3-9e89-4317-b2f2-c6ef4d27e23e
```

Resume whichever session was most recently updated, without looking up
its id first:

```sh
nasa.exe resume latest --session-db report2\.nasa-session.sqlite3
```

If nothing in that database is `running`/`paused`, `nasa` errors
instead of falling through to a parse error:

```
Error: no paused or running session to resume in `report2\.nasa-session.sqlite3`
```

## `sessions list`

Lists every session recorded in a session database.

```
Usage: nasa.exe sessions list [OPTIONS]

Options:
      --session-db <SESSION_DB>  Path to the session database to list. Defaults to the same path `nasa scan` would use by default
  -h, --help                     Print help
```

### Examples

```sh
nasa.exe sessions list --session-db report2\.nasa-session.sqlite3
```

```
ID                                    STATUS           UPDATED   DONE  PENDING  FAILED  SOURCE
ac76c6c3-9e89-4317-b2f2-c6ef4d27e23e  paused        1797497857      1        0       1  cidr=127.0.0.0/30
(UPDATED is a Unix timestamp, seconds since the epoch, UTC)
```

Against an empty or nonexistent database:

```sh
nasa.exe sessions list --session-db report1\.nasa-session.sqlite3
```

```
nasa: no sessions recorded in `report1\.nasa-session.sqlite3`
```

## `sessions rm`

Deletes a session's rows from the session database. Does **not** touch
any report files already written to that session's `--output-dir`.

```
Usage: nasa.exe sessions rm [OPTIONS] <SESSION_ID>

Arguments:
  <SESSION_ID>  Id of the session to delete

Options:
      --session-db <SESSION_DB>  Path to the session database to delete from. Defaults to the same path `nasa scan` would use by default
  -h, --help                     Print help
```

### Examples

```sh
nasa.exe sessions rm a6c06b48-fbac-4340-9c70-9a215b42c02e --session-db report1\.nasa-session.sqlite3
```

```
nasa: deleted session a6c06b48-fbac-4340-9c70-9a215b42c02e
nasa: report files already written are untouched
```

Listing the same database afterwards confirms it's gone:

```sh
nasa.exe sessions list --session-db report1\.nasa-session.sqlite3
```

```
nasa: no sessions recorded in `report1\.nasa-session.sqlite3`
```
