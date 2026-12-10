# nasa

Windows-only Rust tool for Active Directory share recon during engagements.
It does the job normally split across two tools: it audits SMB share ACLs
the way PowerHuntShares does, and it walks the files inside those shares
and triages them for interesting content the way Snaffler does — both in
one binary, one scan, one report.

The two halves feed each other but stay conceptually separate. The ACL
auditor enumerates every share on every reachable host and flags shares
where `Everyone`, `Authenticated Users`, `BUILTIN\Users`, `Domain Users`,
or `Domain Computers` has read or write access — the "excessive privilege"
vocabulary PowerHuntShares uses. The file triage engine then recurses into
those shares and classifies files by name, extension, path, and content
against a TOML rule set modeled on Snaffler's: a rule can `Discard` a
match (obvious noise, stop looking), `Snaffle` it (emit a finding),
`Relay` it to another rule for a closer look (e.g. "this extension looks
like a cert, now check if it actually embeds a private key"), or
`CheckForKeys` on parsed certificate content.

`nasa` reimplements the *documented behavior* of PowerHuntShares and
Snaffler — the excessive-privilege definition, the rule shape, the triage
levels — from scratch. No source from either tool is vendored:
PowerHuntShares ships under a custom "Other" license and Snaffler under
GPL-3.0, both incompatible with shipping this as MIT.

This is a tool for authorized penetration testing and red team engagements.
Point it at a domain you don't have permission to test and you own
whatever happens next.

## Architecture

Eight crates in one Cargo workspace, one binary (`nasa`):

| Crate | Responsibility |
|---|---|
| `nasa-core` | Shared types — targets, shares, ACEs, severity, findings — and `is_excessive_privilege`, the one function that decides what counts as an overly broad grant. No I/O. |
| `nasa-discovery` | AD computer discovery over LDAP (`ldap3`), plus a TCP 445/139 reachability filter so the scanner doesn't waste time on dead hosts. Also the `--targets` file fallback and the `--cidr` direct-sweep source. |
| `nasa-smb` | Native Win32 share enumeration and ACL collection — `NetShareEnum`, `NetShareGetInfo`, `GetNamedSecurityInfoW` — via the `windows` crate. The reason this tool doesn't run on Linux. |
| `nasa-rules` | The Snaffler-style TOML rule engine and the embedded `default-rules.toml` (30 rules). Compiles and evaluates rules; see [wiki/Rules-Engine.md](wiki/Rules-Engine.md). |
| `nasa-session` | SQLite-backed (`rusqlite`, bundled) scan session storage: schema, CRUD, and the ruleset-hash check that guards a resume against a changed rule set. See [wiki/Sessions-and-Resume.md](wiki/Sessions-and-Resume.md). |
| `nasa-scanner` | Orchestration: discovery → SMB enumeration → recursive file walk → rule evaluation, with bounded per-host concurrency via a semaphore, `Ctrl+C`-driven pause, and per-host checkpointing into `nasa-session`. |
| `nasa-report` | Builds one `ReportModel` from scan results and renders it to HTML, CSV, and JSON so the three formats can't drift apart. |
| `nasa-cli` (bin: `nasa`) | `clap`-derive command-line entry point, structured as `scan`/`resume`/`sessions` subcommands, wiring all of the above together. |

The Win32-native `nasa-smb` crate is the architectural decision worth
calling out: it means no cross-platform build, but also no dependency on
a userspace SMB client library and direct access to the Windows ACL APIs
that actually describe a share's security descriptor. Full rationale and
the rest of the limitations list live in
[wiki/Architecture-and-Limitations.md](wiki/Architecture-and-Limitations.md).

## Building it

Requires Windows and a Rust toolchain (edition 2021; developed against
rustc 1.100). There's no cross-compilation path — `nasa-smb` calls Win32
APIs directly, so this doesn't build for Linux or macOS targets.

```sh
cargo build --release -p nasa-cli
# binary lands at target/release/nasa.exe
```

See [wiki/Installation.md](wiki/Installation.md) for the longer version.

## First run

`nasa` is a subcommand CLI: `nasa scan` runs a scan, `nasa resume`
continues a paused or interrupted one, `nasa sessions` inspects/cleans up
the session database every scan automatically writes to. See
[wiki/Sessions-and-Resume.md](wiki/Sessions-and-Resume.md) for the full
pause/resume story — the short version is: every `nasa scan` run is
resumable, no flag required; `Ctrl+C` pauses cleanly and names the
`nasa resume <id>` command to continue.

`nasa scan` needs at least one of `--domain` (AD computer discovery over
LDAP), `--targets` (a flat host list), or `--cidr` (a direct SMB sweep of
an IP range, independent of AD) to know what to scan. `--domain` and
`--cidr` are composable — pass both in the same run and `nasa` runs both
discovery mechanisms and merges the results. `--targets` is a separate
mode (an operator-supplied list, not a discovery mechanism) and still
conflicts with the other two. Credentials default to the current Windows
session; add `--username`/`--password` (with `--domain`) for explicit
creds.

Scan an entire AD domain under the current session's identity, writing
every report format to `./report`:

```sh
nasa.exe scan --domain corp.local --output-dir report
```

Scan a fixed host list with explicit credentials, HTML only, skipping
content scanning entirely — equivalent to PowerHuntShares' share-only
mode or Snaffler's `-n`:

```sh
nasa.exe scan --targets hosts.txt --username svc-scan ^
    --password "***" --formats html --skip-content
```

Full AD discovery against a specific DC, a custom rule set, and 50
concurrent hosts instead of the default 20:

```sh
nasa.exe scan --domain corp.local --dc dc01.corp.local --rules my-rules.toml --threads 50
```

Sweep a subnet directly for SMB hosts that will never show up in AD — a
NAS appliance, a workgroup machine, a Linux/Samba box:

```sh
nasa.exe scan --cidr 10.0.5.0/24 --skip-content
```

Everything AD knows about, plus whatever's actually listening on a given
subnet that AD doesn't know about, in one run:

```sh
nasa.exe scan --domain corp.local --cidr 10.0.0.0/24 --skip-content
```

`--domain` and `--cidr` results are merged by an exact, case-insensitive
match on hostname/DNS name — there's no reverse-DNS step, so a host that
shows up as `SRV01` from AD and as `10.0.0.5` from the sweep **will be
scanned twice**, once under each label, unless you already know they're
the same box and only pass one of the two sources for it.

If a scan is interrupted (`Ctrl+C`, or the process dies), pick it back up
without re-scanning what already finished:

```sh
nasa.exe sessions list
nasa.exe resume 7c1e4b7a-...-f2a9
```

Open `report/report.html` first — it's the dashboard: executive summary,
the excessive-privilege share table, the findings table by triage level,
and a per-host breakdown. The CSVs and `report.json` carry the same data
for scripting or feeding into other tooling. Step-by-step walkthrough of
what to open and in what order: [wiki/Quick-Start.md](wiki/Quick-Start.md).

## Flags

```
Usage: nasa.exe <COMMAND>

Commands:
  scan      Run a scan: discover hosts, enumerate shares, triage files, and write reports
  resume    Resume a paused or interrupted session
  sessions  Inspect or clean up session databases
  help      Print this message or the help of the given subcommand(s)

Usage: nasa.exe scan [OPTIONS] <--domain <DOMAIN>|--targets <TARGETS>|--cidr <CIDR>>

      --domain <DOMAIN>                AD domain to query for computer objects (e.g. `corp.local`). Composable with `--cidr`; mutually exclusive with `--targets`
      --dc <DC>                        Domain controller to bind against; defaults to `--domain` itself
      --username <USERNAME>            Username for explicit credentials (requires `--password` and `--domain`)
      --password <PASSWORD>            Password for explicit credentials (requires `--username`)
      --targets <TARGETS>              Plain target-list file (one hostname/IP per line), instead of `--domain`/`--cidr` discovery
      --cidr <CIDR>                    Sweep every host address in a CIDR range (e.g. `10.0.0.0/24`) for SMB reachability, independent of AD. Composable with `--domain`
      --allow-large-sweep              Lift the `--cidr` safety cap rejecting ranges larger than a /16 (requires `--cidr`)
      --threads <THREADS>              Hosts scanned concurrently [default: 20]
      --rules <RULES>                  Path to a custom classifier rule TOML file. Defaults to the embedded ruleset
      --output-dir <OUTPUT_DIR>        Directory the report files are written into [default: nasa-report]
      --formats <FORMATS>              Comma-separated report formats to emit [default: html,csv,json]
      --max-file-size <MAX_FILE_SIZE>  Files larger than this (bytes) are classified by name/extension/path only, never read [default: 10485760]
      --skip-content                   Skip content scanning entirely (share/filename recon only)
      --include-admin-shares           Include ADMIN$, IPC$, C$, ... in enumeration
      --session-db <SESSION_DB>        Path to the session database this scan checkpoints into [default: <output-dir>/.nasa-session.sqlite3]
      --no-banner                      Suppress the startup ASCII art banner
  -h, --help                           Print help
  -V, --version                        Print version

Usage: nasa.exe resume [OPTIONS] <SESSION_ID>

      --session-db <SESSION_DB>  Path to the session database [default: nasa-report/.nasa-session.sqlite3]
      --username <USERNAME>      Required if the session used explicit credentials
      --password <PASSWORD>      Required if the session used explicit credentials
      --threads <THREADS>        Overrides the concurrency recorded by the original scan

Usage: nasa.exe sessions <COMMAND>

Commands:
  list  List every session recorded in a session database
  rm    Delete a session's rows (does not touch report files already written)
```

Every flag, with its default and a "when would I actually use this"
example, is in [wiki/CLI-Reference.md](wiki/CLI-Reference.md). The full
pause/resume/sessions story is in
[wiki/Sessions-and-Resume.md](wiki/Sessions-and-Resume.md).

## Known limitations

No live AD/SMB environment has been used to test this yet. The pipeline is
verified end-to-end against a local fixture directory standing in for a
share (`crates/nasa-scanner/tests/e2e_pipeline.rs`), and every crate has
unit and integration tests, but nobody has pointed this at a real domain
controller or file server. Validate against a lab domain before relying
on it during an engagement.

`Credentials::CurrentSession` — the default when you don't pass
`--username`/`--password` — does an anonymous LDAP simple bind, not a
real Kerberos/SSPI bind under your logon session's token. There is no
LDAPS/TLS support, so an explicit-credential bind goes out as a plaintext
LDAP simple bind unless the transport is encrypted some other way. There
is no DNS SRV-based DC auto-discovery — on a multi-DC domain, pass `--dc`
explicitly or you'll bind against whatever `--domain` resolves to first.

The session database is itself sensitive recon data at rest — once a
scan runs, it holds hostnames, share names, and finding
snippets/descriptions, unencrypted, same trust level as the report files
in `--output-dir`. It never stores a password, in any form: resuming an
explicit-credentials session always asks for `--username`/`--password`
again. See [wiki/Sessions-and-Resume.md](wiki/Sessions-and-Resume.md).

Full list, with the reasoning behind each gap, in
[wiki/Architecture-and-Limitations.md](wiki/Architecture-and-Limitations.md).

## License

MIT — see [LICENSE](LICENSE).
