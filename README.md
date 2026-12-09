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

Seven crates in one Cargo workspace, one binary (`nasa`):

| Crate | Responsibility |
|---|---|
| `nasa-core` | Shared types — targets, shares, ACEs, severity, findings — and `is_excessive_privilege`, the one function that decides what counts as an overly broad grant. No I/O. |
| `nasa-discovery` | AD computer discovery over LDAP (`ldap3`), plus a TCP 445/139 reachability filter so the scanner doesn't waste time on dead hosts. Also the `--targets` file fallback and the `--cidr` direct-sweep source. |
| `nasa-smb` | Native Win32 share enumeration and ACL collection — `NetShareEnum`, `NetShareGetInfo`, `GetNamedSecurityInfoW` — via the `windows` crate. The reason this tool doesn't run on Linux. |
| `nasa-rules` | The Snaffler-style TOML rule engine and the embedded `default-rules.toml` (30 rules). Compiles and evaluates rules; see [wiki/Rules-Engine.md](wiki/Rules-Engine.md). |
| `nasa-scanner` | Orchestration: discovery → SMB enumeration → recursive file walk → rule evaluation, with bounded per-host concurrency via a semaphore. |
| `nasa-report` | Builds one `ReportModel` from scan results and renders it to HTML, CSV, and JSON so the three formats can't drift apart. |
| `nasa-cli` (bin: `nasa`) | `clap`-derive command-line entry point wiring all of the above together. |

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

`nasa` needs at least one of `--domain` (AD computer discovery over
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
nasa.exe --domain corp.local --output-dir report
```

Scan a fixed host list with explicit credentials, HTML only, skipping
content scanning entirely — equivalent to PowerHuntShares' share-only
mode or Snaffler's `-n`:

```sh
nasa.exe --targets hosts.txt --username svc-scan ^
    --password "***" --formats html --skip-content
```

Full AD discovery against a specific DC, a custom rule set, and 50
concurrent hosts instead of the default 20:

```sh
nasa.exe --domain corp.local --dc dc01.corp.local --rules my-rules.toml --threads 50
```

Sweep a subnet directly for SMB hosts that will never show up in AD — a
NAS appliance, a workgroup machine, a Linux/Samba box:

```sh
nasa.exe --cidr 10.0.5.0/24 --skip-content
```

Everything AD knows about, plus whatever's actually listening on a given
subnet that AD doesn't know about, in one run:

```sh
nasa.exe --domain corp.local --cidr 10.0.0.0/24 --skip-content
```

`--domain` and `--cidr` results are merged by an exact, case-insensitive
match on hostname/DNS name — there's no reverse-DNS step, so a host that
shows up as `SRV01` from AD and as `10.0.0.5` from the sweep **will be
scanned twice**, once under each label, unless you already know they're
the same box and only pass one of the two sources for it.

Open `report/report.html` first — it's the dashboard: executive summary,
the excessive-privilege share table, the findings table by triage level,
and a per-host breakdown. The CSVs and `report.json` carry the same data
for scripting or feeding into other tooling. Step-by-step walkthrough of
what to open and in what order: [wiki/Quick-Start.md](wiki/Quick-Start.md).

## Flags

```
Usage: nasa.exe [OPTIONS] <--domain <DOMAIN>|--targets <TARGETS>|--cidr <CIDR>>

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
  -h, --help                           Print help
  -V, --version                        Print version
```

Every flag, with its default and a "when would I actually use this"
example, is in [wiki/CLI-Reference.md](wiki/CLI-Reference.md).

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

Full list, with the reasoning behind each gap, in
[wiki/Architecture-and-Limitations.md](wiki/Architecture-and-Limitations.md).

## License

MIT — see [LICENSE](LICENSE).
