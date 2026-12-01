# nasa

Windows-only Rust tool for Active Directory share recon during engagements.
It merges two kinds of analysis that are usually done with two separate
tools:

- **Share ACL auditing**, in the spirit of PowerHuntShares: enumerate every
  SMB share reachable from a set of AD computers and flag excessive
  privileges (e.g. `Everyone` or `Domain Users` with read/write on a share).
- **Recursive file/content triage**, in the spirit of Snaffler: walk the
  files inside those shares and classify them with a TOML-configurable rule
  engine (interesting filenames, extensions, paths, and file content).

`nasa` only reimplements the *documented behavior and file formats* of
those tools (rule shape, excessive-privilege vocabulary, triage levels). No
source from PowerHuntShares (custom "Other" license) or Snaffler (GPL-3.0)
is copied or vendored anywhere in this repository.

This is a defensive/engagement tool for authorized penetration testing and
red team engagements only.

## Status

Vertical slice complete: every crate has real logic, wired end-to-end by
`nasa-cli`. `cargo build --workspace --release` produces a working
`nasa.exe`. Live AD/SMB environment testing has not been performed
yet -- see [Known gaps](#known-gaps).

## Crate map

| Crate | Responsibility |
|---|---|
| `nasa-core` | Shared types: targets, shares, ACEs, severity, findings, errors. Implements `is_excessive_privilege`. |
| `nasa-discovery` | AD computer discovery (`ldap3`), TCP 445/139 reachability filter, target-list-file fallback. |
| `nasa-smb` | Windows-native share enumeration and ACL collection (`NetShareEnum`, `NetShareGetInfo`, `GetNamedSecurityInfoW`) via the `windows` crate. |
| `nasa-rules` | Snaffler-style TOML classifier rule engine and its `default-rules.toml`. |
| `nasa-scanner` | Orchestrates discovery → SMB enumeration → recursive file walk → rule evaluation, with bounded host concurrency. |
| `nasa-report` | HTML/CSV/JSON report generation mirroring PowerHuntShares' summary/detail structure. |
| `nasa-cli` (bin: `nasa`) | `clap`-based command-line entry point wiring the above together. |

## Requirements

- Windows (the `nasa-smb` crate depends on native Win32 APIs; there is
  no cross-platform fallback).
- Rust, edition 2021.

## Install / build

```sh
cargo build --release -p nasa-cli
# binary at target\release\nasa.exe
```

## Usage

`nasa` needs exactly one of `--domain` (AD computer discovery) or
`--targets` (a plain target-list file) to know what to scan. Credentials
default to the current Windows session; pass `--username`/`--password`
(with `--domain`) for explicit creds.

```
nasa: AD share recon CLI combining PowerHuntShares-style share ACL auditing with Snaffler-style file/content triage

Usage: nasa.exe [OPTIONS] <--domain <DOMAIN>|--targets <TARGETS>>

Options:
      --domain <DOMAIN>                AD domain to query for computer objects (e.g. `corp.local`). Mutually exclusive with `--targets`
      --dc <DC>                        Domain controller to bind against; defaults to `--domain` itself. Only meaningful together with `--domain`
      --username <USERNAME>            Username for explicit credentials (requires `--password` and `--domain`). Omit both `--username` and `--password` to use the current Windows session's identity
      --password <PASSWORD>            Password for explicit credentials (requires `--username`)
      --targets <TARGETS>              Plain target-list file (one hostname/IP per line), as an alternative to `--domain` AD discovery
      --threads <THREADS>              Number of hosts scanned concurrently [default: 20]
      --rules <RULES>                  Path to a custom classifier rule TOML file. Defaults to the ruleset embedded in this binary
      --output-dir <OUTPUT_DIR>        Directory the report files are written into [default: nasa-report]
      --formats <FORMATS>              Comma-separated list of report formats to emit [default: html,csv,json]
      --max-file-size <MAX_FILE_SIZE>  Files larger than this (in bytes) are classified by name/extension/path only; their content is never read [default: 10485760]
      --skip-content                   Skip content scanning entirely (share/filename recon only, matching PowerHuntShares' share-only mode and Snaffler's `-n`)
      --include-admin-shares           Include administrative shares (`ADMIN$`, `IPC$`, `C$`, ...) in enumeration
  -h, --help                           Print help
  -V, --version                        Print version
```

### Example invocations

Scan an AD domain under the current session's identity, every default
format, into `.\report`:

```sh
nasa.exe --domain corp.local --output-dir report
```

Scan a fixed host list with explicit credentials, HTML only, skipping
content scanning (share/filename recon only, like `PowerHuntShares`'
share-only mode or Snaffler's `-n`):

```sh
nasa.exe --targets hosts.txt --domain corp.local --username svc-scan \
    --password '***' --formats html --skip-content
```

Cap content scanning at 2 MiB per file, with a custom ruleset and 50
concurrent hosts:

```sh
nasa.exe --domain corp.local --rules my-rules.toml \
    --max-file-size 2097152 --threads 50
```

### Example output layout

```
report/
├── report.html                       # self-contained dashboard (open in a browser)
├── report.json                       # full report model, for machine consumption
├── executive-summary.csv
├── excessive-privilege-shares.csv
├── findings.csv
└── hosts.csv
```

## Known gaps

- **No live AD/SMB environment testing has been performed.** The pipeline
  is verified end-to-end against a local fixture directory standing in
  for a share (`crates/nasa-scanner/tests/e2e_pipeline.rs`), and
  every crate has unit/integration tests, but nobody has yet pointed this
  tool at a real domain controller or file server. Validate against a
  lab domain before relying on it in an engagement.
- `Credentials::CurrentSession` performs an anonymous LDAP bind rather
  than a true SSPI/Kerberos bind under the caller's session token (see
  `nasa-discovery`'s `Credentials` docs); LDAPS/TLS and
  Kerberos/GSSAPI auth are out of scope for the current implementation.
- AD discovery has no DNS SRV lookup for the domain controller: pass
  `--dc` explicitly on multi-DC domains.

## License

MIT — see [LICENSE](LICENSE).
