# Quick Start

This walks through your first run, both ways of telling `nasa` what to
scan, and what to do with the output. It assumes you already built the
binary — see [Installation](Installation.md) if not.

## 1. Decide how you're pointing it at targets

`nasa` has three ways to get a host list, and at least one is required —
`--targets` is mutually exclusive with the other two (enforced by `clap`
at parse time, not just documented convention), but `--domain` and
`--cidr` are composable: give both in the same invocation and `nasa` runs
both discovery mechanisms and merges the results (see
[CLI Reference](CLI-Reference.md#combining---domain-and---cidr) for the
merge/dedup details and its documented limitation).

**Option A: AD discovery (`--domain`).** `nasa` binds to the domain
controller over LDAP and queries `(objectClass=computer)` across the
domain's subtree, pulling back every computer object with a resolvable
name. This is the mode you want when you have domain visibility and want
broad coverage without maintaining a host list by hand.

```sh
nasa.exe scan --domain corp.local
```

By default this binds anonymously (see
[Architecture and Limitations](Architecture-and-Limitations.md) — `nasa`
does not do a real Kerberos bind under your current session). If you have
credentials for a service account with read access to AD, pass them
explicitly:

```sh
nasa.exe scan --domain corp.local --username svc-scan --password «redacted-secret»
```

On a domain with more than one DC, LDAP has no automatic way here to pick
the "right" one — `nasa` just binds to whatever `--domain` resolves to.
If that's not the DC you want, name it:

```sh
nasa.exe scan --domain corp.local --dc dc02.corp.local
```

**Option B: a fixed host list (`--targets`).** Useful when you already
have a target list from a previous phase (nmap, BloodHound, a scope
document) and don't want to wait on or depend on AD discovery. The file
is one hostname or IP per line:

```
filesrv01.corp.local
10.10.5.12
fileserver-legacy
```

```sh
nasa.exe scan --targets hosts.txt
```

Note `--targets` doesn't require `--domain` at all — if you're scanning a
plain host list with no AD credentials, you can omit `--domain` entirely
and `nasa` connects under the current Windows session.

**Combining `--domain` and `--cidr`.** Unlike `--targets`, `--domain` and
`--cidr` aren't mutually exclusive with each other — pass both to run AD
discovery and a CIDR sweep in the same invocation, getting "everything AD
knows about, plus whatever's listening on this subnet that AD doesn't
know about" without running `nasa` twice and reconciling two report
directories by hand:

```sh
nasa.exe scan --domain corp.local --cidr 10.0.0.0/24
```

The two host lists are merged by an exact, case-insensitive match on
hostname/DNS name, with no reverse-DNS step — so a host AD reports as
`SRV01` and the same physical box showing up as `10.0.0.5` from the sweep
will **not** be recognized as the same host and will be scanned twice.
That's a known limitation, not a bug; see
[CLI Reference](CLI-Reference.md#combining---domain-and---cidr).

## 2. Run it

A full domain discovery run with every default:

```sh
nasa.exe scan --domain corp.local --output-dir report
```

`nasa` discovers computers, filters to ones reachable on TCP 445/139,
enumerates shares and ACLs on each, walks files inside non-admin shares
(unless you pass `--include-admin-shares`), classifies them against the
embedded rule set, and writes `html`, `csv`, and `json` reports into
`report/`. Progress goes to stderr at `INFO` level (`RUST_LOG` controls
verbosity — `RUST_LOG=debug` for per-file detail).

When it finishes you'll see a one-line summary on stdout:

```
nasa: 42 host(s) scanned, 118 share(s) discovered (7 excessive), 213 finding(s) -- reports written to report
```

## 3. What lands in `--output-dir`

```
report/
  report.html                      self-contained HTML dashboard
  report.json                      the full report model, one file
  executive-summary.csv            one row: hosts/shares/findings counts
  excessive-privilege-shares.csv    one row per offending ACE
  findings.csv                      one row per triage finding
  hosts.csv                         (see Report-Format.md for exact columns)
```

**Open `report.html` first.** It's a single self-contained file (no
external assets to carry around) with an executive summary, the
excessive-privilege share table, the findings table sorted by triage
severity, and a per-host breakdown. That's where you triage results
during an engagement — the CSVs exist for filtering/sorting in a
spreadsheet or feeding into other tooling, and `report.json` for anything
scripted.

Full breakdown of every field in every output: [Report Format](Report-Format.md).

## 4. Narrowing or widening the scan

Skip content scanning entirely (share/filename recon only — fast, no file
reads, useful for a first pass or a very large environment):

```sh
nasa.exe scan --domain corp.local --skip-content
```

Point at a custom rule set instead of the embedded default (see
[Rules Engine](Rules-Engine.md) for the schema):

```sh
nasa.exe scan --domain corp.local --rules my-rules.toml
```

Tune concurrency and the content-read size cap:

```sh
nasa.exe scan --domain corp.local --threads 50 --max-file-size 2097152
```

## 5. If it gets interrupted

Every scan is automatically resumable -- `Ctrl+C` pauses cleanly rather
than losing progress:

```sh
nasa.exe sessions list
nasa.exe resume 7c1e4b7a-...-f2a9
```
