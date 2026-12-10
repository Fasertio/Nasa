# Architecture and Limitations

## Crate map

Eight crates, one Cargo workspace, one binary (`nasa`, from `nasa-cli`).

**`nasa-core`** — the shared vocabulary every other crate talks in:
`Target`/`ComputerInfo` (discovery results), `ShareInfo` (an enumerated
share plus its ACL), `AceEntry`/`AcePrincipal`/`AcePermissions`/`ShareAcl`
(the ACL model), `Severity` (the four triage levels), `Finding` (one
triage result), and `NasaError`. It has no I/O and no dependency on any
other `nasa` crate — everything else depends on it, not the other way
around. It also owns `is_excessive_privilege`, the single function that
decides whether an ACE is "excessive": true if the principal is one of
`Everyone`, `Authenticated Users`, `BUILTIN\Users`, `Domain Users`, or
`Domain Computers`, *and* the ACE grants read or write (directly, or via
`FULL_CONTROL`). Any other principal — a specific user, a scoped security
group, even `BUILTIN\Administrators` — is represented as
`AcePrincipal::Other` and is never flagged, no matter what it's granted.

**`nasa-discovery`** — turns `--domain`, `--targets`, or `--cidr` into a
list of hosts to scan. For `--domain`, it opens an LDAP connection
(`ldap3`) to `--dc` (or `--domain` itself), performs a simple bind, and
searches `(objectClass=computer)` over the domain's base DN, pulling
`dNSHostName`, `operatingSystem`, and `name` for each result — this
source is scoped strictly to AD computer objects, so anything that was
never domain-joined (or was removed from AD but still runs a share) is
invisible to it, full stop. `--cidr` sidesteps that: it enumerates every
usable address in the given IPv4 range directly, with no AD/DNS lookup
at all, which is exactly the gap for a NAS appliance, workgroup machine,
or Linux/Samba box — but it only covers subnets you already know to
sweep, so it doesn't replace AD discovery for "I don't know my own
network layout" situations. `--domain` and `--cidr` are composable in
`nasa-scanner` (unlike `--targets`, which is a separate, mutually
exclusive mode): when both are given, both run and their host lists are
merged by an exact, case-insensitive match on hostname/DNS name. That
dedup is deliberately literal, not clever — there's no reverse-DNS step,
so it cannot recognize that AD's `SRV01` and the sweep's `10.0.0.5` are
the same physical host; combining the two sources **can and will scan
such a host twice**, once under each label, unless the operator already
knows to scope `--cidr` around what AD already covers. Either source's
host list (or the `--targets` file's list) is then filtered down to
hosts that actually answer on TCP 445 or 139, so the scanner doesn't burn
time retrying dead hosts later in the pipeline.

**`nasa-smb`** — the only crate that can't be built for a non-Windows
target, because it's a thin, direct wrapper around three Win32 APIs:
`NetShareEnum` (list shares on a host), `NetShareGetInfo` at
information level 502 (share-level security descriptor), and
`GetNamedSecurityInfoW` (NTFS security descriptor on the share's
filesystem root). It also does the security-descriptor-to-`AceEntry`
translation, including resolving well-known SIDs back to the
`AcePrincipal` variants `nasa-core` cares about.

**`nasa-rules`** — the TOML classifier engine: parses `[[ClassifierRules]]`
tables into a validated, compiled rule set (`RuleSet`), and evaluates them
against shares (`ShareEnumeration`), file names/paths
(`FileEnumeration`), and file content (`ContentsEnumeration`). Owns the
embedded `default-rules.toml` (30 rules), baked into the binary via
`include_str!` so there's no runtime dependency on a file next to the
executable. Full schema and worked examples: [Rules-Engine](Rules-Engine.md).

**`nasa-session`** — owns the SQLite schema (via `rusqlite`'s `bundled`
feature, so no system SQLite dependency) and every session CRUD
operation: creating a session, checkpointing a host's shares/findings as
`done`, marking a host `failed`, listing pending hosts, loading
completed results, and the ruleset-hash check that guards a `nasa
resume` against a changed rule set. No scan-pipeline logic of its own —
`nasa-scanner` calls into it. Full story: [Sessions-and-Resume](Sessions-and-Resume.md).

**`nasa-scanner`** — the orchestrator: takes a `ScanConfig`
(discovery source, credentials, thread count, rule set, size cap,
skip-content flag, admin-share flag) and runs discovery → SMB share
enumeration → recursive file walk → rule evaluation, with a `tokio`
semaphore bounding how many hosts are processed concurrently
(`--threads`), a background `Ctrl+C` listener that stops new hosts from
being dispatched (letting in-flight ones finish), and per-host
checkpointing into `nasa-session` as each one completes. Returns the
scan outcome (computers, shares, findings) for `nasa-report` to turn
into a report.

**`nasa-report`** — builds one `ReportModel` from a scan's raw results
(computers, shares, findings) and renders it to `html`, `csv`, and
`json`. All three formats read from the same model so they can't drift
out of sync with each other. Full field-by-field breakdown:
[Report-Format](Report-Format.md).

**`nasa-cli`** (binary: `nasa`) — `clap`-derive argument parsing and
validation, structured as `scan`/`resume`/`sessions` subcommands. `scan`
resolves credentials/discovery/rules, creates a session, runs the scan,
builds the report model, writes every requested format, and prints the
one-line summary (naming the session id, and a `resume` command if
paused). `resume` validates and continues a paused/interrupted session.
`sessions list`/`rm` inspect/clean up the session database.

## Why Windows-only, and what that trades away

`nasa-smb` is a deliberate bet on native Win32 ACL APIs over a
cross-platform SMB client library. The payoff: `GetNamedSecurityInfoW`
and `NetShareGetInfo` give you the actual security descriptor Windows
uses to make access decisions, not a library's reconstruction of one —
there's no translation layer that could silently get an ACE wrong. The
cost: no Linux/macOS build, ever, without replacing that crate entirely
with something built on a userspace SMB client (which would then need its
own, separate ACL-parsing logic that *could* get it wrong). Given that
this tool exists specifically to answer "what does Windows actually think
this ACL grants," native APIs were the only answer that didn't introduce
exactly the kind of uncertainty the tool is supposed to remove.

## Known limitations

**No live AD/SMB environment has been used to test this.** Every crate
has unit tests, and the full pipeline is verified end-to-end against a
local fixture directory standing in for a share
(`crates/nasa-scanner/tests/e2e_pipeline.rs`), but nobody has pointed this
at a real domain controller or a real file server yet. The LDAP query
shape, the SMB enumeration calls, and the ACL translation are implemented
against documented Win32/LDAP behavior, not validated against a live
domain's quirks (weird SID resolution, oddly configured shares,
throttling, etc.). Run it against a lab domain and sanity-check the
output before relying on it in a real engagement.

**`Credentials::CurrentSession` is not a real identity bind.** When you
don't pass `--username`/`--password`, `nasa` performs an **anonymous**
LDAP simple bind (`ldap.simple_bind("", "")`), not an SSPI/Kerberos bind
under your actual Windows logon session's token. If your target domain
doesn't permit anonymous LDAP queries (most hardened domains don't), AD
discovery under `CurrentSession` will fail or return nothing — pass
explicit credentials instead. Wiring a real SSPI/Kerberos bind so this
variant genuinely reuses the calling session's identity is unimplemented.

**No LDAPS/TLS.** Both the anonymous and explicit-credential binds go out
over plain LDAP. An explicit-credential bind sends the password in the
clear over that connection unless something else in the network path
encrypts it. There is no `ldaps://` option and no StartTLS.

**No DNS SRV-based DC discovery.** `nasa` doesn't query `_ldap._tcp.dc.
_msdcs.<domain>` or anything like it to find a domain controller — it
binds to whatever `--dc` names, or to `--domain` itself if `--dc` is
omitted. On a single-DC domain this is academic; on a multi-DC domain,
omitting `--dc` means you're relying on `--domain` happening to resolve
to a DC you're fine hitting.

**License and provenance.** MIT-licensed, built from scratch against the
*documented* behavior of PowerHuntShares and Snaffler (the excessive-
privilege vocabulary, the rule shape, the triage levels) — no source from
either is vendored or copied anywhere in this repository. PowerHuntShares
ships under a custom "Other" license and Snaffler under GPL-3.0; both are
incompatible with redistributing code under MIT, which is why this is an
independent implementation rather than a fork or wrapper of either.
