# CLI Reference

Verified against `nasa.exe --help`. If this drifts from what your binary
actually prints, trust the binary — this file can go stale, `--help`
can't.

```
Usage: nasa.exe [OPTIONS] <--domain <DOMAIN>|--targets <TARGETS>>
```

`--domain` and `--targets` form a required, mutually exclusive group:
you must pass exactly one.

## `--domain <DOMAIN>`

AD domain to query for computer objects (e.g. `corp.local`). Triggers
LDAP-based discovery: binds to the domain (or `--dc`, if given), searches
`(objectClass=computer)` over the domain's subtree, and scans every
computer object returned. Mutually exclusive with `--targets`.

Use this when you have domain visibility and want full coverage without
hand-maintaining a host list.

## `--dc <DC>`

Domain controller to bind against for the LDAP discovery; defaults to
`--domain` itself. Only meaningful together with `--domain` (clap enforces
`requires = "domain"`).

Use this on any domain with more than one DC — `nasa` has no DNS SRV
lookup to find the right one, so without `--dc` it just binds to whatever
`--domain` resolves to, which may or may not be a DC you want to hit.

## `--username <USERNAME>` / `--password <PASSWORD>`

Explicit credentials for the LDAP bind (and, downstream, the SMB
connections). `--username` requires both `--password` and `--domain`.
Omit both to fall back to `Credentials::CurrentSession` — which in the
current implementation is an **anonymous** LDAP simple bind, not your
actual logged-in identity (see
[Architecture and Limitations](Architecture-and-Limitations.md)).

Use explicit creds whenever the environment doesn't allow anonymous LDAP
binds, or when you're scanning under a dedicated low-privilege scan
account rather than your interactive session. There is no LDAPS — the
bind goes out as a simple bind, cleartext unless something else encrypts
the transport.

## `--targets <TARGETS>`

Plain target-list file, one hostname or IP per line, as an alternative to
`--domain` AD discovery. Mutually exclusive with `--domain`.

Use this when you already have a host list from another phase of the
engagement (BloodHound, nmap, a scope doc) and don't need or want AD
discovery.

## `--threads <THREADS>` (default: `20`)

Number of hosts scanned concurrently, enforced via a bounded semaphore in
`nasa-scanner` (not a literal OS-thread-per-host model — it bounds
how many hosts are in flight at once across the async runtime).

Raise it on a large, fast internal network to cut wall-clock time; lower
it if you're trying to stay quiet, or the target network/DCs are fragile
and you don't want to hammer them with simultaneous SMB sessions.

## `--rules <RULES>`

Path to a custom classifier rule TOML file. Defaults to the ruleset
embedded in the binary at build time (`default-rules.toml`, 30 rules —
see [Rules Engine](Rules-Engine.md)).

Use this to tune false-positive rate for a specific environment (e.g. an
org whose generic file share naming trips `ShareNameITOrInfra`), add
client-specific credential patterns, or narrow scope to only the rule
categories relevant to a given engagement.

## `--output-dir <OUTPUT_DIR>` (default: `nasa-report`)

Directory the report files are written into. Created if it doesn't exist.

## `--formats <FORMATS>` (default: `html,csv,json`)

Comma-separated list of report formats to emit; any combination of
`html`, `csv`, `json`. An unknown entry is a hard error before the scan
even starts.

Use `--formats html` alone for a quick interactive look, or `--formats
json` alone when `nasa` is one stage in an automated pipeline and nothing
downstream reads the HTML/CSV files.

## `--max-file-size <MAX_FILE_SIZE>` (default: `10485760`, i.e. 10 MiB)

Files larger than this, in bytes, are classified by name/extension/path
only — their content is never read into memory. This exists both as a
performance bound (don't read a 40 GB VM disk image into memory just to
regex it) and a safety bound (a malicious or corrupted file can't cause
an unbounded read).

Lower it on a slow link or when you only care about config/script-sized
files; raise it if you specifically need content-scanning inside larger
files (e.g. database dumps the rule set's `DatabaseDumpExtensions` rule
would otherwise only flag by extension).

## `--skip-content`

Skip content scanning entirely — share/filename recon only, matching
PowerHuntShares' share-only mode and Snaffler's `-n`. No file content is
ever opened; only share ACLs and file names/extensions/paths are
evaluated.

Use this for a fast first pass across a large environment, or when file
content reads aren't authorized/in scope for a given engagement phase but
share ACL auditing and filename triage are.

## `--include-admin-shares`

Include administrative shares (`ADMIN$`, `IPC$`, `C$`, ...) in
enumeration. Off by default because these exist on every Windows host and
mostly just add noise (every single host contributes a `C$` and `ADMIN$`
row) without adding much signal — their ACLs are standard and their
content is the whole C: drive, which isn't what a share-recon pass is
usually hunting for.

Turn it on when you specifically want to confirm admin-share
reachability/ACLs as part of a privilege escalation path, or when a
target environment has (misconfigured) non-standard ACLs on an admin
share you want in the report.

## `-h, --help` / `-V, --version`

Standard `clap`-generated help and version output.
