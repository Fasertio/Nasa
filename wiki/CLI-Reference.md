# CLI Reference

Verified against `nasa.exe scan --help`. If this drifts from what your
binary actually prints, trust the binary — this file can go stale,
`--help` can't. See [Sessions-and-Resume](Sessions-and-Resume.md) for
`nasa resume` (including `nasa resume latest`) and `nasa sessions`.

```
Usage: nasa.exe scan [OPTIONS] <--domain <DOMAIN>|--targets <TARGETS>|--cidr <CIDR>>
```

`--domain`, `--targets` and `--cidr` form a required `ArgGroup` (one or
more must be given). `--domain` and `--cidr` are composable — give both
and `nasa` runs AD discovery and the CIDR sweep in the same invocation,
merging the resulting host lists. `--targets` conflicts with both of
them (`conflicts_with_all`): it's an operator-supplied list, not a
discovery mechanism, so it doesn't combine with the other two.

## `--domain <DOMAIN>`

AD domain to query for computer objects (e.g. `corp.local`). Triggers
LDAP-based discovery: binds to the domain (or `--dc`, if given), searches
`(objectClass=computer)` over the domain's subtree, and scans every
computer object returned. Composable with `--cidr` in the same run;
mutually exclusive with `--targets`.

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
`--domain`/`--cidr` discovery. Conflicts with both (`conflicts_with_all =
["domain", "cidr"]`): a target list is an operator-supplied list, not a
discovery mechanism, so it never combines with the others.

Use this when you already have a host list from another phase of the
engagement (BloodHound, nmap, a scope doc) and don't need or want AD
discovery.

## `--cidr <CIDR>`

Sweep every usable host address in a CIDR range (e.g. `10.0.0.0/24`)
directly for SMB reachability, independent of AD. For each address, probes
TCP ports 445/139 exactly like the other two discovery sources — there's
no AD or DNS data to attach, so each host shows up in the report as its
bare IP. Composable with `--domain` in the same run; mutually exclusive
with `--targets`.

IPv4 ranges with a prefix shorter than `/31` exclude the network and
broadcast addresses; IPv6 CIDRs are rejected outright rather than
mis-enumerated (not implemented, on purpose — see
[Architecture and Limitations](Architecture-and-Limitations.md)).

Ranges larger than a `/16` (65536 addresses) are rejected by default —
that's 65536+ SMB connect attempts, and an accidental `/8` would be 16
million, which is both a self-inflicted denial-of-service and something
that lights up every IDS in range. Pass `--allow-large-sweep` if you
genuinely mean to sweep that much.

Use this for the host that AD discovery can never see: a NAS appliance, a
workgroup machine, a Linux/Samba server, or a box that was decommissioned
from the domain but still serves shares — none of these have an AD
computer object, so `--domain` mode is structurally blind to them. You do
need to already know which subnet to sweep; `--cidr` finds live SMB hosts
in a range you give it, it doesn't discover your network layout for you.

## Combining `--domain` and `--cidr`

Both flags may be given in the same invocation: `nasa` runs AD discovery
and the CIDR sweep (CIDR first, since expanding a range is instant local
computation while the LDAP call has real network latency), then merges
the two host lists before the SMB-reachability filter runs.

```sh
nasa.exe scan --domain corp.local --cidr 10.0.0.0/24 --skip-content
```

The merge is useful for exactly the case AD-only or CIDR-only coverage
each miss: "everything AD knows about, plus whatever's actually listening
on this subnet that AD doesn't know about" — in one run instead of two
separate scans you'd have to reconcile by hand.

**Dedup is honest, not clever.** The merge drops a host from the second
source only if it's an exact, case-insensitive match on `hostname` (or
`dns_name`, when both sides have one) against a host already added from
an earlier source. There is no reverse-DNS or name-resolution step. So if
AD reports a computer as `SRV01` and the CIDR sweep finds the same
physical machine at `10.0.0.5`, `nasa` has no way to know they're the
same host — **it will scan that box twice**, once under each label, and
the report will show it as two separate entries. This is a known,
deliberate limitation: avoid overlap by scoping `--cidr` to ranges you
know AD doesn't already cover, or by accepting the double-scan as a minor
cost of broader coverage.

## `--allow-large-sweep`

Lifts the `--cidr` safety cap that rejects ranges larger than a `/16`.
Only meaningful together with `--cidr` (clap enforces
`requires = "cidr"`). Ignored, and harmless, with `--domain`/`--targets`.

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

## `--session-db <SESSION_DB>` (default: `<output-dir>/.nasa-session.sqlite3`)

Path to the session database this scan checkpoints into. Every scan
creates and writes to one automatically -- there's no flag to turn this
off. See [Sessions-and-Resume](Sessions-and-Resume.md) for the full
pause/resume story.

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

## `--no-banner`

Suppress the startup ASCII art banner (useful for scripted or piped
invocations where it would just be log noise).
