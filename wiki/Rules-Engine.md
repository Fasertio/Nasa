# Rules Engine

`nasa-rules` is a small classifier engine that reads a TOML file of
`[[ClassifierRules]]` entries, compiles them, and evaluates them against
shares, file names/paths, and file content during a scan. It's deliberately
modeled on Snaffler's rule shape, not a reimplementation of its code.

## Rule schema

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

- **`RuleName`** — a unique identifier for the rule. Used in
  `RelayTargets` elsewhere in the file and in the `rule_name` field of
  emitted findings.
- **`EnumerationScope`** — which phase of the scan this rule applies to:
  - `ShareEnumeration` — once per discovered SMB share.
  - `FileEnumeration` — once per file, using only its name/extension/path.
    No file I/O happens for this scope.
  - `ContentsEnumeration` — once per file with its content read into
    memory (bounded by `--max-file-size`; see
    [CLI-Reference](CLI-Reference.md)). The most expensive scope — rules
    here should be reached via `Relay`, not evaluated against every file.
- **`MatchAction`** — what to do on a match:
  - `Snaffle` — emit a `Finding` at the rule's `Triage` level.
  - `Discard` — stop considering this item; emit nothing. Used to filter
    obvious noise (media files, compiled binaries) before anything more
    expensive runs.
  - `Relay` — forward the match to the rule names listed in
    `RelayTargets`, instead of emitting a finding directly. This is how a
    cheap `FileEnumeration` rule hands a promising file off to an
    expensive `ContentsEnumeration` rule.
  - `CheckForKeys` — parse the matched content as an X.509 certificate
    and escalate to `Severity::Red` if it contains a private key.
- **`MatchLocation`** — what the `WordList` is matched against:
  `ShareName` (share rules only), `FileName`, `FileExtension` (without
  the leading dot), `Path` (the full file path), or
  `FileContentAsString` (content, decoded lossily as UTF-8).
- **`WordListType`** — how each `WordList` entry is compared against the
  `MatchLocation` value: `Exact` (case-insensitive equality), `Contains`
  (case-insensitive substring), or `Regex` (each entry is a regex that
  must match).
- **`WordList`** — the list of strings/patterns to match, interpreted per
  `WordListType`.
- **`Triage`** — required unless `MatchAction = "Relay"` (a relay rule has
  no severity of its own; the rule it relays to decides). One of `Black`,
  `Red`, `Yellow`, `Green`.
- **`RelayTargets`** — list of `RuleName`s to forward a match to. Required
  (and only meaningful) when `MatchAction = "Relay"`.

## Triage levels

- **Black** — certain compromise if found: private keys, `NTDS.DIT`,
  password vault dumps (`.kdbx`, `.psafe3`), registry hive saves
  (`sam`/`system`/`security`).
- **Red** — high-value, needs manual review: hardcoded credentials in
  config/script content, certificate files confirmed (via
  `CheckForKeys`) to embed a private key, cloud API key patterns.
- **Yellow** — interesting but noisy: generic config/connection-string
  files, backup/database-dump extensions, share names that merely sound
  interesting (`backup`, `it`).
- **Green** — low-signal, usually discarded: image/media/font/compiled-
  binary extensions filtered out before content scanning ever runs.

## Worked examples from `default-rules.toml`

**A straightforward `Snaffle` rule** — SSH private key filenames are
always Black, no relay needed, because the filename alone is sufficient
signal:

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

**A two-stage `Relay` chain** — certificate container extensions are
cheap to spot by extension, but whether they actually contain a private
key needs the file's content, so the cheap rule relays to the expensive
one:

```toml
[[ClassifierRules]]
RuleName = "CertificateContainerExtensions"
EnumerationScope = "FileEnumeration"
MatchAction = "Relay"
MatchLocation = "FileExtension"
WordListType = "Exact"
WordList = ["pfx", "p12", "pem", "der", "cer", "crt", "key"]
RelayTargets = ["CertificateContainsPrivateKey"]

[[ClassifierRules]]
RuleName = "CertificateContainsPrivateKey"
EnumerationScope = "ContentsEnumeration"
MatchAction = "CheckForKeys"
MatchLocation = "FileContentAsString"
WordListType = "Regex"
WordList = ["-----BEGIN (RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----"]
Triage = "Red"
```

This means a `.crt` file that's just a public certificate never costs
anything beyond the cheap extension check — `CertificateContainerExtensions`
relays every candidate, but `CheckForKeys` only escalates the ones that
actually contain a key.

**A one-to-many relay** — script/config extensions fan out to several
content rules at once, because a `.ps1` or `.config` file could carry any
of several kinds of secret:

```toml
[[ClassifierRules]]
RuleName = "ScriptAndConfigExtensionsForContentScan"
EnumerationScope = "FileEnumeration"
MatchAction = "Relay"
MatchLocation = "FileExtension"
WordListType = "Exact"
WordList = ["ps1", "psm1", "psd1", "cmd", "bat", "ini", "config", "conf", "yaml", "yml", "json", "env", "xml"]
RelayTargets = [
  "ConfigFileHardcodedCredentials",
  "ConfigFileConnectionString",
  "ContentCloudApiKeys",
  "ContentGenericApiKey",
  "ContentPrivateKeyMaterial",
]
```

## Rule ordering and performance

Rules of a given `EnumerationScope` are evaluated in the order they
appear in the file. `default-rules.toml` puts noise-discarding rules
(`DiscardImageExtensions`, `DiscardMediaExtensions`, ...) early in the
`FileEnumeration` group specifically so that obviously uninteresting
files never reach a `Relay` into `ContentsEnumeration` — content scanning
is by far the most expensive phase (it means opening and reading the
file), so the cheaper phases exist to filter the volume down before it
gets there.

## Pointing `--rules` at a custom file

```sh
nasa.exe scan --domain corp.local --rules my-rules.toml
```

`--rules` fully replaces the embedded default set — it does not merge
with it. If you want the defaults plus your own additions, start from a
copy of `crates/nasa-rules/default-rules.toml` and add to it, rather than
writing a rule file from scratch.

A malformed rule file (bad TOML, missing required field, `Relay` without
`RelayTargets`, non-`Relay` without `Triage`) fails validation at startup
with an error naming the problem, before any scanning happens.
