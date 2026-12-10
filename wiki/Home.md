# nasa wiki

`nasa` is a Windows-only Rust CLI for Active Directory share recon. It
enumerates SMB shares across a domain (or a fixed host list), flags shares
whose ACLs grant read or write to overly broad principals (`Everyone`,
`Authenticated Users`, `BUILTIN\Users`, `Domain Users`, `Domain
Computers`), and recurses into the files it finds to classify them against
a TOML rule set — filenames, extensions, paths, and content. Think
PowerHuntShares' share-ACL audit and Snaffler's file/content triage,
reimplemented from scratch and merged into one scan.

Pages in this wiki:

- [Installation](Installation.md) — build requirements and steps.
- [Quick Start](Quick-Start.md) — your first real run, step by step.
- [CLI Reference](CLI-Reference.md) — every flag, its default, and when to use it.
- [Sessions and Resume](Sessions-and-Resume.md) — pause/resume scans, the session database, `nasa sessions`.
- [Rules Engine](Rules-Engine.md) — the TOML rule schema and how to write custom rules.
- [Report Format](Report-Format.md) — what's in the HTML/CSV/JSON output and how to read it.
- [Architecture and Limitations](Architecture-and-Limitations.md) — the crate map in depth, and the honest gap list.

The top-level [README](../README.md) is the short version of all of this.
