# nasa wiki

`nasa` is a Windows-only Rust CLI for Active Directory share recon: it
audits SMB share ACLs for overly broad access (`Everyone`,
`Authenticated Users`, `BUILTIN\Users`, `Domain Users`, `Domain
Computers`), and walks the files inside those shares to triage their
names, extensions, and content against a TOML rule set — in one scan,
one report.

## Build & run

Requires Windows and a Rust toolchain (edition 2021; developed against
rustc 1.100).

```sh
cargo build --release -p nasa
```

The binary lands at:

```
target/release/nasa.exe
```

Copy `nasa.exe` wherever you run engagements from. It doesn't depend on
anything else in the repository at runtime, since the default rule set
gets embedded in the binary at build time.

Verify it:

```sh
target\release\nasa.exe --version
target\release\nasa.exe --help
```

Run the test suite:

```sh
cargo test --workspace
```

[Commands](Commands.md) covers every subcommand, its flags, and
worked examples.
