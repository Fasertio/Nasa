# Installation

## Requirements

- **Windows.** `nasa-smb` calls Win32 APIs directly (`NetShareEnum`,
  `NetShareGetInfo`, `GetNamedSecurityInfoW`) through the `windows` crate.
  There is no abstraction layer over a cross-platform SMB client, so there
  is no Linux or macOS build target and none is planned — the whole point
  of that crate is native access to share and NTFS security descriptors,
  which doesn't have a portable equivalent worth building against.
- **Rust, edition 2021.** The workspace was developed and is verified
  against rustc 1.100. Anything recent enough to support edition 2021
  and the dependency versions pinned in `Cargo.lock` should work; there's
  no MSRV policy pinned lower than that yet.
- **Network/AD access appropriate to your engagement.** `nasa` talks LDAP
  to a domain controller for `--domain` discovery and SMB (445/139) to
  each target host. None of that is covered by the toolchain install —
  it's whatever access your engagement already grants you.

## Build

From the repository root:

```sh
cargo build --release -p nasa-cli
```

This builds the whole dependency chain (`nasa-core`, `nasa-discovery`,
`nasa-smb`, `nasa-rules`, `nasa-session`, `nasa-scanner`, `nasa-report`)
and the `nasa-cli` binary crate. If you want every crate's tests built
too (not required to just get the binary):

```sh
cargo build --workspace --release
```

The binary lands at:

```
target/release/nasa.exe
```

There's no installer, no MSI, nothing that writes outside the `target`
directory. Copy `nasa.exe` wherever you run engagements from; it has no
runtime dependency on the rest of the repo (the default rule set is
embedded in the binary at build time via `include_str!`, not loaded from
disk).

## Verifying the build

```sh
target\release\nasa.exe --version
target\release\nasa.exe --help
```

If you want to run the test suite (fixture-based unit and integration
tests — see [Architecture and Limitations](Architecture-and-Limitations.md)
for what that does and doesn't cover):

```sh
cargo test --workspace
```
