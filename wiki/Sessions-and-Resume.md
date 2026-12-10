# Sessions and Resume

Every `nasa scan` run is automatically backed by a SQLite session
database -- there's no flag to opt in or out. As each host finishes, its
shares and findings are checkpointed immediately, so an interrupted scan
can be continued later without re-scanning hosts that already completed.

## Pausing a scan

`Ctrl+C` during `nasa scan` pauses it: dispatching new hosts stops,
whatever hosts are already in flight finish and checkpoint normally, the
session's status is set to `paused`, and `nasa` exits cleanly (exit code
`0`) naming the session id and the exact command to continue:

```
^C
nasa: paused -- 12 host(s) scanned so far, 31 share(s) discovered (2 excessive), 14 finding(s) -- partial reports written to nasa-report
nasa: session 7c1e4b7a-9c2e-4b8a-9f1e-3a2d9b6e6f2a paused, resume it with:
    nasa.exe resume 7c1e4b7a-9c2e-4b8a-9f1e-3a2d9b6e6f2a
```

A host that was mid-scan when `Ctrl+C` landed is left `pending` (or,
if its own scan happened to fail independently, `failed` -- both are
retried on resume) -- a host's own file walk is the smallest unit of
resumability. There is no finer-grained checkpoint inside one host's
walk; that's a deliberate scope boundary, not an oversight.

## Resuming

```sh
nasa.exe sessions list
nasa.exe resume <SESSION_ID>
nasa.exe resume latest
```

`<SESSION_ID>` is either a session's UUID, or the literal string `latest`
to resume the most recently updated `running`/`paused` session in
`--session-db` directly -- no need to run `sessions list` first to find
the id to copy. Only `running`/`paused` sessions are considered;
`completed` sessions are never picked by `latest`. If none qualify,
`nasa` errors naming the `--session-db` path checked rather than
falling through to a parse error. A malformed id that isn't the literal
`latest` still gets the original "not a valid session id" error.

`nasa resume`:

1. Resolves `<SESSION_ID>` (or `latest`) to a session id and loads its
   record; errors clearly if the id doesn't exist.
2. Recomputes the hash of whatever ruleset would be loaded now (the
   embedded default, or the `--rules` file the session recorded) and
   compares it to the hash stored when the session was created. A
   mismatch is a **hard error**, naming both hashes -- resuming under a
   changed rule set would mix findings produced by two different rule
   sets into one report.
3. Re-derives credentials: a `current_session` session needs nothing
   extra; a session scanned with explicit `--username`/`--password`
   requires them again, and the username must match what's on record
   (see [Security](#security) below for why).
4. Scans only the hosts not yet `done`, using the `threads` /
   `skip_content` / `max_file_size` / `include_admin_shares` / `rules`
   recorded by the original scan. `--threads` may be overridden at
   resume time; nothing else scan-behavior-related can be -- differing
   per-host settings within one session would make the final report
   internally inconsistent (e.g. some hosts classified under one rule
   set, others under another).
5. Merges the newly-collected results with what was already
   checkpointed, writes every report format the original scan recorded,
   and marks the session `completed` (or `paused` again, if interrupted
   a second time).

## `nasa sessions`

```sh
nasa.exe sessions list [--session-db <PATH>]
nasa.exe sessions rm <SESSION_ID> [--session-db <PATH>]
```

`list` shows every session's id, status, last-updated time, and
done/pending/failed host counts. `rm` deletes a session's rows --
it does **not** touch any report files already written to that
session's `--output-dir`.

## `--session-db <PATH>`

Available on `scan`, `resume`, and `sessions list`/`rm`. On `scan` it
defaults to `.nasa-session.sqlite3` inside `--output-dir`. On the other
subcommands, which have no `--output-dir` of their own to co-locate
with, it defaults to the same path `scan`'s own default would resolve
to (`nasa-report/.nasa-session.sqlite3`) -- pass it explicitly if the
original scan used a custom `--output-dir` or `--session-db`.

## `nasa resume latest` in practice

Resuming the single paused session is the common case, so `latest`
exists specifically to skip the `sessions list` round trip:

```
$ nasa.exe resume latest --session-db nasa-report\.nasa-session.sqlite3
nasa: paused -- 1 host(s) scanned so far, 0 share(s) discovered (0 excessive), 0 finding(s) -- partial reports written to nasa-report
nasa: session 11111111-1111-4111-8111-111111111111 paused, resume it with:
    nasa.exe resume 11111111-1111-4111-8111-111111111111
```

Against a database with nothing to resume:

```
$ nasa.exe resume latest --session-db nasa-report\.nasa-session.sqlite3
Error: no paused or running session to resume in `nasa-report\.nasa-session.sqlite3`
```

## Security

**The session database never stores a password, in any form, under any
circumstance.** Only whether credentials were `current_session` or
`explicit`, plus the domain/username, are persisted for an
explicit-credentials session. This is a deliberate choice for a pentest
tool whose session file could itself end up somewhere it shouldn't (a
shared drive, a backup): resuming an explicit-credentials session always
requires `--username`/`--password` again, and the username is validated
against what's on record so a resume can't silently scan under a
different identity than the original session did.

**The session database is itself sensitive recon data at rest.** Once a
scan runs, it contains hostnames, share names, and finding
snippets/descriptions -- the same trust level as the report files
already written to `--output-dir`. It is **not encrypted**. Treat it
accordingly: don't leave it on a share you wouldn't also leave the
report files on.

## Schema

`nasa-session` owns a small SQLite schema (`sessions`, `hosts`, `shares`,
`findings` tables), opened in WAL mode, with a stored integer schema
version. There is no migration framework -- a schema-version mismatch on
open is a hard error, not an attempted upgrade, since this is a pre-1.0
tool with no external users yet. `rusqlite`'s `bundled` feature compiles
SQLite from source, so a `nasa` build stays a single portable Windows
binary with no system SQLite dependency.

## Out of scope (by design, not oversight)

- No resume below host granularity.
- No cross-machine or shared session storage.
- No encryption of the session database file.
- No `--enable-sessions` opt-out flag -- sessions are always on.
