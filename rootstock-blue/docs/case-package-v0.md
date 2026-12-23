# Case package v0 (`.rsbcase`)

A `.rsbcase` is a directory with this layout:

```text
Case.rsbcase/
  manifest.json
  custody.jsonl
  case.sqlite
  events/es/*.jsonl
  events/net/*.jsonl
  artifacts/
  logarchives/
  plugins/
  sha256sums.txt
```

## SQLite tables (v0)

The SQLite database contains these tables:

`schema_meta`, `sources`, `processes`, `file_events`, `timeline_events`,
`findings`, `persistence_items`, `tcc_entries`, and `custody_events`.

Only `schema_meta`, `timeline_events` and `custody_events` are filled. The other
six tables are reserved and always empty, so `rows=0` from `findings` does not
mean that there are no findings. Detection results come from `detect run --case`
and `report markdown`; parsed records are in `timeline_events`. `query` says so
on stderr when a statement reads one of these tables.

## Events

Event streams contain one `RootstockBlueCore.EventEnvelope` JSON object per
line. Field names are defined in
[`Content/field-taxonomy/macos-events.yaml`](../Content/field-taxonomy/macos-events.yaml).

## Integrity

`sha256sums.txt` inventories every regular file that carries evidence, except
the inventory itself. `case verify` rejects missing or unexpected entries,
checksum mismatches, malformed custody or event JSONL, symbolic links,
unfinished write journals, duplicate event IDs, and differences between an
event's JSONL record and its SQLite timeline row.

Every write to a case (custody, event batches, artifact copies) holds a write
lock, `.rsbcase-write-lock/`, until its JSONL, SQLite, and checksum updates are
complete. The writer keeps an exclusive `flock` on `owner.lock` in that folder
and records in `journal.json` (format version 2) the operation, the target and a
phase: `verifying` while it checks the case, `mutating` from just before its
first change. A command that writes one result in several locked steps (`collect`,
`report markdown`, `ir triage`, `case create`) marks every step after the first
`mutating` from the start, because the case already holds part of the result.
The journal is replaced atomically and synced to the medium. On a
volume that cannot do that, it never says `verifying`.

If a write is interrupted, `case verify` and every later write fail with
"unfinished case write journal" (or "case package is busy" if another
`rootstock-blue` process is still writing). Format v0 does not claim that the
updates are atomic or durable across power loss because it does not enforce
ordered synchronization of every file and directory.

A lock whose journal says `verifying` was left before anything was written. It
can be cleared with `rootstock-blue case unlock <path.rsbcase>`, which does so
only if no process holds `owner.lock` and the whole case verifies, and records an
`unlock` custody event. It clears nothing on a volume without `flock`.

A file that something else put into the lock folder (for example `.DS_Store`)
keeps the folder in place after a write. Blue does not delete it, and the error
names it. Remove that file and the then empty folder yourself. macOS itself
removes `._` files together with the folder.

A stop between two locked steps leaves no lock, and the case verifies with part
of the result. The custody log shows it: the last record of a complete `collect`
is `collect`, that of `report markdown` is `report`. `ir triage` writes `parse`,
`ir_posture`, `harden_assess` and, if it found more persistence items than `parse`,
`persistence_inventory`. If the last record is missing, repeat the command in a new
case.

Every other lock stays: a journal that says `mutating`, one from an older build,
or one that is missing or unreadable. Recover by creating a new case and
repeating the imports from the original sources; Blue never modifies its
sources. Keep the old package for reference if you need it. Blue does not delete
such a journal or reseal the checksums, because the interrupted update may have
left partial evidence in the package.

`collect` treats a problem with one source file as a skip: the file is named,
with the reason, in the command output and the `collect` custody record, and
the case stays verifiable. A custody record names the first 100 notes and counts
the rest; the command output lists them all. Control and invisible characters in
such names are written as `\u{...}`. Names in the case are limited to 700 bytes.
If the case itself cannot be written (for example, a full disk), the run stops:
files already in place are sealed, an `artifact.stopped` record lists what was
skipped, and no collection events are recorded. If nothing had been copied yet,
the case stays as it was and only the command output names the reason. If
sealing fails, the write journal stays, as described above.

Exit codes of `collect`:

| Code | Meaning |
|------|---------|
| 0 | Everything found was collected or left out on purpose. |
| 2 | The case is valid, but evidence is partial: something could not be read or copied, or a limit was reached. |
| 1 | The run failed: wrong arguments, nothing found for the whole pack, or the case could not be written. |

Left out on purpose, and named in the notes without changing the exit code:
credential and session stores, `at` job files (they save the environment of the
user who queued them), case folders, sockets and pipes, browser lock links, and
files a browser removes while its folder is being collected. Links are never
followed; `etc` and `var` are read from `private/`. A pack entry that finds
nothing is noted. Of `.fseventsd`, only an `export.jsonl` made beforehand is
collected, not the raw event logs.

One logical event batch uses one case write journal and can include one custody
note. Verification reads event and custody JSONL incrementally and checks each
event through a prepared SQLite lookup. It finds duplicates with a
connection-local, file-backed SQLite temporary table whose page cache is
bounded. Verification stops if it cannot create that storage.

The checksum inventory establishes consistency within the package. It cannot
authenticate the original evidence or identify its collector. Create cases in
a private directory you control; files in the package can inherit permissions
from the process umask and parent directory.

Older cases that predate full-inventory verification need a new hash inventory
made from a trusted local copy. Blue has no automatic reseal or migration
command, and the public case API does not expose a checksum rewrite for legacy
packages.

## CLI

```bash
rootstock-blue case create ./demo.rsbcase
rootstock-blue case verify ./demo.rsbcase
rootstock-blue case unlock ./demo.rsbcase   # only after a stopped check
rootstock-blue query ./demo.rsbcase "SELECT value FROM schema_meta WHERE key='version';"
```

The query command accepts only `SELECT` statements. Use the case APIs for any
write so the JSONL, SQLite, custody, journal, and checksum records stay in sync.
