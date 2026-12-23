# Known issues in the 0.1.0 alpha

Thank you for testing Rootstock. This page lists what does not work yet, what
behaves differently than you might expect, and how to work around it. It
covers the collector, the offline investigation report, the optional Neo4j
graph, and the Red and Blue tools.

## Installing and running the collector

- **The downloaded collector is not signed or notarized.** macOS blocks it
  the first time with a message that Apple could not verify it. Check the
  published checksum, then remove the download quarantine from the
  `rootstock-collector` binary (`xattr -d com.apple.quarantine
  rootstock-collector`), or allow it once under System Settings > Privacy &
  Security > Open Anyway. The collector README shows the exact commands. If you
  would rather not run an unsigned binary, build it from source.
- **Some evidence needs Full Disk Access.** Without it, the scan finishes but
  lists the gaps in its `errors` array. Treat such a scan as partial.

## Gaps in what the collector records

These cause missed findings (false negatives), not false alarms:

- Agents in the macOS system launch-agent folder are not scanned.
- Keychain items are listed, but the apps trusted to read them are not recorded,
  so the keychain-access queries return no rows for collector scans.
- Commands in cron files with Windows line endings keep a trailing carriage
  return.
- Of several `Port` lines in the SSH server settings only the first is reported.
- Managed privacy (PPPC) entries that only let a user decide are not reported.
- If code-signature checks fail for an XPC service or an authorization plug-in,
  the item itself looks unsigned. The `errors` array names it.
- As root, settings that belong to a user's own session are unknown. Run the
  collector as that user too.

A change in this alpha: "notarized" is now reported as false for apps signed
with a Developer ID but never notarized, and as unknown when Gatekeeper
assessments are switched off. Earlier builds reported both as notarized.

## Offline investigation report

The offline report (`rootstock-graph-investigate`) needs no database and is the
recommended way to review a scan in this alpha.

## Optional Neo4j graph and API

- **Databases from earlier builds must be imported again.** Accounts, launch
  items, keychain items and files are now kept per Mac. An import into an older
  database stops and prints the statement that removes the old entries.
- **Some things are still shared between Macs.** Keychain items that differ only
  by account are one entry. A management (MDM) profile is one entry too: if two
  Macs have different versions of it, the last import decides its settings.
- **Rescanning the same Mac can leave entries behind.** Their links and the
  rights derived from them go with the earlier scan, but an account, launch item
  or other entry that the Mac no longer has stays and can show up in queries that
  list every entry.
- **An import that fails half-way is marked as interrupted.** The previous scan of
  that Mac stays until the new one is complete, so both can appear for a while.
  Run the import again.
- **cve-scan scopes must not overlap.** If two scopes contain the same item, only
  the scope imported last counts for it. Importing an export that was rebuilt from
  the same run keeps items the rebuilt export no longer has.
- **The OpenGraph export and the API contain older cve-scan data.** Only the saved
  cve-scan queries leave out what the last import of a scope no longer contains;
  everything else shows its age in `cve_scan_generated_at`.
- **The API needs a separate read account.** The graph README shows how to
  create it once before starting the API.
- The executive summary adds up CVE matches per app, so a CVE shared by two apps
  is counted twice.
- Broad CPE-based CVE candidates raise risk tiers as much as precise matches.
- Reports and OpenGraph exports are written with your default file permissions,
  not owner-only like the viewer and the investigation report. Keep them in a
  private folder.

## Rootstock Blue

- **`ir posture` and `ir harden` need `--source` or `--live`.** They no longer
  read the Mac you run them on by default. Pass `--source <evidence folder>` for
  offline evidence, or `--live` to check this Mac on purpose.
- **`parse` now exits with an error when artifacts could not be read.** It still
  keeps the events from every readable artifact and lists the failed files.
  `ir posture`, `ir harden` and `ir triage` do the same after writing the case.
- **Unified log archives are not artifact folders.** For a `.logarchive`, use
  `rootstock-blue uls parse <logarchive> --out <events.jsonl>`.
- **Records without a timestamp appear at 1970-01-01** and carry
  `timestamp_missing=true`. Earlier builds showed them at the time of parsing.
- **An interrupted write locks the case.** If `case verify` or the next import
  reports an "unfinished case write journal", and no other `rootstock-blue`
  process is using the case, create a new case and repeat the imports from your
  original evidence. Blue never changes the evidence you import from. Only when
  the write was stopped while it was still checking the case does the message
  name `rootstock-blue case unlock`, which verifies the case and clears the lock.
  A later step of a command that writes in several steps (`collect`,
  `report markdown`, `ir triage`, `case create`) cannot be unlocked.
  A stop exactly between two steps leaves no lock: check that the custody log
  ends with the record of the command, as `docs/case-package-v0.md` describes.
  Locks left by earlier builds cannot be cleared this way.
- **No collection copies shell history unless you name it.** Run
  `rootstock-blue collect shell-history` for the zsh, bash and fish histories of
  every user and of root. They can hold passwords. The files in the session
  folders are copied, but `parse` reads only `.zsh_history`, `.bash_history` and
  `fish_history`.
- **`collect` does not copy configuration profiles or managed preferences.**
  They can hold passwords and enrollment tokens. To review profiles, put an
  export you made yourself in an artifact tree and run `rootstock-blue parse` on it.
- **Some stores are only noted, not read.** `parse` lists binary stores it cannot
  decode as notes. They do not change its exit code, so read the notes before you
  take a quiet result for a clean one.
- **Some formats were built from published descriptions.** Background item
  archives, shared file lists and known Wi-Fi networks were not yet compared with
  files of every macOS version. Compare important results with the source file.
- **The download rules do not follow every route.** They miss a download that
  is copied, renamed or unpacked before it runs, or held in a variable or a
  here-document. They miss a saved file that is later named by another path, a
  command started by `su -c` or `find -exec`, and code inside an interpreter's
  own program text. The rules for launch items read the program and each argument
  as a path, not a path further inside a command text.

## cve-scan

- **Run `update-feeds` once after upgrading.** The index of an earlier version is
  not used.
- **SSH and WinRM inventory do not run in this build.** Such entries are accepted
  but end in a `command_rejected` warning. Homebrew, pip, npm and local Docker
  inventory need `cve-scan scan --allow-local-inventory`.

## Rootstock Red

- **A third-party system extension hides a missing endpoint sensor.** Red cannot
  tell a virtual camera or a VPN from a sensor by its path, so it reports the sensor
  state as unknown and rates nothing about it.
- The shell-profile lab action only changes files it created or already marked:
  the target must be missing, empty, or already contain the lab marker line.
  Use a dedicated lab file rather than your real shell profile.
- Lab `remove` deletes only files that carry the `rootstock-red-lab` tag. An
  empty dylib-surface marker left by an earlier build is refused; delete it by hand.

## Reporting a bug

Open an issue with the bug report template on GitHub. Report security problems
privately as described in the security policy, never in a public issue.

Please include:

- the component and version (`rootstock-collector --version`,
  `rootstock-blue version`, or the commit you built from);
- your macOS version and Mac model (Apple silicon or Intel);
- the exact command you ran and its full terminal output;
- for collector problems, the `errors` array from the scan;
- for graph problems, the pipeline output and the Neo4j version.

Scans, reports and Blue cases describe your Mac in detail: apps, accounts,
permissions and settings. Do not attach them to a public issue. If the problem
needs evidence to reproduce, describe it, or share a small synthetic example
built from the files in the repository's `examples` folder.
