# Changelog

## Unreleased — new design (2026-12-24)

- New wordmark, mark, icon and social preview in `docs/assets/brand/`. `DESIGN.md`
  describes the new look: neutral greys, and color only for severity, passed checks
  and inferred relationships. Collection gaps are hatched and named.
- Viewer:
  - One header leads to Overview, Findings, Graph, Paths, Queries and Report. The
    separate "Graph tools" view and its step bar are gone. A report can be prepared
    without running a question first.
  - Graph nodes show severity as fill and the kind as shape plus a two-letter code;
    all 50 exported kinds have their own code. Before, colors named the kind, and two of
    them were also the colors for "verified" and for collection gaps.
  - The toolbar, counts and key no longer cover the graph. Labels keep their size at
    every zoom, and one that would cover another is left out.
  - Queries has its own page with a wider result panel. Cmd+K or Ctrl+K opens the node
    search from every page.
  - A node without a recorded level is called "unscored"; the node list, paths and
    inspector called it "informational" before.
  - A query or report that finishes or fails while another page is open is shown on its
    own page at the next visit.
  - Paths keeps chosen endpoints when you leave before searching. Escape drops a retained
    path only in Graph and Paths. The path banner no longer covers "Show all", and no
    shortcut acts behind the token dialog.
  - The PNG export always shows the modeled-exposure caveat in full.
  - The viewer prints on white, also with the dark theme.
- Reports:
  - The assessment, investigation, cve-scan and snapshot reports share one layout with
    dark mode and print rules.
  - Graphviz output is black on white and names each node's kind. Graphviz and Mermaid
    draw inferred relationships dashed in violet. That now includes CVE matches and
    candidates, catalogue links and guessed launch items, which Graphviz drew as
    observed before. Mermaid diagrams highlight weak settings only.
  - The Neo4j Browser style colors relationships by evidence basis, observed or
    inferred, and no longer uses severity colors for node kinds.
- `scripts/check-design-copies.py`, part of the `quality` lane, fails when a copied
  design token or wordmark differs from its source, or when a color pair misses its
  contrast.

## Unreleased — fourth audit pass (2026-12-23)

Start with a fresh graph database: run `rootstock-graph-setup-schema`, import every
scan again, and run the CVE refresh and import once. The import refuses a database of
an earlier version. Remove earlier BloodHound uploads before you upload again.

- Graph:
  - Accounts, groups, launch items, services, keychain items, critical files, sudo rules
    and other entries of one Mac are kept separately for each Mac. Before, Macs in one
    database shared them, and the last import won. An entry is found again when the same
    Mac is scanned again, so owned marks stay.
  - Saved queries say which Mac a row comes from and no longer join one Mac's data to
    another's. Queries 52 and 53 still compare Macs.
  - `mark-owned`, `clear-owned` and the API ask for the Mac (`--host`, `host`) when a name
    exists on several.
  - A rescan also removes run-as, hijack, session, Kerberos and AD group links that the
    Mac no longer has. Removed monitoring extensions stop counting, and a management
    profile counts only on the Macs that have it.
  - AD users are linked to the accounts of a Mac that is imported later.
  - OpenGraph node IDs name the Mac, are unique and stay the same across scans. Two
    copies of an app are two nodes.
  - Reports with incomplete data say "at least MEDIUM/HIGH/CRITICAL", or "NOT
    ASSESSED" where the result would have been LOW. They name the gaps and show
    every host's posture. Only gaps that can change the rating count, and notes of
    the collector are no errors.
  - A report names every rated host setting that was not read, and is not rated LOW
    when those settings could raise the rating (`posture_possible_level`). Proxy
    settings and a hosts file that could not be read no longer count as empty.
  - Passwordless sudo is judged per target user, as sudo does it: a later rule that
    asks for a password for root counts, and one that excludes root does not hide an
    earlier rule that allows it.
  - A cve-scan import is one transaction, so an import that stops leaves nothing.
  - macOS CVE matching flags hosts on a point release below the patched version.
    CVEs whose version bound cannot be compared are listed as candidates, and
    Microsoft Office is listed as not covered.
  - "Known exploited" (KEV) status is "unknown" without current KEV data. A KEV
    answer without entries no longer replaces the cache.
  - A fully failed NVD fetch is an error; single failed lookups are retried on the
    next run, and an interrupted fetch keeps what it finished. `pipeline.sh
    --refresh-cve` continues with cached data when the refresh fails.
  - Electron apps with the RunAsNode fuse off are no longer reported as inheriting
    TCC grants. An allowed TCC or MDM row is no longer overwritten by a denied one.
  - TCC grant origins are named `user_consent`, `user_set`, `system_set`,
    `service_policy`, `mdm` and `entitled`; `auth_reason_code` keeps the raw code.
  - Accounts named in file ACLs get write relationships, and running inference
    again replaces outdated ones. Writable critical files without a known writer
    and Macs with unread settings are listed instead of left out.
  - Queries 49, 51, 53, 57, 64, 66, 67, 69, 75, 95, 99 and 100 return corrected
    results. Queries that reach their row limit say so.
  - `rootstock-graph-query --param` keeps text values as text and rejects unknown
    parameters.
  - Reports, CSV files and terminal output escape scan data; CSV neutralises
    spreadsheet formulas. `--scan-json` must belong to a scan in the graph.
  - The API rejects Cypher with `\u` escapes and write functions written with
    spaces, backticks or comments.
  - The previous scan of a Mac is removed only after the new one is imported, and an
    interrupted import is shown as such. Findings that no longer apply disappear when
    inference runs again.
  - Rights on files, shell profiles and XPC services stay with the Mac they were seen
    on. Negated, quoted and alias sudoers principals grant no right, and a rule that
    runs as another account than root is no passwordless root. Query 36 lists both.
  - The scan diff compares more areas. What one scan could not read is reported as
    "no longer observed", "newly visible" or "not comparable", and a failed signature
    check is not a fix.
  - JSON and CSV output of `rootstock-graph-query` holds data only. `--run` with
    several queries prints one JSON object keyed by query.
  - cve-scan queries show the export of a scope that was imported last. Importing an
    older one gives a warning. Query 102 shows each CVE with its own severity.
  - `rootstock-graph-opengraph-export --format bloodhound` writes BloodHound CE's
    format without denied grants. The BloodHound import reads the SID correctly.
  - All graph commands read `NEO4J_URI` and `NEO4J_USER`. Exports never overwrite
    their input or a write-protected file, and are replaced in one step.
- Viewer:
  - Results are dropped when the question changes. Host posture is shown per Mac,
    and hosts without a score are labelled as such.
  - Derived, guessed and name-matched relationships are labelled inferred. Live
    question 02 no longer draws a path that its result does not contain.
  - "Highlight node", "Mark owned", the `days` parameter and CVE remediations act
    on the right nodes. A failed graph load is shown on the Scope page.
  - The Markdown summary escapes scan data and orders host advice by priority.
- cve-scan:
  - The feed index stores each vulnerability once, in one file. Before, a record was
    repeated for every product it affects, so a real NVD file above about 40 MB never
    fitted; the whole year 2024 now takes 87 MB. Run `update-feeds` once.
  - Your own `nvd.json` or `nvd.json.gz`, directly in the feed cache, may hold 300 MB
    (50 MB compressed), about one NVD year. `update-feeds` names the file and the
    reason when its only feed does not fit.
  - A known exploited vulnerability (CISA KEV) is ranked at least like a high severity
    one with the same confidence and exposure, and is due within 14 days.
  - Export version 8: things whose names differ only in `/`, `:` or blanks no longer
    share a graph node. The importer takes only version 8; run `cve-scan
    export-rootstock <run directory>` for earlier runs and import them again.
  - `cve-scan scan --allow-local-inventory` runs the Homebrew, pip, npm and Docker
    inventory that the scope asks for. SSH and WinRM stay off.
  - Commands of local Docker images are not stored, and the text of a failed inventory
    command is cut short and cleaned of URL secrets.
  - Unknown scope keys, `exclude_hosts` entries that can never match, credentials
    in URLs and unusable host names are errors.
  - Exclusions apply to every spelling of an address and to the address actually
    connected to. With address exclusions, a name that does not resolve is
    excluded and reported.
  - `rate_limit_per_second` covers port and TLS probes too, so large scopes take
    longer.
  - Coverage lists refused, timed-out, unresolved and excluded targets, unsent
    probes, cut-off bodies and unidentified services.
  - Cookies, secret headers, URL passwords, tokens and the contents of exposed
    files are no longer stored.
  - Web checks search the whole bounded body and find exposed files of any content
    type. Untrusted certificates are reported again, and international host names
    no longer give a false mismatch.
  - Matching tests every entry that names a product, so entries and feeds no longer
    hide each other's matches. Versions follow the order of Debian, RPM, Alpine,
    PyPI, Maven, RubyGems, Composer and semver packages.
  - Version texts that cannot be read are reported with low confidence instead of
    being dropped or read as every version.
  - `update-feeds` keeps the previous copy when a download is unusable, skips files
    it cannot read, and removes only cache folders it created. Every scan profile
    warns about missing or old vulnerability data.
  - The feed index has a new format. Run `update-feeds` once; until then a scan loads
    the full cache and warns.
  - The graph export no longer fails when assets share a node, a finding is seen
    twice or a certificate has no common name, and shared nodes no longer mix values
    of different assets. Certificate nodes get a new ID once.
  - One malformed manifest no longer ends a scan. Dependency files that are not
    supported and ecosystems without advisories are reported, `-r` includes are
    followed, and `*.cdx.json`, `*.spdx.json` and `npm-shrinkwrap.json` are read.
  - Dependency paths are limited in number and shortest first; npm lock files give
    transitive paths.
  - More Terraform, Compose, Dockerfile and SBOM layouts are read. Terraform nested
    too deeply to read is reported.
  - Trusted package sources are compared by host and path. Credentials in source
    URLs, SBOM references and older baselines are redacted.
  - The baseline diff calls a finding or queue fixed only when this run could have
    seen it again; the rest is listed as "Not checked". Moved lines no longer create
    new findings, a further exposure in a flagged file is new, and queues can become
    overdue.
  - Reports escape scanned text. SARIF and VDR files follow their formats, and SARIF
    names network, TLS and web findings without a URL scheme that GitHub code scanning
    rejects.
  - Ambiguous scope entries are errors, and `init` no longer writes
    `.cve-scan/config.yml`.
- Collector:
  - File writability follows symbolic links, ACL order and parent folders, and
    covers cron jobs and login items. A job is not reported for a program that the
    job's own account owns. `/Applications` with group `admin` write alone is not a
    weakness.
  - Paths that need root to inspect are reported as collection errors.
  - SSH and sudoers parsing follows comments, quoting, includes, aliases, host
    groups, rule order and `!authenticate`; unread includes and lines are reported.
  - Cron jobs name the program behind `cd &&`, `sudo`, interpreters and
    redirections.
  - More secrets are redacted, login hooks included, and long arguments no longer
    stall a scan.
  - Hidden apps are listed, and blank names no longer break the import. An empty
    module selection, or `--modules codesigning` without `entitlements`, is an
    error.
  - Remote Management, Remote Apple Events, iCloud Drive and Keychain, Lockdown Mode
    and Active Directory options are read correctly. FileVault with deferred
    enablement is reported as off.
  - Members of nested groups are listed. Without an SSH access group, every local
    human account is listed as allowed to log in.
  - System extensions that are disabled, waiting or without a team ID are listed and
    typed by their category.
  - Login items have the right type, program and disabled state. An empty answer of
    `sfltool` is an error, and a leftover store of an older macOS no longer hides
    them.
  - Unpacked Chromium extensions are listed. Sandbox rules with several operations
    are recorded for each of them, with their filter.
  - As root, state that belongs to a user's own session is reported as unknown
    instead of root's.
  - Passwords attached to `-p` of MySQL and MariaDB programs are redacted. Sudo rules
    record their run-as users (`run_as`).
  - Entries in `errors` that only explain a value carry `"note": true`.
  - A hosts file of up to 16 MiB is read (1 MiB before). Names that a block list sends
    nowhere are counted in a note; entries that point to another host, or block an
    Apple host, are listed.
  - The Secure Boot level is read, also without root. Earlier builds looked for
    `bputil` in the wrong folder and never reported a level.
  - Entitlements with the value `false` are no longer listed for XPC services and
    sandbox exceptions.
- Rootstock Red:
  - Lab actions refuse parameters they do not read and empty paths. Lab markers are
    never written over, or removed from under, a file without the lab tag; dry
    runs and `status` refuse the same paths as real runs.
  - Real lab runs are audited with their parameters and an outcome record. More
    shell startup files are protected, in every spelling.
  - `export-family` needs a project with a known host and includes system launch
    agents and daemons.
  - Reports count cut-off evidence and show control characters as text;
    `artifacts.json` keeps paths with spaces.
  - Unsigned apps are reported as unsigned and unreadable ones as not determined.
    Findings from a sample say how many apps were inspected. iOS apps are not
    reported as lacking the hardened runtime or sandbox.
  - Folders that could not be listed are reported as denied instead of empty, and
    `audit` names each once on stderr.
  - MDM enrollment needs evidence that names one. A Mac with managed preferences, or
    ones that could not be read, is not called unmanaged.
  - What every Mac has (Apple's own apps and folders, the background item store, the
    Endpoint Security daemon) is `info` at most. A higher rating needs an observed
    setting or something that is not on every Mac, and each fact is rated by one
    finding. Profile checks need a profile file. The findings
    `framework_only_high_value` and `quarantine_hits` are gone.
  - Notes, the account and Full Disk Access of the scan itself, unknown enrollment and
    sources that were not collected no longer raise a rating.
  - Management agents, VPN clients and firewalls do not count as endpoint sensors. A
    system extension of unknown kind leaves the sensor state unknown.
  - A disabled `syspolicy` or `xprotectd` job is reported; other Apple jobs in that
    namespace are not.
  - The LOOBin inventory lists only ATT&CK technique IDs, and HomeKit findings no
    longer list an industrial control technique.
  - Launch constraints are not determined instead of guessed from a stapled ticket.
  - Secrets in launch item arguments are redacted. Under sudo the report names the
    assessed user and says that it ran as root.
- Rootstock Blue:
  - `case unlock` clears the lock of a write that was stopped while it was still checking
    the case, if no process uses the case and a full check passes, and records that in
    the custody log. Every other lock stays, also those of earlier versions.
  - The new collection `shell-history` runs only when you name it, because history can
    hold passwords. Triage collections say that they did not collect it.
  - `query` prints a note when it reads one of the six tables this version never fills.
  - A live posture check no longer loses its answer when the Mac is very busy.
  - The family export no longer holds the path of the evidence folder on your Mac. IDs of
    launch items without a label change.
  - `collect` exits with 2 when evidence is partial, and with 1 on errors and when
    a whole pack finds nothing. It names what it could not copy or find.
  - A file that cannot be copied, a full disk or a very large batch no longer
    leaves a case that cannot be verified or opened.
  - More sources are collected: per-user TCC and quarantine databases, install
    history, bookmarks and other sources that were parsed but not collected. Files
    of `at` jobs, browser web storage, sign-in files and raw `.fseventsd` logs are
    left out, because they can hold secrets or cannot be parsed.
  - Artifacts that cannot be decoded are recorded as failures instead of read as
    empty. Events without a time of their own are marked `timestamp_missing` or
    `timestamp_source=file_mtime`.
  - Records are no longer attributed to a user from a folder above the evidence.
  - Chrome and Safari bookmarks and background item archives are read. Remote
    Management is reported as on or off only when a setting or its state file says so.
  - Crontab and `at` commands are no longer hidden by setup lines, and login
    records are reported once.
  - `import scan-json` names everything it could not import. Records without a
    usable time are marked instead of dated at import.
  - The family export has one Host per imported scan, keeps what each Mac reported
    on the relationship, and holds only failed or warned hardening results.
  - `santa ingest` reads Santa's own `action=EXEC|...` and JSON lines and reports
    unknown lines. Comma-separated input is no longer accepted.
  - `uls parse` uses the options of `unifiedlog_iterator`, treats an empty result as
    an error and passes Ctrl-C on.
  - Rule files with unknown keys or unsupported YAML are refused with file and line.
  - Unknown or misplaced options are errors. `query` takes one SELECT statement,
    keeps columns of the same name and says when it shows only the first rows.
  - Reports and terminal output escape text from the evidence. Exports work on
    volumes without hard links.
  - `ir harden` always lists SIP, firewall, Gatekeeper, FileVault, accounts, software
    updates, Lockdown Mode, remote services and system extensions. Without evidence
    they are `unknown`, and a `pass` names its source.
  - The mere presence of an app or file is `info`, or `warn` with a risk tag, and no
    longer a failed control.
  - macOS files take precedence over a prepared `security_posture.json`, and
    differences are reported. Only http(s) hosts on apple.com count as Apple's update
    catalog.
  - Live system extensions are read by column. TCC databases and Lockdown Mode are
    reported for every user.
  - The `ir` commands list artifacts they could not read and exit non-zero after
    writing the case. Offline posture events no longer carry the time of analysis.
  - `parse` reads the evidence folder once, names folders it cannot open and shows
    paths inside the evidence. Stores it does not support are notes, and a run that
    finds nothing says where the evidence must start.
  - Suspicious hosts are judged by whole host labels and names by whole words, so
    harmless names no longer match.
  - Downloads by curl or wget that a shell or interpreter runs are found through
    pipes, substitutions, saved files, keywords and wrapper commands. History and
    profile lines are read as each shell writes them, and a comment no longer hides
    the next line.
  - New rules rate launch items with a program or argument in a system temporary
    folder or `/Users/Shared` as high. Mere presence is low, and TCC rules need an
    allowed or limited grant.
  - A trashed file is reported once and for the user whose Trash holds it.
  - Current XProtect signature names, browser extension host access, emond arguments,
    system extension details and known Wi-Fi networks are read.
  - `import scan-json` lists the collector's notes apart from its errors.

## Unreleased — third audit pass (2026-11-09)

- Graph:
  - Attack-path queries (02, 41, 42, 44, 45, 47, 57) and the viewer's path
    search no longer walk through a permission the user switched off. Query 02
    follows attack relationships only.
  - With several Macs in one database, group membership, "can debug" and "can
    hijack" links, sudo rules and host advice now stay on the Mac they came
    from. Firewall, SSH, Screen Sharing, passwordless-sudo and file-permission
    facts are stored on each Computer. Import your scans again to get them.
  - A sudo rule removed since the last scan is removed from the graph on rescan.
  - CVSS score and the "known exploited" flag are kept when a cve-scan export is
    imported before the NVD matches.
- cve-scan:
  - A redirect inside the scope no longer drops the response or stops the
    remaining web checks; the redirect response itself is examined.
  - SBOM packages are matched for Maven, Go, RubyGems, Cargo and Composer, by
    package URL without version and by each feed's own naming.
  - pnpm lockfiles: packages with peer dependencies and lockfile v5 entries are
    read; a package appears once per name and version; unreadable keys warn.
  - EPSS and KEV data no longer raise a LOW finding to MEDIUM.
  - Registering a local advisory mirror no longer breaks the next
    `update-feeds` or `update-feeds --dry-run`.
- Collector:
  - Sudoers: numeric user rules (`#501 ...`), rules continued with a backslash
    and rules with sudo 1.9 options such as `CWD=` are read.
  - Under `sudo`, per-user sources are read from the invoking user's home, not
    `/var/root`, and the scan records which home was used.
  - A named pipe at a per-user database path is refused instead of stalling the
    scan.
  - Remote Login and Screen Sharing state is read from both spellings
    `launchctl print-disabled` uses.
- Rootstock Red:
  - Privileged helper tools are checked at their real path. Earlier a finding
    could depend on the folder Red was started from.
  - Remote Login, Screen Sharing and file sharing state comes from one more
    read-only command, `launchctl print-disabled system`.
  - Permission signals count only when their value shows evidence. The patch
    baseline knows macOS 26 and 27.
  - Under `sudo`, the invoking user's home is assessed, and the kill switch
    file is honoured in that home and in root's.
  - Launch agent plists and downloaded profiles are read with a size limit and
    never block on a named pipe.
- Rootstock Blue:
  - A collected file whose name contains a line break or backslash no longer
    makes the case unverifiable.
  - `sshd_config.d` drop-in files and `Key=value` lines are parsed. Per-user
    `Library/LaunchAgents` folders are collected.
  - Numeric user sudo rules are read.
  - `ir triage` stops with an error when the detection rules are missing, before
    it writes to the case, and no longer records persistence items twice.

## Unreleased — second audit pass (2026-11-05)

- cve-scan:
  - Pre-release builds now count as older than their release, so they are no
    longer reported as "not affected". This covers npm-style `-canary` and
    `-next`, Maven milestones (`-m1`, `-cr1`, `-ea`) and Debian `~git`.
  - Requirements written with spaces (`requests == 2.19.0`) keep their version.
  - PyPI names are compared in normalised form, so `zope_interface` matches
    `zope.interface`.
  - CVE v5 placeholder versions (`unspecified`, `n/a`) mean "range unknown".
  - An NVD CPE that lists one exact vulnerable version still matches when the same
    CVE also has a version range.
  - One package version found at two lockfile locations no longer breaks the
    Rootstock export.
  - IP targets are checked against IP-address SANs, which removes a false
    hostname-mismatch finding.
  - `exclude_hosts` matches CIDR ranges, bracketed IPv6 and names in any case or
    with a trailing dot. Excluded hosts are also removed from redirect domains.
    Duplicate top-level scope keys, bad URL ports and CIDRs with host bits set
    are rejected.
  - A truncated feed download is reported as a feed error.
  - The v7 export allows fractional `effective_limits`.
  - The feed parser version is now `feed-parser-v5`, so cached indexes rebuild.
- Collector:
  - A launch plist or program owned by a non-root user is flagged as writable by
    that user.
  - `signed` now also requires a valid static signature; resource files are not
    checked.
- Blue:
  - A NUL character in evidence no longer makes a case fail verification.
  - `collect` from a real macOS root notes and skips the `/etc` and `/var` links,
    and reads `private/...` instead.
  - Text artifacts that are not valid UTF-8 are parsed instead of dropped.
  - Browser and cron parsers ignore the folder names above the evidence root.
  - `report markdown` checks the report name before writing the file.
  - One unreadable file no longer locks a whole collection batch.
  - `timeline --limit` rejects negative values.
- Red:
  - The EDR-gap finding can fire again: the Apple built-ins and developer tools are
    no longer counted as security products.
  - Shell-rc lab cleanup handles CRLF files.
  - The protected startup-file list is case-insensitive and longer.
  - A leftover ARD preferences file no longer counts as Screen Sharing enabled.
  - Probe timeouts kill a stuck child.
  - `export-family` reports when it truncates findings.

## Unreleased — repository audit fixes

- Collector: authorization rights opened with `allow` (rule or class) are recorded
  as not requiring authentication. The scan is written to a volume without ACL
  support only if that volume enforces owner-only permissions. Sudoers rules with run-as lists, user lists, or
  a tag directly followed by the command (`NOPASSWD:/bin/ls`) are parsed correctly.
- cve-scan:
  - CVE List v5 records parse again.
  - Withdrawn and rejected advisories are dropped.
  - NVD version bounds are applied.
  - `9.8p1` and other post-release suffixes sort after the release, while
    pre-release words sort before it, and deb/rpm epochs are compared.
  - Banner words and manifest ranges are no longer treated as installed versions;
    ranges are kept as `version_specifier`.
  - A certificate that fails verification is kept as evidence, so verification,
    hostname and expiry findings are reported.
  - A banner product matched to an NVD entry from a vendor the banner cannot
    confirm (for example `someiot:openssh`), or to an npm, PyPI or distribution
    package of the same name, has LOW confidence, and the reason says why.
  - The feed parser version is now `feed-parser-v4`, so cached indexes rebuild.
- Graph: Tier 1 treats LaunchDaemons without `UserName` as root.
  `rootstock-graph-diff-scans` compares launch items by type, path, label and
  program, and applications by bundle id and path. SharpHound import ignores large
  unread entries and null fields.
- Blue:
  - `collect` walks artifact folders without following links and expands
    `Users/*` paths (hidden accounts included). Credential stores (SSH private
    keys, password-hash user records, browser login and cookie databases) are
    withheld. Files that change during collection, unreadable folders and
    oversized files are skipped with a custody note instead of stopping the run.
    A pack is copied as one batch with one integrity check.
  - KnowledgeC and Firefox history keep the newest rows and note truncation.
  - Unknown `match:` keys and empty rule folders are errors.
  - `configprofiles` no longer copies `Library/ConfigurationProfiles` or
    `Library/Managed Preferences`: profile payloads and managed preferences can
    hold passwords, certificates and enrollment tokens. The CONFIGPROFILES parser
    still reads them from evidence you supply.
  - The unused `RootstockBlueAcquire` library is removed.
- Red: launch-constraint sampling no longer overwrites injectability results, the
  launchd override finding counts only disabled entries, and lab marker removal
  refuses links, anything that is not a regular file, and files without the
  `rootstock-red-lab` tag. The dylib-surface marker now carries the tag.

## Unreleased — investigation workflow

- Offline `rootstock-graph-investigate` command with searchable HTML, JSON/text,
  evidence associations, stable identifiers, source fingerprints, collection
  coverage and same-host baseline changes.
- NVD Boolean configuration handling, CPE part checks, rejected-CVE filtering,
  conditional qualifiers, parser/cache provenance and partial-fetch reporting.
- Separate unverified CVE candidate edges, per-product coverage queries, preserved
  registry/NVD evidence and per-host/per-installation NVD update recommendations.

## Repository naming migration

The repository moves from `sebastianspicker/rootstock` to
`sebastianspicker/rootstock-macos`. Product commands, data formats, and runtime
identifiers remain unchanged. The demo moves to
https://sebastianspicker.github.io/rootstock-macos/.

This changelog records user-visible changes to Rootstock. The versioned
entries begin with the first Core alpha.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- Collector: Electron apps now record the `RunAsNode` fuse state
  (`electron_run_as_node`). The `electron_env_var` injection vector is reported
  only when the fuse is enabled or unreadable, which removes false findings for
  modern Electron builds that disable `ELECTRON_RUN_AS_NODE`.
- Collector: launch items record the team and signing identifier of their
  program (`program_team_id`, `program_signing_id`), and applications record
  the Gatekeeper assessment source (`gatekeeper_assessment`). The graph links a
  LaunchDaemon or LaunchAgent to the app that installed it by program path, by
  signing team, or by a label namespaced under the app's bundle id
  (`PERSISTS_VIA.match`).
- Collector: the scan ends with a grouped coverage summary that names each
  source with gaps and the action that closes them (grant Full Disk Access to
  the terminal, rerun with `sudo`).
- Graph: every scored application carries `risk_reasons`, the plain-language
  facts behind its score; the Computer node carries `posture_findings`,
  `posture_unknown` and its own risk level. Both appear in the viewer, the
  snapshot export and the report's executive summary.
- Graph: recommendations are written for the person administering the Mac and
  attach to the host as well as to apps (FileVault, firewall, screen lock, Remote
  Login, Screen Sharing, passwordless sudo, privileged-file permissions, reduced
  Secure Boot). Version-matched CVEs produce one `patch_<cve>` recommendation
  that names the fixed version. Query 100 lists every recommendation with the
  apps or host it applies to and the report prints that list grouped by priority.
- Viewer: an "About" line explains every node kind, each relationship row
  explains what the edge asserts, app dossiers show "Why this score", the
  Computer dossier and the Scope page show host findings and settings that were
  not collected, and recommendation cards show their title, text and priority.
- Collector: new modules `networklisteners` (TCP and UDP listeners from
  `netstat` with pid, process, user and owning app), `trustsettings`
  (certificates in the user and admin trust settings with subject, trust result
  and expiry), `browserextensions` (Chromium-family, Firefox and Safari
  extensions with permissions, site access and install location) and
  `installedpackages` (receipts from `/var/db/receipts`).
- Collector: third-party kernel extensions loaded at scan time are recorded as
  system extensions of type `kernel_extension`.
- Collector: host security settings (guest account, automatic login, root
  account, Remote Apple Events, Remote Management, Software Update options,
  XProtect, XProtect Remediator and MRT versions) and network configuration
  (DNS servers, search domains, enabled proxies, non-default `/etc/hosts`
  entries) are collected with the host posture.
- Collector: Remote Login records `sshd_config` facts (`permit_root_login`,
  password and public-key authentication), the number of authorized keys and
  whether agent forwarding is configured; key material is never recorded.
- Collector: applications record the resolved main executable, its SHA-256 for
  third-party apps, and the host they were downloaded from (quarantine origin
  host only, never the full URL).
- Collector: launch items record their arguments, environment variable names,
  `DYLD_*` environment, launch triggers, interval, session type, disabled and
  loaded state, whether the program exists, its SHA-256, the plist modification
  time and, for items embedded in an app bundle, the bundle path. Items in
  `Contents/Library/LaunchAgents`, `LaunchDaemons` and `LoginItems` of
  installed apps and LoginHook/LogoutHook entries (`login_hook`) are collected.
- Collector: running processes record their parent process id (`ppid`).
- Graph: new node labels `Process`, `NetworkListener`, `TrustedCertificate`,
  `BrowserExtension` and `InstalledPackage` with `INSTANCE_OF`, `PARENT_OF`,
  `RUNS_ON`, `LISTENS_ON`, `EXPOSED_ON`, `TRUSTS_CERTIFICATE`,
  `SAME_CERTIFICATE`, `HAS_EXTENSION` and `INSTALLED_BY` relationships; host
  settings and network configuration are properties of the Computer node.
- Graph: installed apps and the macOS release are matched against NVD by exact
  CPE (`rootstock-graph-cve-enrichment --fetch --scan-json`, or
  `pipeline.sh --refresh-cve`), re-checked client-side and cached offline in
  `~/.rootstock/cache/nvd-installed.json`; `NVD_API_KEY` is optional and
  `--list-cpe-targets` shows catalogue coverage. Matches are `AFFECTED_BY`
  edges with `match_tier: 'cpe'` beside the curated registry's `precise`
  matches (DD-012).
- Graph: queries 104-118 cover installed-software and macOS CVEs, listeners by
  exposure, custom root certificates, risky browser extensions, launchd `DYLD_*`
  injection, stale and user-writable persistence, app-embedded helpers, loaded
  state, recent packages, processes from user-writable locations, the
  process-to-listener map, host security settings and DNS, proxy and hosts-file
  configuration.
- Graph: host posture weighs account, remote-control and Software Update
  settings, custom root certificates, listeners reachable while the firewall is
  off, proxy and hosts-file overrides, and macOS CVEs; application risk adds
  exposed listeners and NVD matches, with new categories
  `launchd_env_injection`, `stale_persistence`, `network_exposed` and
  `browser_extension_risk` and matching recommendations.
- Report: an "Installed Software Vulnerabilities (NVD)" section with the match
  basis per row, and "Network Exposure", "Trust Store", "Browser Extensions",
  "Persistence Detail", "Host Security Settings" and "Processes" sections; the
  executive summary counts NVD matches, macOS CVEs, exposed listeners, custom
  root CAs, risky extensions and `DYLD_*` launch items (or says "not collected"),
  and the scan metadata counts processes, listeners, trusted certificates,
  extensions and packages when `--scan-json` is given.
- Viewer: the Scope page offers questions 104, 106-111 and 117, each answered
  offline from the loaded snapshot with the same columns as the packaged query;
  dossiers show the key facts of each new kind, the Computer's host settings
  ("Not collected" when unread) and launch item detail with `DYLD_*`
  environment highlighted; `AFFECTED_BY` rows name the registry or NVD match;
  the snapshot summary adds host settings, listeners, trust store, extensions,
  packages and NVD counts; the demo includes one synthetic example of each.
- Collector: the scan records the Mac's hardware UUID (`hardware_uuid`, from
  `ioreg`). The graph replaces an earlier scan of the same hostname only when
  the hardware UUID also matches (or neither scan has one); a hostname
  collision between two Macs is reported and both scans are kept.

### Changed

- Graph: reference CVEs matched only by exposure category are now
  `HAS_CVE_CONTEXT` edges (background for a technique class) instead of
  `AFFECTED_BY`. Only version-matched CVEs count as evidence for risk scores,
  tiers, the vulnerability queries and the report; the threat-group queries
  (92, 94) separate confirmed matches from technique context.
- Graph: attack categories are app-specific. A keytab on the host, a user's own
  writable shell profile, an unsandboxed app, or any entitlement no longer put
  every app into `kerberos`, `file_acl_escalation`, `sandbox_escape`,
  `icloud_risk` or `sip_bypass`; `tcc_bypass` and `blastpass_class` remain CVE
  context only.
- Graph: risk scores combine an exposure term (how code gets into the app:
  injection method, signature, notarization, quarantine) with a value term
  (what it gains: grants, keychain trust, root persistence, matched CVEs). A
  hardened app keeps only part of its value term, and a score of 0 is
  `informational`.
- Graph: importing a host again replaces its earlier scans by default so
  findings appear once; `--keep-previous-scans` keeps history side by side and
  `--replace-host` is accepted as a no-op.
- Graph: `LaunchItem` nodes are keyed by `item_key` (`<type>:<path>:<label>`)
  and `XPC_Service` nodes by plist `path` instead of `label`, so two plists that
  share a label stay separate. Run `rootstock-graph-setup-schema` and import into
  a fresh database, or delete the old label-keyed nodes (DD-013).
- Collector: the SQLite reader moved from the `TCC` target into a shared
  `SQLiteSupport` target, also used for the quarantine events database.
- Graph: the snapshot export uses the scanned hostname (not a scan-id prefix),
  carries collection timestamps and coverage, and names Computer, Recommendation,
  Vulnerability, Technique, Firewall, remote access and session nodes instead of
  "Unknown".
- Collector: file writability is judged against the expected owner. A user's
  own dotfiles, launch agents and login keychain are no longer "writable by
  non-root"; world-writable, group-writable (non-root groups) and ACL grants, or
  privileged files owned by a regular user, are.

### Fixed

- Collector: launch item arguments are recorded with secret-looking values
  redacted (values after password/token/key flags, `key=value` secrets, URL
  credentials and query strings, long hex or base64 runs); program hashes and
  existence checks apply to absolute paths only; `BundleProgram` and
  `CFBundleExecutable` values that would leave their bundle are ignored; the
  Electron fuse scan, the BTM database and firewall app plists use bounded,
  regular-file reads; symlinked bundle and browser-profile directories are
  skipped; proxy auto-configuration URLs are stored without credentials or
  query strings.
- Collector: `sshd_config` is parsed the way sshd reads it (first directive
  wins, `Include` files in order, `Match` blocks excluded and flagged).
- Graph: launch items are linked to apps by label only when the shorter name
  has at least three components, and such links carry `confidence:
  'heuristic'`; EPSS/KEV cache entries are validated and non-finite scores
  rejected; the enrichment cache is written atomically with owner-only
  permissions.
- Collector: the firewall state is read from `socketfilterfw` (the ALF plist no
  longer exists on macOS 15+), so enabled, stealth mode, automatic-allow rules
  and per-app rules are collected instead of all unknown.
- Collector: an `spctl` failure no longer records an app as "not notarized";
  only an explicit rejection does, and other failures leave the status unknown
  with a diagnostic. `BYPASSED_GATEKEEPER` and queries 88/89 require observed
  values and ignore unknowns.
- Collector: `codesign` is invoked with `--entitlements - --xml` instead of the
  deprecated `:-` form.
- Graph: `collection_error_sources` on the Computer node is deduplicated with
  counts.
- Graph: macOS-level CVEs compare against the host version parsed from the
  collector's `Version 27.0 (Build …)` string; previously the unparsed string
  made every macOS CVE "conservatively" affect every host (for example Terminal
  CVE-2023-32364 on macOS 27).

### Changed (interface)

- Redesigned the viewer, the snapshot summary export, the graph and CVE HTML
  reports, and the Pages demo and screenshot tour around one flat,
  sans-serif interface with standard severity colours. Inferred and modeled
  material is now violet, actions are blue, and collection gaps are amber.
  The assessment flow uses plain labels, and "Return to evidence folio" is
  now "Back to assessment".
- Node and relationship kinds keep acronyms whole, for example
  "TCC Permission" instead of "T C C Permission".
- Kept private test suites and their fixtures out of the public repository;
  verification lanes run them only when installed locally.
- Scan validation is the installed `rootstock-graph-validate-scan` command;
  `scripts/validate-scan.py` is removed. Arguments, output, and exit codes are
  unchanged.
- The graph viewer's Node project moved to `graph/viewer/` (run `npm ci`,
  `npm run bundle`, and the demo commands there); the root `package.json` now
  holds only repository quality tooling. The collector release and benchmark
  scripts moved to `collector/scripts/`.
- The Rootstock Blue library product `RootstockBlueExport` is renamed
  `RootstockBlueInterchange`; Blue sources moved to `rootstock-blue/Sources/`.
- Swift tests use Swift Testing, so the CommandLineTools are enough to run them.

- Added an interactive synthetic viewer demo and a four-screen tour for the
  README and GitHub Pages, with a reproducible browser capture command.
- Ignore standard scan and report filenames inside component directories, plus
  common private-key and credential filenames.
- Documented installation, commands, and supported file exchange for Core,
  cve-scan, Red, Blue, and the shared Swift package.
- Added release and CI checks for the shared Swift packages and required
  public release inputs to be tracked in Git.
- Aligned Rootstock Blue bundle metadata with its `0.4.0-dfir` runtime label.
- Added a collector-specific package README and exact package file-set check.
- Documented graph prerequisites and how to interpret modeled results.

### Fixed

- Rootstock Blue no longer rejects valid cases when an event or custody
  timestamp falls in the last millisecond of a second.
- The Rootstock Blue unified-logs sidecar can always be stopped by its
  process-group termination, even when the caller blocks SIGTERM.
- Rootstock Blue exports refuse to write into the input case even when the
  case lives under `/tmp` or `/var`, where macOS path resolution previously
  let a report land inside the case.
- `rootstock-graph-validate-scan` reports a non-object JSON document as an
  invalid scan instead of crashing.

## [0.1.0-alpha.1] (release candidate)

First Core alpha candidate. Commands, schemas, and packaging may change
before a stable release.

### Added

- Swift collector for local macOS security metadata with schema-validated JSON
  output and independent data-source modules.
- Neo4j import, relationship inference, query, diff, report, API, and local
  viewer workflows.
- cve-scan package for explicitly scoped evidence and an optional Core graph
  bridge.
- Rootstock Red source package for read-only assessment and a separately built,
  lab executable with an authorization acknowledgement and dry-run default.
- Rootstock Blue source package for offline case handling, artifact parsing,
  detections, and reports.
- Optional Red and Blue family-export import into the Core graph.
- Shared `RootstockMacFacts` Swift package for paths, catalogs, and read-only
  host-posture parsers.
- Locked Python and Node development environments, TypeScript viewer source,
  security workflows, and public contribution templates.

### Security

- Restricted the alpha API listen address and Neo4j URI to loopback.
- Required bearer authentication for `/api/*` routes and a token of at least
  32 bytes.
- Kept Core collection local and Red assessment network-disabled by default.
- Kept Red Lab in a separate executable with operator self-attestation and
  dry-run defaults.
- Added artifact and synthetic-demo privacy checks to the release process.
- Masked executable paths in entitlement-extraction debug logs.
- Made Rootstock Blue logical acquisition publish from a sibling staging
  directory, reject existing or overlapping destinations and symlinked source
  entries, and preserve existing case data on failure.
- Disabled Rootstock Blue ZIP import until bounded extraction and rollback can
  be implemented without archive traversal, overwrite, or resource-exhaustion
  risk.

### Alpha limitations

- Schemas, graph vocabulary, query behavior, package layout, and CLI contracts
  may change before a stable release.
- Live Core graph behavior requires Neo4j 5.x and the dedicated integration
  lane.
- The Core API and database connection are loopback-only.
- Collector binaries are not notarized by the current release procedure.
- Rootstock Blue event ingestion is synthetic/offline only; no live Endpoint
  Security client or deployment surface ships in this release.
- Rootstock Blue ZIP import is disabled. Parse an artifact tree extracted by a
  separately controlled process.
- Rootstock Red and Blue are source-only components in the Core alpha release
  procedure and retain independent versions.
- `packages/RootstockMacFacts` is licensed separately under Apache-2.0.

[0.1.0-alpha.1]: https://github.com/sebastianspicker/rootstock-macos
