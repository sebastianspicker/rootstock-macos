# DD-015: Keep per-Mac graph nodes apart

Status: Accepted
Date: 2026-12-23

## Context

One database can hold scans of several Macs. Accounts, launch items, files and
other items that exist on every Mac were merged on their name or path, so all
Macs shared one node and the last import decided what it said. A safe daemon on
one Mac could hide an unsafe one on another, and inferred rights could join a
file on one Mac to an account on another. This replaces the "shared across
scans" part of DD-013; DD-013 still defines the natural key of launch items and
XPC services.

## Decision

The host key of a scan is its hardware UUID, or its hostname when the scan has
none. These labels belong to one Mac. Each node has `node_key =
"<host key>|<natural key>"` with a uniqueness constraint, plus `host_key` and
`hostname`. The natural properties stay, keep their meaning and are indexed.

| Label | Natural key |
|---|---|
| `User` | `name` |
| `LocalGroup` | `name` |
| `XPC_Service` | `path` |
| `LaunchItem` | `item_key` |
| `CriticalFile` | `path` |
| `RemoteAccessService` | `service` |
| `FirewallPolicy` | `name` |
| `SystemExtension` | `identifier` |
| `KerberosArtifact` | `path` |
| `Keychain_Item` | kind, label, service and access group |
| `AuthorizationRight` | `name` |
| `AuthorizationPlugin` | `name` |
| `SudoersRule` | `key` |
| `LoginSession` | `terminal` |

`Application`, `Computer` and TCC data were already separate per scan.
Entitlements, TCC permissions, certificate authorities, Bluetooth devices, AD
users and groups, MDM profiles, CVEs and ATT&CK objects stay shared. What
differs per Mac on a shared node is stored on the relationship to the
`Computer`: `PAIRED_WITH.connected` and `INSTALLED_ON.install_date`.

Every rule, query and export that joins per-Mac nodes follows a relationship
within one Mac or compares `host_key`. Joins that cross Macs on purpose say so
in a comment: queries 52 and 53, and the mapping of AD and Azure identities to
accounts by user name.

`mark-owned`, `clear-owned` and the API accept a name or path as before. When it
exists on several Macs, nothing is changed and the Macs are listed; `--host`
(API field `host`) names one, by hostname or host key, without regard to case.
An unknown host is reported with the known Macs. A `node_key` is accepted too.
`--bundle-id` marks or clears an application on every Mac, or on the `--host` one.

OpenGraph node IDs are `rs-<host>-<label>-<key, at most 80 characters>-<16 hex
digits>`, where the digits are a SHA-256 digest over label and the full key.

- An entry of one Mac (the labels above, applications, processes and other
  entries whose key starts with a scan id) has that Mac's hostname as `<host>`.
  A scan id in the key is replaced by the host key, so a rescan keeps the ID.
  While several scans of one Mac are kept, the scan id stays.
- Shared entries have `shared`. Advice to update an app or macOS belongs to its Mac.
- Entries whose Mac is unknown, such as family exports, have `unassigned`, or the
  value of `--hostname`. No other ID depends on that option.
- An entry without a key uses its database element id; the export warns and
  counts them. Those IDs change when the database is rebuilt.

## Rationale

The hardware UUID survives a renamed Mac. A single `node_key` property gives one
uniqueness constraint per label and lets callers address a node without knowing
which parts make up its key.

## Alternatives Considered

- One database per Mac: still possible, but cross-host questions need one graph.
- Composite constraints over the host and each natural property: rejected
  because every caller would have to know the parts of every key.

## Consequences

Existing databases must be imported again. `rootstock-graph-setup-schema` drops
the old uniqueness constraints and creates the new ones. `import-scan`,
`merge-scans`, `infer`, `bloodhound-import`, `import-vulnerabilities` and
`tier-classification` stop before writing when the database still holds per-Mac
nodes without `node_key`. The message gives the steps: a fresh database or the
statement that removes the old nodes, then `setup-schema`, then every scan, then
`bloodhound-import` if it was used. Nothing is deleted automatically. OpenGraph IDs changed, so remove an earlier upload from
BloodHound before uploading a new one.

Keychain scans record no account, so two items that differ only by account are
one node. The `cve-scan` and family exports keep their own identities.
