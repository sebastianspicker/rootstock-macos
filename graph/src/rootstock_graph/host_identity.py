"""Node identity of the things that exist once per Mac (DD-015).

Users, launch items, files and the like carry the same name or path on every Mac, so
their node key starts with the Mac they were read from.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping
from dataclasses import dataclass

__all__ = [
    "HOST_LOCAL_LABELS",
    "NATURAL_KEY_PROPERTY",
    "Host",
    "count_nodes_without_host",
    "host_of",
    "keychain_natural_key",
    "legacy_nodes_message",
    "refuse_legacy_graph",
]

# The property that names a node on one Mac; it stays on the node next to node_key.
NATURAL_KEY_PROPERTY: dict[str, str] = {
    "User": "name",
    "LocalGroup": "name",
    "XPC_Service": "path",
    "LaunchItem": "item_key",
    "CriticalFile": "path",
    "RemoteAccessService": "service",
    "FirewallPolicy": "name",
    "SystemExtension": "identifier",
    "KerberosArtifact": "path",
    "Keychain_Item": "label",
    "AuthorizationRight": "name",
    "AuthorizationPlugin": "name",
    "SudoersRule": "key",
    "LoginSession": "terminal",
}

HOST_LOCAL_LABELS: tuple[str, ...] = tuple(NATURAL_KEY_PROPERTY)


@dataclass(frozen=True)
class Host:
    """``key`` stays the same for every scan of one Mac; ``name`` is what people read."""

    key: str
    name: str

    def node_key(self, natural: str) -> str:
        return f"{self.key}|{natural}"

    def stamp(self, record: Mapping[str, object], natural: str) -> dict[str, object]:
        """``record`` with the node key and the Mac the importer writes on the node."""
        return {
            **record,
            "node_key": self.node_key(natural),
            "host_key": self.key,
            "hostname": self.name,
        }


def host_of(scan) -> Host:
    """Two Macs can share a hostname, so the hardware UUID identifies them when recorded."""
    return Host(scan.hardware_uuid or scan.hostname, scan.hostname)


def keychain_natural_key(
    kind: str, label: str, service: str | None, access_group: str | None
) -> str:
    """Items share labels such as "Unlabeled", so service and access group are part of it."""
    return "\x1f".join((kind, label, service or "", access_group or ""))


# Family-export nodes are keyed by their export id and never had a host.
_WITHOUT_HOST = (
    "("
    + " OR ".join(f"n:{label}" for label in HOST_LOCAL_LABELS)
    + ") AND n.node_key IS NULL AND n.family_export IS NULL"
)


def count_nodes_without_host(session) -> int:
    """Per-Mac nodes written before the Mac was part of their identity."""
    statement = f"MATCH (n) WHERE {_WITHOUT_HOST} RETURN count(n) AS n"
    return session.run(statement).single()["n"]


def legacy_nodes_message(count: int) -> str:
    return (
        f"ERROR: this database holds {count} users, launch items, files or other per-Mac nodes "
        "from an earlier version. They cannot be told apart by Mac, so nothing was written.\n"
        "Start with a fresh database, or remove the old nodes (owned marks on them are lost):\n"
        f"  MATCH (n) WHERE {_WITHOUT_HOST} DETACH DELETE n\n"
        "Then, in this order:\n"
        "  1. rootstock-graph-setup-schema\n"
        "  2. import every scan again (rootstock-graph-import-scan or rootstock-graph-merge-scans)\n"
        "  3. rootstock-graph-bloodhound-import, if you used it before"
    )


def refuse_legacy_graph(driver) -> bool:
    """Print why nothing may be written to this database; False when it is usable."""
    with driver.session() as session:
        count = count_nodes_without_host(session)
    if count:
        print(legacy_nodes_message(count), file=sys.stderr)
    return count > 0
