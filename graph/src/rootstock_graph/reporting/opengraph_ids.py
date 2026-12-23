"""OpenGraph node IDs.

An ID names the Mac its entry belongs to and stays the same from one export and one
scan to the next.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

from ..host_identity import HOST_LOCAL_LABELS

__all__ = ["NodeIds", "make_node_id", "sanitize"]

# Their keys start with a scan id.
_SCAN_SCOPED_LABELS = frozenset(
    {
        "Application",
        "BrowserExtension",
        "Computer",
        "InstalledPackage",
        "NetworkListener",
        "Process",
        "SandboxProfile",
        "TrustedCertificate",
    }
)

_SHARED_LABELS = frozenset(
    {
        "ADGroup",
        "ADUser",
        "AttackTechnique",
        "BluetoothDevice",
        "CertificateAuthority",
        "CWE",
        "Entitlement",
        "MDM_Profile",
        "Recommendation",
        "TCC_Permission",
        "ThreatGroup",
        "Vulnerability",
    }
)

# Advice for one Mac: these prefixes are followed by its scan id.
_UPDATE_ADVICE = ("patch_nvd:", "patch_macos:")


def sanitize(text: str) -> str:
    """Convert text to a safe ID component."""
    return "".join(c if c.isalnum() or c in "-_." else "-" for c in text)


def make_node_id(host: str, label: str, key: str, readable: str | None = None) -> str:
    """Readable ID; the digest of label and raw key keeps keys apart that read alike."""
    if readable is None:
        readable = key.split("|", 1)[-1] if label in HOST_LOCAL_LABELS else key
    raw = "\x1f".join((label, key))
    digest = hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    parts = (sanitize(host), sanitize(label.lower()), sanitize(readable)[:80], digest)
    return "rs-" + "-".join(parts)


class NodeIds:
    """IDs for the entries of one export."""

    def __init__(self, unassigned: str) -> None:
        """``unassigned`` stands in for the hostname of entries whose Mac is unknown."""
        self.unassigned = unassigned
        self.keyless: set[str] = set()
        self._macs: dict[str, str] = {}
        self._names: dict[str, str] = {}

    def add_computers(self, computers: Iterable[dict]) -> None:
        for computer in sorted(computers, key=lambda c: str(c.get("scanned_at") or "")):
            mac = computer.get("host_key") or computer.get("hostname")
            if mac and computer.get("scan_id"):
                self._macs[computer["scan_id"]] = mac
            if mac and computer.get("hostname"):
                self._names[mac] = computer["hostname"]

    def node_id(self, label: str, props: dict, key: str, element_id: str | None = None) -> str:
        if not key:
            # Only the database can tell such entries apart.
            self.keyless.add(str(element_id))
            key = f"element-{element_id}"
        if label in _SHARED_LABELS and not key.startswith(_UPDATE_ADVICE):
            return make_node_id("shared", label, key)
        if label in (*HOST_LOCAL_LABELS, *_SCAN_SCOPED_LABELS, "Recommendation"):
            return self._id_on_a_mac(label, props, key)
        return make_node_id(self.unassigned, label, key)

    def _id_on_a_mac(self, label: str, props: dict, key: str) -> str:
        scan_id = props.get("scan_id")
        mac = props.get("host_key") or self._macs.get(scan_id)
        separator = (
            "|" if label in HOST_LOCAL_LABELS else ":" if label == "Recommendation" else None
        )
        prefix, bar, rest = key.partition(separator) if separator else ("", "", key)
        if not bar:
            prefix, rest = "", key
        # A rescan brings a new scan id. It stays in the key while several scans of
        # the Mac are kept, so that their entries do not merge.
        only_scan = list(self._macs.values()).count(mac) == 1
        if only_scan and f"{rest}:".startswith(f"{scan_id}:"):
            rest = mac + rest[len(scan_id) :]
        hostname = self._names.get(mac) or props.get("hostname") or self.unassigned
        readable = f"{rest}:".removeprefix(f"{mac}:").rstrip(":")
        if label == "Recommendation":
            readable = f"{prefix}:{readable}".rstrip(":")
        return make_node_id(hostname, label, prefix + bar + rest, readable)
