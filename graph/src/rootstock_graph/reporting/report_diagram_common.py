"""Shared identifier and label helpers for report diagram renderers."""

from __future__ import annotations

import html as html_mod
import re

# Relationships that rules, matching or catalogue data produce, always drawn as inferred. The
# viewer's DERIVED_KINDS and rootstock-style.grass follow the same list.
INFERRED_RELS = {
    "CAN_INJECT_INTO",
    "CHILD_INHERITS_TCC",
    "CAN_SEND_APPLE_EVENT",
    "HAS_TRANSITIVE_FDA",
    "MDM_OVERGRANT",
    "SHARES_KEYCHAIN_GROUP",
    "CAN_WRITE",
    "PROTECTS",
    "CAN_MODIFY_TCC",
    "CAN_INJECT_SHELL",
    "CAN_CONTROL_VIA_A11Y",
    "CAN_BLIND_MONITORING",
    "CAN_DEBUG",
    "CAN_CHANGE_PASSWORD",
    "CAN_READ_KERBEROS",
    "AFFECTED_BY",
    "AFFECTS",
    "BYPASSED_GATEKEEPER",
    "CAN_ACCESS_MACH_SERVICE",
    "CAN_ESCAPE_SANDBOX",
    "CAN_HIJACK",
    "COMMUNICATES_WITH",
    "HAS_CVE_CANDIDATE",
    "HAS_CVE_CONTEXT",
    "HAS_CWE",
    "HAS_RECOMMENDATION",
    "INSTALLED_BY",
    "MAPS_TO_TECHNIQUE",
    "MATCHED_BY",
    "MITIGATES",
    "SAME_CERTIFICATE",
    "SAME_IDENTITY",
    "SIGNED_BY_SAME_TEAM",
    "USES_TECHNIQUE",
}


def sanitize_id(text: str, fallback: str = "node") -> str:
    """Convert arbitrary strings to safe identifiers (alphanumeric + underscore)."""
    if not text:
        return fallback
    return re.sub(r"[^a-zA-Z0-9_]", "_", str(text))


def truncate(text: str, max_len: int = 30) -> str:
    """Truncate long labels for diagram readability."""
    return text if len(text) <= max_len else text[: max_len - 1] + "…"


def safe_label(value: object, max_len: int = 30) -> str:
    """Return a bounded, Mermaid-safe label without changing rendered output."""
    # One line, without quotes or backticks, so a name cannot leave its label or fence.
    text = " ".join(str(value).splitlines())
    label = truncate(text, max_len).replace('"', "'").replace("`", "'")
    return html_mod.escape(label, quote=True)
