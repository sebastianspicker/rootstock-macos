"""
report_diagrams.py - Mermaid diagram generation for Rootstock security reports.

All functions are pure (no Neo4j dependency) - they take query result dicts
and return formatted diagram strings suitable for embedding in Markdown.
"""

from __future__ import annotations

from .report_diagram_common import INFERRED_RELS
from .report_diagram_common import safe_label as _safe_label
from .report_diagram_common import sanitize_id as sanitize_mermaid_id


# ── TCC Node Detection ────────────────────────────────────────────────────────

_TCC_KEYWORDS = {
    "full disk access",
    "accessibility",
    "screen recording",
    "microphone",
    "camera",
    "location",
    "contacts",
    "calendar",
    "reminders",
    "photos",
    "bluetooth",
    "homekit",
    "health",
    "appleevents",
    "developer tools",
}


# Diagrams follow DESIGN.md: emphasis is ink, and violet marks a modeled starting point.
# Both set fill and text, so they hold on light and dark Markdown pages.
EMPHASIS_STYLE = "fill:#111111,stroke:#111111,color:#ffffff"
MODELED_STYLE = "fill:#ffffff,stroke:#6d28d9,stroke-dasharray:5 4,color:#6d28d9"
INFERRED_LINK_STYLE = "stroke:#6d28d9,color:#6d28d9"


def _append_link(lines: list[str], index: int, source: str, rel: str, target: str) -> None:
    """Add relationship number ``index`` of the diagram; an inferred one is dashed and violet."""
    inferred = rel in INFERRED_RELS
    lines.append(f"  {source} {'-.->' if inferred else '-->'}|{_safe_label(rel)}| {target}")
    if inferred:
        lines.append(f"  linkStyle {index} {INFERRED_LINK_STYLE}")


def _is_tcc_node(name: str) -> bool:
    """Heuristic: is this node a TCC permission node?"""
    lower = name.lower()
    return any(kw in lower for kw in _TCC_KEYWORDS) or name.startswith("kTCC")


# ── Mermaid Attack Path Flowchart ─────────────────────────────────────────────


def mermaid_attack_path(path_result: dict) -> str:
    """
    Generate a Mermaid LR flowchart for a single attack path.

    Args:
        path_result: dict with keys:
            - node_names: list[str] - display names of nodes in path
            - rel_types:  list[str] - relationship types between nodes
            - path_length: int

    Returns:
        Mermaid flowchart string (fenced code block), or "" if path is empty.
    """
    nodes: list[str] = path_result.get("node_names") or []
    rels: list[str] = path_result.get("rel_types") or []

    if not nodes or len(nodes) < 2:
        return ""

    nodes, rels = _normalise_attack_path(nodes, rels)
    edge_count = len(rels)

    lines = ["```mermaid", "graph LR"]

    # Unique node IDs: sanitize name + index suffix to avoid collisions
    ids = [sanitize_mermaid_id(n) + str(i) for i, n in enumerate(nodes)]

    _append_attack_path_nodes(lines, nodes, ids)
    _append_attack_path_edges(lines, rels, ids, edge_count)
    _append_attack_path_styles(lines, nodes, ids)
    lines.append("```")
    return "\n".join(lines)


def _normalise_attack_path(nodes: list[str], rels: list[str]) -> tuple[list[str], list[str]]:
    edge_count = min(len(nodes) - 1, len(rels))
    return nodes[: edge_count + 1], rels[:edge_count]


def _append_attack_path_nodes(lines: list[str], nodes: list[str], ids: list[str]) -> None:
    for name, node_id in zip(nodes, ids, strict=True):
        label = _safe_label(name)
        lines.append(f'  {node_id}["{label}"]')


def _append_attack_path_edges(
    lines: list[str],
    rels: list[str],
    ids: list[str],
    edge_count: int,
) -> None:
    for i in range(edge_count):
        _append_link(lines, i, ids[i], rels[i], ids[i + 1])


def _append_attack_path_styles(lines: list[str], nodes: list[str], ids: list[str]) -> None:
    for name, node_id in zip(nodes, ids, strict=True):
        if _is_tcc_node(name):
            lines.append(f"  style {node_id} {EMPHASIS_STYLE}")
        elif "attacker" in name.lower():
            lines.append(f"  style {node_id} {MODELED_STYLE}")


def _attack_path_text_fallback(row: dict) -> str:
    """Render a path as text when it cannot be represented as Mermaid."""
    names = row.get("node_names") or []
    rel_types = row.get("rel_types") or []
    steps: list[str] = []
    for index, name in enumerate(names):
        steps.append(f"`{_safe_label(name)}`")
        if index < len(rel_types):
            steps.append(f"→ _{_safe_label(rel_types[index])}_ →")
    return " ".join(steps)


def mermaid_attack_paths_block(path_rows: list[dict], max_paths: int = 3) -> str:
    """
    Generate Mermaid diagrams for the top N attack paths.
    Falls back to text representation when diagram generation fails.
    """
    if not path_rows:
        return "_No attack paths found._"

    parts = []
    for i, row in enumerate(path_rows[:max_paths]):
        hops = row.get("path_length", "?")
        parts.append(f"**Path {i + 1}** ({hops} hop{'s' if hops != 1 else ''})")
        diagram = mermaid_attack_path(row)
        parts.append(diagram or _attack_path_text_fallback(row))
        parts.append("")

    return "\n".join(parts)


# ── Mermaid Pie Chart ─────────────────────────────────────────────────────────


def mermaid_tcc_pie(rows: list[dict], top_n: int = 10) -> str:
    """
    Generate a Mermaid pie chart of TCC grant distribution.

    Args:
        rows: list of dicts with keys 'permission' (str) and 'total_grants' (int)
        top_n: include only the top N permissions by grant count

    Returns:
        Mermaid pie chart string (fenced code block), or a "no data" message.
    """
    if not rows:
        return "_No TCC grant data available._"

    sorted_rows = sorted(rows, key=lambda r: r.get("total_grants", 0), reverse=True)
    top = sorted_rows[:top_n]

    lines = ["```mermaid", "pie title TCC Permission Distribution"]
    for row in top:
        label = row.get("permission", "Unknown")
        count = row.get("total_grants", 0)
        safe_label = _safe_label(label)
        lines.append(f'  "{safe_label}" : {count}')
    lines.append("```")
    return "\n".join(lines)


# ── Tier Classification Pie Chart ─────────────────────────────────────────────


def mermaid_tier_pie(tier_counts: dict[str, int]) -> str:
    """
    Generate a Mermaid pie chart of Tier 0 / Tier 1 / Tier 2 / Unclassified counts.

    Args:
        tier_counts: pre-aggregated counts keyed by tier label (e.g. {"Tier 0": 5, ...}).

    Returns:
        Mermaid pie chart string (fenced code block).
    """
    if not tier_counts:
        return "_No tier classification data available._"

    # Sort tiers in a natural order
    tier_order = ["Tier 0", "Tier 1", "Tier 2", "Unclassified"]
    sorted_tiers = sorted(
        tier_counts.keys(), key=lambda t: tier_order.index(t) if t in tier_order else 99
    )

    lines = ["```mermaid", "pie title Application Tier Classification"]
    for tier in sorted_tiers:
        safe_label = _safe_label(tier)
        lines.append(f'  "{safe_label}" : {tier_counts[tier]}')
    lines.append("```")
    return "\n".join(lines)


# ── Physical Security Posture Summary ─────────────────────────────────────────


def _posture_checks(row: dict) -> list[tuple[str, str, object]]:
    return [
        ("lockdown_mode", "Lockdown Mode", row.get("lockdown_mode")),
        ("screen_lock", "Screen Lock", row.get("screen_lock")),
        ("filevault", "FileVault", row.get("filevault")),
        ("sip", "SIP", row.get("sip")),
        ("bt_discoverable", "BT Discoverable", row.get("bluetooth_discoverable")),
        ("secure_boot", "Secure Boot", row.get("secure_boot")),
        ("external_boot", "External Boot", row.get("external_boot")),
        ("thunderbolt", "Thunderbolt Security", row.get("thunderbolt_security")),
    ]


def _posture_is_weak(check_id: str, value: object) -> bool:
    """A setting that leaves the host open; other text values are only reported."""
    if isinstance(value, bool):
        # Discoverable / external boot allowed = bad
        return value if check_id in ("bt_discoverable", "external_boot") else not value
    return check_id in ("thunderbolt", "secure_boot") and str(value).lower() != "full"


def _append_posture_check(
    lines: list[str], host_id: str, check_id: str, label: str, value: object
) -> None:
    if value is None:
        return
    node_id = f"{host_id}_{check_id}"
    enabled = {True: "Enabled", False: "Disabled"}
    display = enabled[value] if isinstance(value, bool) else _safe_label(value)
    lines.append(f'  {node_id}["{label}: {display}"]')
    lines.append(f"  {host_id} --> {node_id}")
    if _posture_is_weak(check_id, value):
        lines.append(f"  style {node_id} {EMPHASIS_STYLE}")


def mermaid_posture_summary(posture_rows: list[dict]) -> str:
    """
    Generate a Mermaid graph showing physical security posture per host.

    Args:
        posture_rows: query 67 results - each row has host posture properties.

    Returns:
        Mermaid graph string (fenced code block).
    """
    if not posture_rows:
        return "_No physical security posture data available._"

    lines = ["```mermaid", "graph TD"]
    for index, row in enumerate(posture_rows):
        hostname = str(row.get("hostname") or row.get("computer") or "Host")
        host_id = f"{sanitize_mermaid_id(hostname)}{index}"
        lines.append(f'  {host_id}["{_safe_label(hostname, 25)}"]')
        for check_id, label, value in _posture_checks(row):
            _append_posture_check(lines, host_id, check_id, label, value)

    lines.append("```")
    return "\n".join(lines)


# ── iCloud Risk Flow Diagram ─────────────────────────────────────────────────


def mermaid_icloud_risk_flow(icloud_rows: list[dict]) -> str:
    """
    Generate a Mermaid LR flowchart showing injectable app → iCloud entitlement → synced data.

    Args:
        icloud_rows: query 68 results - top injectable apps with iCloud entitlements.

    Returns:
        Mermaid flowchart string (fenced code block).
    """
    if not icloud_rows:
        return "_No iCloud risk data available._"

    apps: dict[str, dict] = {}
    for row in icloud_rows:
        apps.setdefault(str(row.get("bundle_id") or row.get("app") or "?"), row)

    lines = ["```mermaid", "graph LR"]
    lines.append('  attacker["Attacker Code"]')
    lines.append(f"  style attacker {MODELED_STYLE}")

    emitted: list[str] = []  # track ent_ids for the sync edges
    for idx, row in enumerate(list(apps.values())[:3]):
        emitted.append(_append_icloud_app(lines, idx, row))

    lines.append('  icloud_sync["iCloud Sync (All Devices)"]')
    lines.append(f"  style icloud_sync {EMPHASIS_STYLE}")
    for ent_id in emitted:
        lines.append(f"  {ent_id} -->|syncs to| icloud_sync")

    lines.append("```")
    if len(apps) > 3:
        lines.append(f"\n_{len(apps) - 3} more app(s) not shown in the diagram._")
    return "\n".join(lines)


def _append_icloud_app(lines: list[str], idx: int, row: dict) -> str:
    """Add one query 68 app and its first iCloud entitlement; return the entitlement node id."""
    app_name = str(row.get("app") or row.get("bundle_id") or "?")
    entitlements = row.get("icloud_entitlements")
    listed = isinstance(entitlements, list) and entitlements
    ent_label = str(entitlements[0]) if listed else "iCloud Container"
    app_id = sanitize_mermaid_id(app_name) + str(idx)
    ent_id = f"ent_{idx}"

    lines.append(f'  {app_id}["{_safe_label(app_name)}"]')
    lines.append(f'  {ent_id}["{_safe_label(ent_label)}"]')
    _append_link(lines, 2 * idx, "attacker", "CAN_INJECT_INTO", app_id)
    _append_link(lines, 2 * idx + 1, app_id, "HAS_ENTITLEMENT", ent_id)
    return ent_id
