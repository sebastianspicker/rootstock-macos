"""diff_formatters.py - Summary and text formatters for Rootstock posture diffs."""

from __future__ import annotations

from ..constants import terminal_safe
from .diff_areas import NOT_COMPARED
from .diff_comparability import without_apps
from .diff_models import PostureDiff
from ..models import ScanResult


_SUMMARY_AREAS = {
    "apps": "applications",
    "injectable": "applications",
    "tcc_grants": "tcc_grants",
    "persistence": "launch_items",
}

# ── Summary statistics ──────────────────────────────────────────────────────


def _count_injectable(scan: ScanResult) -> int:
    return sum(1 for app in scan.applications if app.injection_methods)


def _count_allowed_grants(scan: ScanResult) -> int:
    return sum(1 for grant in scan.tcc_grants if grant.allowed)


def _count_remote_access_changes(diff: PostureDiff) -> int:
    return (
        len(diff.remote_access.added)
        + len(diff.remote_access.removed)
        + len(diff.remote_access.changed)
    )


def summarize(diff: PostureDiff, before: ScanResult, after: ScanResult) -> dict:
    """Generate a high-level summary with posture delta metrics."""
    injectable_before, injectable_after = (
        _count_injectable(without_apps(scan, diff.injection.not_assessed))
        for scan in (before, after)
    )
    grants_before = _count_allowed_grants(before)
    grants_after = _count_allowed_grants(after)

    summary = {
        "apps_before": len(before.applications),
        "apps_after": len(after.applications),
        "apps_delta": len(after.applications) - len(before.applications),
        "injectable_before": injectable_before,
        "injectable_after": injectable_after,
        "injectable_delta": injectable_after - injectable_before,
        "tcc_grants_before": grants_before,
        "tcc_grants_after": grants_after,
        "tcc_grants_delta": grants_after - grants_before,
        "persistence_before": len(before.launch_items),
        "persistence_after": len(after.launch_items),
        "persistence_delta": len(after.launch_items) - len(before.launch_items),
        "new_tcc_grants": len(diff.tcc.added),
        "removed_tcc_grants": len(diff.tcc.removed),
        "changed_tcc_grants": len(diff.tcc.changed),
        "new_injectable_apps": len(diff.injection.new_injectable),
        "fixed_injectable_apps": len(diff.injection.no_longer_injectable),
        "new_fda_exposure": len(diff.fda_exposure.new_exposure),
        "closed_fda_exposure": len(diff.fda_exposure.closed_exposure),
        "physical_posture_changes": len(diff.physical_posture.changes),
        "remote_access_changes": _count_remote_access_changes(diff),
        "icloud_posture_changes": len(diff.icloud_posture.changes),
    }
    for key, area in _SUMMARY_AREAS.items():
        if area in diff.not_comparable_areas:
            summary[f"{key}_delta"] = None
    return summary


# ── Formatters ──────────────────────────────────────────────────────────────


def format_text(diff: PostureDiff, summary: dict) -> str:
    """Format diff as human-readable text."""
    lines = _header_lines(diff)
    lines.extend(_coverage_lines(diff))
    lines.extend(_summary_lines(summary))
    lines.extend(_application_lines(diff))
    lines.extend(_tcc_lines(diff))
    lines.extend(_injection_lines(diff))
    lines.extend(_persistence_lines(diff))
    lines.extend(_entitlement_lines(diff))
    lines.extend(_system_posture_lines(diff))
    lines.extend(_physical_posture_lines(diff))
    lines.extend(_remote_access_lines(diff))
    lines.extend(_icloud_posture_lines(diff))
    lines.extend(_vulnerability_lines(diff))
    lines.extend(_fda_exposure_lines(diff))
    lines.extend(_area_lines(diff))
    if _has_no_changes(diff):
        lines.append("No changes in the compared areas.")
    lines.append(f"Not compared: {NOT_COMPARED}.")
    return "\n".join(terminal_safe(line) for line in lines)


def _header_lines(diff: PostureDiff) -> list[str]:
    return [
        f"Rootstock Posture Diff - {diff.hostname}",
        f"  Before: {diff.before_timestamp} (scan {diff.before_scan_id[:8]})",
        f"  After:  {diff.after_timestamp} (scan {diff.after_scan_id[:8]})",
        "",
    ]


def _coverage_lines(diff: PostureDiff) -> list[str]:
    lines = [f"WARNING: {warning}" for warning in diff.coverage_warnings]
    if diff.coverage_warnings:
        lines.append(
            'Items marked [?] are "no longer observed" or "newly visible", which shows '
            "neither that they are gone nor that they are new."
        )
    if diff.not_comparable_areas:
        areas = ", ".join(diff.not_comparable_areas)
        lines.append(f"Not comparable (only one scan records it): {areas}.")
    return lines + [""] if lines else []


def _removal(diff: PostureDiff, *areas: str) -> tuple[str, str]:
    """(marker, suffix) for a removed item of these areas."""
    if set(areas) & set(diff.unobserved_areas):
        return "[?]", " (no longer observed)"
    return "[-]", ""


def _addition(diff: PostureDiff, *areas: str) -> tuple[str, str]:
    """(marker, suffix) for an added item of these areas."""
    if set(areas) & set(diff.newly_visible_areas):
        return "[?]", " (newly visible, may not be new)"
    return "[+]", ""


def _added_lines(diff: PostureDiff, area: str, items: list[str]) -> list[str]:
    marker, suffix = _addition(diff, area)
    return [f"  {marker} {item}{suffix}" for item in items]


def _removed_lines(diff: PostureDiff, area: str, items: list[str]) -> list[str]:
    marker, suffix = _removal(diff, area)
    return [f"  {marker} {item}{suffix}" for item in items]


def _summary_lines(summary: dict) -> list[str]:
    lines = ["=== Posture Summary ==="]
    for key in ("apps", "injectable", "tcc_grants", "persistence"):
        before = summary[f"{key}_before"]
        after = summary[f"{key}_after"]
        delta = summary[f"{key}_delta"]
        label = key.replace("_", " ").title()
        change = "not comparable" if delta is None else f"{delta:+d}" if delta else "0"
        lines.append(f"  {label}: {before} → {after} ({change})")
    return lines + [""]


def _added_removed_section_lines(
    heading: str,
    added_lines: list[str],
    removed_lines: list[str],
) -> list[str]:
    if not (added_lines or removed_lines):
        return []
    return [heading, *added_lines, *removed_lines, ""]


def _application_lines(diff: PostureDiff) -> list[str]:
    return _added_removed_section_lines(
        "=== Application Changes ===",
        _added_lines(diff, "applications", diff.apps.added),
        _removed_lines(diff, "applications", diff.apps.removed),
    )


def _tcc_lines(diff: PostureDiff) -> list[str]:
    if not (diff.tcc.added or diff.tcc.removed or diff.tcc.changed):
        return []
    lines = ["=== TCC Grant Changes ==="]
    lines.extend(
        _added_lines(
            diff,
            "tcc_grants",
            [
                f"{g['client']} → {g['service']} ({g['scope']}, "
                f"{'allowed' if g['allowed'] else 'denied'})"
                for g in diff.tcc.added
            ],
        )
    )
    lines.extend(
        _removed_lines(
            diff,
            "tcc_grants",
            [f"{g['client']} → {g['service']} ({g['scope']})" for g in diff.tcc.removed],
        )
    )
    lines.extend(
        f"  [~] {grant['client']} → {grant['service']}: "
        f"allowed {grant['before_allowed']} → {grant['after_allowed']}"
        for grant in diff.tcc.changed
    )
    return lines + [""]


def _injection_lines(diff: PostureDiff) -> list[str]:
    if not (
        diff.injection.new_injectable
        or diff.injection.no_longer_injectable
        or diff.injection.methods_changed
        or diff.injection.not_assessed
    ):
        return []
    lines = ["=== Injection Surface Changes ==="]
    lines.extend(
        _added_lines(
            diff,
            "applications",
            [
                f"{item['name']} ({item['bundle_id']}): {', '.join(item['methods'])} "
                f"[{item['reason']}]"
                for item in diff.injection.new_injectable
            ],
        )
    )
    lines.extend(
        f"  [?] {item['name']} ({item['bundle_id']}): not assessed, the signature check failed"
        for item in diff.injection.not_assessed
    )
    lines.extend(
        _removed_lines(
            diff,
            "applications",
            [
                f"{item['name']} ({item['bundle_id']}): was {', '.join(item['methods'])} "
                f"[{item['reason']}]"
                for item in diff.injection.no_longer_injectable
            ],
        )
    )
    lines.extend(
        f"  [~] {item['name']}: {item['before']} → {item['after']}"
        for item in diff.injection.methods_changed
    )
    return lines + [""]


def _persistence_lines(diff: PostureDiff) -> list[str]:
    return _added_removed_section_lines(
        "=== Persistence Changes ===",
        _added_lines(diff, "launch_items", diff.persistence.added),
        _removed_lines(diff, "launch_items", diff.persistence.removed),
    )


def _entitlement_lines(diff: PostureDiff) -> list[str]:
    if not (diff.entitlements.apps_gained_critical or diff.entitlements.apps_lost_critical):
        return []
    lines = ["=== Security-Critical Entitlement Changes ==="]
    lines.extend(
        _added_lines(
            diff,
            "applications",
            [
                f"{item['name']}: gained {', '.join(item['entitlements'])}"
                for item in diff.entitlements.apps_gained_critical
            ],
        )
    )
    lines.extend(
        _removed_lines(
            diff,
            "applications",
            [
                f"{item['name']}: lost {', '.join(item['entitlements'])}"
                for item in diff.entitlements.apps_lost_critical
            ],
        )
    )
    return lines + [""]


def _setting_change(change: dict) -> str:
    """A host setting that could not be read is unknown, not a value."""
    before, after = (
        "could not be read" if value is None else value
        for value in (change["before"], change["after"])
    )
    return f"{before} → {after}"


def _system_posture_lines(diff: PostureDiff) -> list[str]:
    if not diff.system_posture:
        return []
    lines = ["=== System Posture Changes ==="]
    lines.extend(
        f"  [!] {key}: {_setting_change(change)}" for key, change in diff.system_posture.items()
    )
    return lines + [""]


def _physical_posture_lines(diff: PostureDiff) -> list[str]:
    return _added_removed_section_lines(
        "=== Physical Security Posture Changes ===",
        [
            f"  [!] {key.replace('_', ' ').title()}: {_setting_change(change)}"
            for key, change in diff.physical_posture.changes.items()
        ],
        [],
    )


def _remote_access_lines(diff: PostureDiff) -> list[str]:
    if not (diff.remote_access.added or diff.remote_access.removed or diff.remote_access.changed):
        return []
    lines = ["=== Remote Access Changes ==="]
    lines.extend(
        _added_lines(
            diff,
            "remote_access_services",
            [_remote_added_text(service) for service in diff.remote_access.added],
        )
    )
    lines.extend(
        _removed_lines(
            diff, "remote_access_services", [s["service"] for s in diff.remote_access.removed]
        )
    )
    lines.extend(_remote_changed_line(service) for service in diff.remote_access.changed)
    return lines + [""]


def _remote_added_text(service: dict) -> str:
    status = "enabled" if service["enabled"] else "disabled"
    port_str = f" (port {service['port']})" if service.get("port") else ""
    return f"{service['service']}: {status}{port_str}"


def _remote_changed_line(service: dict) -> str:
    parts = []
    if "enabled" in service:
        parts.append(f"enabled {_setting_change(service['enabled'])}")
    if "port" in service:
        parts.append(f"port {service['port']['before']} → {service['port']['after']}")
    parts.extend(
        f"{name} {'not set' if delta['before'] is None else delta['before']} → "
        f"{'not set' if delta['after'] is None else delta['after']}"
        for name, delta in service.get("config", {}).items()
    )
    return f"  [~] {service['service']}: {', '.join(parts)}"


def _icloud_posture_lines(diff: PostureDiff) -> list[str]:
    if not diff.icloud_posture.changes:
        return []
    lines = ["=== iCloud Posture Changes ==="]
    lines.extend(
        f"  [!] {key.replace('_', ' ').title()}: {_setting_change(change)}"
        for key, change in diff.icloud_posture.changes.items()
    )
    return lines + [""]


def _vulnerability_lines(diff: PostureDiff) -> list[str]:
    vuln = diff.vulnerability
    if not any(
        (
            vuln.new_cve_associations,
            vuln.resolved_cve_associations,
            vuln.new_kev_entries,
            vuln.kev_status_unknown,
        )
    ):
        return []
    lines = ["=== Vulnerability Association Changes ==="]
    lines.extend(
        _added_lines(
            diff,
            "applications",
            [
                f"{a['app']} ({a['bundle_id']}): {a.get('cve_id', '?')} "
                f"(CVSS {a.get('cvss_score', '?')})"
                for a in vuln.new_cve_associations
            ],
        )
    )
    lines.extend(
        _removed_lines(
            diff,
            "applications",
            [
                f"{a['app']} ({a['bundle_id']}): {a.get('reason', '?')}"
                for a in vuln.resolved_cve_associations
            ],
        )
    )
    if vuln.kev_status_unknown:
        lines.append("  CISA KEV data is not available: new KEV entries are unknown.")
    if vuln.new_kev_entries:
        lines.append("  New CISA KEV entries:")
        lines.extend(
            f"    [!] {entry['cve_id']}: {entry.get('title', '?')} "
            f"(added {entry.get('kev_date_added', '?')})"
            for entry in vuln.new_kev_entries
        )
    return lines + [""]


def _fda_exposure_lines(diff: PostureDiff) -> list[str]:
    exposure = diff.fda_exposure
    marker, suffix = _removal(diff, "applications", "tcc_grants")
    new_marker, new_suffix = _addition(diff, "applications", "tcc_grants")
    return _added_removed_section_lines(
        "=== Modeled FDA Exposure (injectable + FDA-granted) ===",
        [
            f"  {new_marker} {item['name']} ({item['bundle_id']}): "
            f"{', '.join(item['methods'])}{new_suffix}"
            for item in exposure.new_exposure
        ],
        [
            f"  {marker} {item['name']} ({item['bundle_id']}): " + (suffix.strip(" ()") or "closed")
            for item in exposure.closed_exposure
        ],
    )


def _area_lines(diff: PostureDiff) -> list[str]:
    areas = diff.areas
    if not (areas.added or areas.removed or areas.changed):
        return []
    lines = ["=== Other Changes ==="]
    for row in areas.added:
        lines.extend(_added_lines(diff, row["area"], [f"{row['area']}: {row['item']}"]))
    for row in areas.removed:
        lines.extend(_removed_lines(diff, row["area"], [f"{row['area']}: {row['item']}"]))
    for row in areas.changed:
        deltas = ", ".join(
            f"{name} {delta['before']} → {delta['after']}" for name, delta in row["fields"].items()
        )
        lines.append(f"  [~] {row['area']}: {row['item']}: {deltas}")
    return lines + [""]


def _has_no_changes(diff: PostureDiff) -> bool:
    vuln = diff.vulnerability
    section_changes = (
        diff.apps.added,
        diff.apps.removed,
        diff.tcc.added,
        diff.tcc.removed,
        diff.tcc.changed,
        diff.injection.new_injectable,
        diff.injection.no_longer_injectable,
        diff.injection.methods_changed,
        diff.injection.not_assessed,
        diff.persistence.added,
        diff.persistence.removed,
        diff.entitlements.apps_gained_critical,
        diff.entitlements.apps_lost_critical,
        diff.system_posture,
        diff.physical_posture.changes,
        diff.remote_access.added,
        diff.remote_access.removed,
        diff.remote_access.changed,
        diff.icloud_posture.changes,
        vuln.new_cve_associations,
        vuln.resolved_cve_associations,
        diff.fda_exposure.new_exposure,
        diff.fda_exposure.closed_exposure,
        diff.areas.added,
        diff.areas.removed,
        diff.areas.changed,
    )
    return not any(section_changes)
