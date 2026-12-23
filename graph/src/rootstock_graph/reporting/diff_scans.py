#!/usr/bin/env python3
"""
rootstock-graph-diff-scans - Compare two Rootstock scans of the same host to track posture changes.

Takes two scan JSON files (same host, different dates) and reports:
  - New / removed applications
  - New / removed TCC grants
  - Changed injection surface (new injectable apps, fixed apps)
  - New / closed modeled FDA exposure (apps that are injectable AND hold an allowed
    Full Disk Access grant; a set comparison, not a graph path search)
  - Entitlement changes
  - Persistence changes
  - Physical security posture changes
  - Remote access service changes
  - iCloud posture changes
  - Sudoers, trust settings, groups, extensions, authorization plugins, firewall,
    launch job settings and application signatures

Removals in areas the later scan could not fully read are "no longer observed".

This is the "posture trending" capability - transforms Rootstock from a
point-in-time tool into an operational monitoring platform.

Usage:
    rootstock-graph-diff-scans --before scan-2026-03-01.json --after scan-2026-03-15.json
    rootstock-graph-diff-scans --before old.json --after new.json --format json --output diff.json

Exit code 0 on success, 1 on failure.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from ..constants import terminal_safe
from ..models import ScanResult

from ..ingestion.output_files import refuse_input_overwrite, write_atomic
from ..ingestion.scan_loader import load_scan


from .diff_models import (
    AppDiff,
    TCCDiff,
    InjectionDiff,
    PersistenceDiff,
    EntitlementDiff,
    PostureDiff,
)

from .diff_formatters import (
    summarize,
    format_text,
)
from .diff_areas import coverage_gaps, diff_areas
from .diff_comparability import comparable_scans, failed_signature_checks, without_apps
from .diff_fda_exposure import diff_fda_exposure
from .diff_posture import (
    diff_icloud_posture,
    diff_physical_posture,
    diff_remote_access,
    diff_system_posture,
)
from .diff_vulnerabilities import diff_vulnerabilities


# ── Diff logic ──────────────────────────────────────────────────────────────


def _tcc_key(service: str, client: str, scope: str) -> str:
    return f"{client}|{service}|{scope}"


def _tcc_grant_map(grants) -> dict[str, object]:
    # Rows that differ only by Apple Events target share a key; an allowed one wins.
    ordered = sorted(grants, key=lambda g: g.allowed)
    return {_tcc_key(g.service, g.client, g.scope): g for g in ordered}


def _tcc_grant_row(grant) -> dict:
    return {
        "client": grant.client,
        "service": grant.service,
        "scope": grant.scope,
        "allowed": grant.allowed,
    }


def _changed_tcc_row(before_grant, after_grant) -> dict:
    return {
        "client": after_grant.client,
        "service": after_grant.service,
        "scope": after_grant.scope,
        "before_auth_value": before_grant.auth_value,
        "after_auth_value": after_grant.auth_value,
        "before_allowed": before_grant.allowed,
        "after_allowed": after_grant.allowed,
    }


def _injection_row(bundle_id: str, app, methods, *, reason: str) -> dict:
    return {
        "bundle_id": bundle_id,
        "path": app.path,
        "name": app.name,
        "methods": list(methods),
        "reason": reason,
    }


def _new_or_removed_injection_rows(
    app_map: dict,
    keys: set[tuple[str, str]],
    *,
    reason: str,
) -> list[dict]:
    rows = []
    for key in keys:
        app = app_map[key]
        if app.injection_methods:
            rows.append(
                _injection_row(
                    app.bundle_id,
                    app,
                    app.injection_methods,
                    reason=reason,
                )
            )
    return rows


def _changed_injection_rows(
    before_map: dict, after_map: dict, common: set[tuple[str, str]]
) -> tuple[list[dict], list[dict], list[dict]]:
    new_injectable = []
    no_longer = []
    methods_changed = []
    for key in common:
        before_app = before_map[key]
        after_app = after_map[key]
        bundle_id = after_app.bundle_id
        before_methods = set(before_app.injection_methods)
        after_methods = set(after_app.injection_methods)

        if not before_methods and after_methods:
            new_injectable.append(
                _injection_row(
                    bundle_id, after_app, after_app.injection_methods, reason="became_injectable"
                )
            )
        elif before_methods and not after_methods:
            no_longer.append(
                _injection_row(bundle_id, after_app, before_app.injection_methods, reason="fixed")
            )
        elif before_methods != after_methods:
            methods_changed.append(
                {
                    "bundle_id": bundle_id,
                    "path": after_app.path,
                    "name": after_app.name,
                    "before": sorted(before_methods),
                    "after": sorted(after_methods),
                }
            )
    return new_injectable, no_longer, methods_changed


def diff_apps(before: ScanResult, after: ScanResult) -> AppDiff:
    """Compare application inventories; copies of one app at two paths stay distinct."""
    before_apps = {(a.bundle_id, a.path): a for a in before.applications}
    after_apps = {(a.bundle_id, a.path): a for a in after.applications}

    def row(app) -> str:
        return f"{app.bundle_id} ({app.name}, {app.path})"

    return AppDiff(
        added=[row(after_apps[key]) for key in sorted(set(after_apps) - set(before_apps))],
        removed=[row(before_apps[key]) for key in sorted(set(before_apps) - set(after_apps))],
    )


def _surplus_rows(grants, other_grants, grant_map: dict) -> list[dict]:
    """One row per grant that ``grants`` holds more often than ``other_grants``."""
    count, other = (
        Counter(_tcc_key(g.service, g.client, g.scope) for g in side)
        for side in (grants, other_grants)
    )
    return [
        _tcc_grant_row(grant_map[key])
        for key in sorted(count)
        if other[key]
        for _ in range(count[key] - other[key])
    ]


def diff_tcc(before: ScanResult, after: ScanResult) -> TCCDiff:
    """Compare TCC grant changes."""
    before_map = _tcc_grant_map(before.tcc_grants)
    after_map = _tcc_grant_map(after.tcc_grants)

    before_keys = set(before_map)
    after_keys = set(after_map)

    added = []
    for key in sorted(after_keys - before_keys):
        added.append(_tcc_grant_row(after_map[key]))

    removed = []
    for key in sorted(before_keys - after_keys):
        removed.append(_tcc_grant_row(before_map[key]))

    # Rows that differ only by Apple Events target look alike here, so count them.
    added.extend(_surplus_rows(after.tcc_grants, before.tcc_grants, after_map))
    removed.extend(_surplus_rows(before.tcc_grants, after.tcc_grants, before_map))

    changed = []
    for key in sorted(before_keys & after_keys):
        bg = before_map[key]
        ag = after_map[key]
        if bg.auth_value != ag.auth_value:
            changed.append(_changed_tcc_row(bg, ag))

    return TCCDiff(added=added, removed=removed, changed=changed)


def diff_injection(before: ScanResult, after: ScanResult) -> InjectionDiff:
    """Compare injection surface changes."""
    before_map = {(a.bundle_id, a.path): a for a in before.applications}
    after_map = {(a.bundle_id, a.path): a for a in after.applications}

    common = set(before_map) & set(after_map)
    new_injectable = _new_or_removed_injection_rows(
        after_map,
        set(after_map) - set(before_map),
        reason="new_app",
    )
    no_longer = _new_or_removed_injection_rows(
        before_map,
        set(before_map) - set(after_map),
        reason="app_removed",
    )
    changed_new, changed_fixed, methods_changed = _changed_injection_rows(
        before_map,
        after_map,
        common,
    )
    new_injectable.extend(changed_new)
    no_longer.extend(changed_fixed)

    return InjectionDiff(
        new_injectable=new_injectable,
        no_longer_injectable=no_longer,
        methods_changed=methods_changed,
    )


def diff_persistence(before: ScanResult, after: ScanResult) -> PersistenceDiff:
    """Compare persistence; a moved plist or swapped program shows as removed plus added."""
    before_items = {_launch_item_row(i) for i in before.launch_items}
    after_items = {_launch_item_row(i) for i in after.launch_items}

    return PersistenceDiff(
        added=sorted(after_items - before_items),
        removed=sorted(before_items - after_items),
    )


def _launch_item_row(item) -> str:
    program = f" -> {item.program}" if item.program else ""
    return f"{item.label} ({item.type}: {item.path}{program})"


def diff_entitlements(before: ScanResult, after: ScanResult) -> EntitlementDiff:
    """Compare security-critical entitlement changes."""

    # Keyed by (bundle_id, path) like diff_apps, so two copies of one app stay distinct.
    def _critical_ents(scan: ScanResult) -> dict[tuple[str, str], set[str]]:
        result: dict[tuple[str, str], set[str]] = {}
        for app in scan.applications:
            crit = {e.name for e in app.entitlements if e.is_security_critical}
            if crit:
                result[(app.bundle_id, app.path)] = crit
        return result

    before_ents = _critical_ents(before)
    after_ents = _critical_ents(after)
    after_names = {(a.bundle_id, a.path): a.name for a in after.applications}
    before_names = {(a.bundle_id, a.path): a.name for a in before.applications}

    gained = []
    lost = []

    for key in sorted(set(before_ents) | set(after_ents)):
        bid, path = key
        be = before_ents.get(key, set())
        ae = after_ents.get(key, set())
        name = after_names.get(key, before_names.get(key, bid))
        new_ents = ae - be
        removed_ents = be - ae
        if new_ents:
            gained.append(
                {"bundle_id": bid, "path": path, "name": name, "entitlements": sorted(new_ents)}
            )
        if removed_ents:
            lost.append(
                {"bundle_id": bid, "path": path, "name": name, "entitlements": sorted(removed_ents)}
            )

    return EntitlementDiff(apps_gained_critical=gained, apps_lost_critical=lost)


def diff_scans(before: ScanResult, after: ScanResult) -> PostureDiff:
    """Compute the full posture diff between two scans."""
    warnings, unobserved, newly_visible = coverage_gaps(before, after)
    before, after, not_comparable = comparable_scans(before, after)
    failed = failed_signature_checks(before, after)
    # What rests on the signature and entitlements leaves these apps out.
    checked_before, checked_after = (without_apps(scan, failed) for scan in (before, after))
    injection = diff_injection(checked_before, checked_after)
    injection.not_assessed = failed
    return PostureDiff(
        hostname=after.hostname,
        before_scan_id=before.scan_id,
        after_scan_id=after.scan_id,
        before_timestamp=before.timestamp,
        after_timestamp=after.timestamp,
        apps=diff_apps(before, after),
        tcc=diff_tcc(before, after),
        injection=injection,
        persistence=diff_persistence(before, after),
        entitlements=diff_entitlements(checked_before, checked_after),
        system_posture=diff_system_posture(before, after),
        physical_posture=diff_physical_posture(before, after),
        remote_access=diff_remote_access(before, after),
        icloud_posture=diff_icloud_posture(before, after),
        vulnerability=diff_vulnerabilities(checked_before, checked_after),
        fda_exposure=diff_fda_exposure(checked_before, checked_after),
        areas=diff_areas(checked_before, checked_after),
        coverage_warnings=warnings,
        unobserved_areas=unobserved,
        newly_visible_areas=newly_visible,
        not_comparable_areas=not_comparable,
    )


# ── CLI ─────────────────────────────────────────────────────────────────────


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare two Rootstock scans to track posture changes"
    )
    parser.add_argument("--before", required=True, help="Earlier scan JSON file")
    parser.add_argument("--after", required=True, help="Later scan JSON file")
    parser.add_argument(
        "--format", choices=["text", "json"], default="text", help="Output format (default: text)"
    )
    parser.add_argument("--output", "-o", help="Write output to file (default: stdout)")
    return parser.parse_args(argv)


def _load_diff_inputs(args: argparse.Namespace) -> tuple[ScanResult, ScanResult] | None:
    before_path = Path(args.before)
    after_path = Path(args.after)

    for p in (before_path, after_path):
        if not p.exists():
            print(f"ERROR: File not found: {p}", file=sys.stderr)
            return None

    before = load_scan(before_path)
    if before is None:
        return None

    after = load_scan(after_path)
    if after is None:
        return None
    return before, after


def _warn_if_hostnames_differ(before: ScanResult, after: ScanResult) -> None:
    if before.hostname != after.hostname:
        print(
            f"WARNING: Hostnames differ: '{terminal_safe(before.hostname)}' vs "
            f"'{terminal_safe(after.hostname)}'. "
            "Diff results may not be meaningful for different hosts.",
            file=sys.stderr,
        )


def _format_diff_output(args: argparse.Namespace, before: ScanResult, after: ScanResult) -> str:
    diff = diff_scans(before, after)
    summary = summarize(diff, before, after)

    if args.format == "json":
        output_data = {
            "summary": summary,
            "diff": asdict(diff),
        }
        return json.dumps(output_data, indent=2) + "\n"
    return format_text(diff, summary) + "\n"


def _write_diff_output(args: argparse.Namespace, output: str) -> None:
    if args.output:
        refuse_input_overwrite(Path(args.output), (args.before, args.after))
        write_atomic(Path(args.output), output)
        print(f"Diff written to {args.output}")
    else:
        print(output, end="")


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    scans = _load_diff_inputs(args)
    if scans is None:
        return 1
    before, after = scans
    _warn_if_hostnames_differ(before, after)
    output = _format_diff_output(args, before, after)
    try:
        _write_diff_output(args, output)
    except (ValueError, OSError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
