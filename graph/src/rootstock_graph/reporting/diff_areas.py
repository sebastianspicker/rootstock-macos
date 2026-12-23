"""diff_areas.py - Durable evidence areas of a scan diff, and what the later scan could not see."""

from __future__ import annotations

from ..ingestion.scan_areas import COLLECTIONS, collection_errors
from ..models import ScanResult
from .diff_models import AreaDiff

# Fields compared for items the other sections already list as added or removed.
_CHANGED_ONLY = {
    "applications": (
        "signed",
        "team_id",
        "executable_sha256",
        "is_adhoc_signed",
        "signing_certificate_sha256",
        "hardened_runtime",
        "library_validation",
        "is_notarized",
    ),
    "launch_items": (
        "program_arguments",
        "environment_variable_names",
        "dyld_environment",
        "program_sha256",
        "program_team_id",
        "user",
        "run_at_load",
        "plist_writable_by_non_root",
        "program_writable_by_non_root",
    ),
}
# Areas no other section covers: additions, removals and every changed field.
_WHOLE = (
    "sudoers_rules",
    "certificate_trust_settings",
    "local_groups",
    "browser_extensions",
    "system_extensions",
    "authorization_plugins",
    "firewall_status",
)

# Areas other diff sections compare.
_REPORTED_ELSEWHERE = tuple(
    area for area in COLLECTIONS if area not in (*_WHOLE, *_CHANGED_ONLY, "user_details")
)

NOT_COMPARED = (
    "running processes, network listeners, login sessions, XPC services, keychain ACLs, "
    "MDM profiles, authorization rights, installed packages, file permissions, user accounts, "
    "Bluetooth devices, Active Directory, Kerberos, sandbox profiles, network and host settings"
)

# What an earlier scan with this right could read and a later one without it may miss.
_NEEDS = {
    "is_root": ("root", ("sudoers_rules", "launch_items", "file_acls")),
    "has_fda": ("Full Disk Access", ("tcc_grants",)),
}


def _items(scan: ScanResult, area: str) -> dict[str, dict]:
    """Facts by readable identity; a repeated identity gets a running number."""
    items: dict[str, dict] = {}
    for record in getattr(scan, area):
        facts = record.model_dump(mode="json")
        if area in _WHOLE:
            facts = {key: _unordered(value) for key, value in facts.items()}
        name = " ".join(str(facts.get(key)) for key in COLLECTIONS[area]) or area
        key, number = name, 1
        while key in items:
            number += 1
            key = f"{name} #{number}"
        items[key] = facts
    return items


def _unordered(value: object) -> object:
    """Lists such as group members have no order of their own."""
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return sorted(value)
    return value


def _recorded(scan: ScanResult, area: str) -> set[str]:
    """Field names any record of this area carries. The collector leaves out empty
    values, so one record without a key says nothing; all of them do."""
    return set().union(*(record.model_fields_set for record in getattr(scan, area)))


def _changed_fields(before: dict, after: dict, wanted: set[str]) -> dict:
    return {
        name: {"before": before.get(name), "after": value}
        for name, value in after.items()
        if name in wanted and before.get(name) != value
    }


def diff_areas(before: ScanResult, after: ScanResult) -> AreaDiff:
    result = AreaDiff()
    for area in (*_WHOLE, *_CHANGED_ONLY):
        old, new = _items(before, area), _items(after, area)
        if area in _WHOLE:
            result.added.extend({"area": area, "item": k} for k in sorted(new.keys() - old.keys()))
            result.removed.extend(
                {"area": area, "item": k} for k in sorted(old.keys() - new.keys())
            )
        wanted = _recorded(before, area) & _recorded(after, area)
        wanted &= set(_CHANGED_ONLY.get(area, wanted))
        for key in sorted(old.keys() & new.keys()):
            fields = _changed_fields(old[key], new[key], wanted)
            if fields:
                result.changed.append({"area": area, "item": key, "fields": fields})
    return result


def coverage_gaps(before: ScanResult, after: ScanResult) -> tuple[list[str], list[str], list[str]]:
    """(warnings, unobserved, newly visible): areas one scan could not fully read.

    Something missing from the later scan may still exist; something missing from
    the earlier one may not be new.
    """
    lost_warnings, unobserved = _blind_spots(after, before, "later", "earlier")
    new_warnings, newly_visible = _blind_spots(before, after, "earlier", "later")
    return lost_warnings + new_warnings, unobserved, newly_visible


def _blind_spots(
    scan: ScanResult, other: ScanResult, which: str, other_which: str
) -> tuple[list[str], list[str]]:
    """What ``scan`` could not read although ``other`` could."""
    warnings = []
    areas: set[str] = set()
    for attribute, (right, needing) in _NEEDS.items():
        if getattr(other.elevation, attribute) and not getattr(scan.elevation, attribute):
            warnings.append(
                f"The {which} scan ran without {right}, which the {other_which} one had"
            )
            areas.update(needing)
    for area in (*_WHOLE, *_CHANGED_ONLY, *_REPORTED_ELSEWHERE, "host_posture"):
        errors = collection_errors(scan, area)
        if errors:
            areas.add(area)
            first = min(f"{e.source}: {e.message}" for e in errors)
            warnings.append(f"The {which} scan reports errors for {area} ({first})")
    return warnings, sorted(areas)
