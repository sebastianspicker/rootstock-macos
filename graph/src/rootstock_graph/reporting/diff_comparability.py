"""diff_comparability.py - What two scans can be compared on at all."""

from __future__ import annotations

from ..ingestion.scan_areas import COLLECTIONS
from ..models import ScanResult

AppKey = tuple[str, str]


def comparable_scans(
    before: ScanResult, after: ScanResult
) -> tuple[ScanResult, ScanResult, list[str]]:
    """Both scans without the areas only one of them records, and those areas.

    A scan written before an area existed lacks its key; that is no change.
    """
    areas = sorted(
        area
        for area in COLLECTIONS
        if area in ScanResult.model_fields
        and (area in before.model_fields_set) != (area in after.model_fields_set)
    )
    blank = {area: [] for area in areas}
    return before.model_copy(update=blank), after.model_copy(update=blank), areas


def failed_signature_checks(before: ScanResult, after: ScanResult) -> list[dict]:
    """Apps whose code signature could not be read in either scan."""
    failed = {
        (app.bundle_id, app.path): app.name
        for scan in (before, after)
        for app in scan.applications
        if app.code_signing_analysis_error
    }
    return [
        {"bundle_id": bundle_id, "path": path, "name": name, "reason": "not_assessed"}
        for (bundle_id, path), name in sorted(failed.items())
    ]


def without_apps(scan: ScanResult, rows: list[dict]) -> ScanResult:
    """``scan`` without the applications named in ``rows``."""
    skipped: set[AppKey] = {(row["bundle_id"], row["path"]) for row in rows}
    kept = [app for app in scan.applications if (app.bundle_id, app.path) not in skipped]
    return scan.model_copy(update={"applications": kept})
