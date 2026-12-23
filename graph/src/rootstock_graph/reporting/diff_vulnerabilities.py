"""Vulnerability-association comparison for scan posture diffs."""

from __future__ import annotations

from ..ingestion.import_vulnerabilities_matching import precise_record_is_affected
from ..models import ApplicationData, ScanResult
from ..vulnerability.version_matcher import extract_macos_max_version
from .diff_models import VulnerabilityDiff


def diff_vulnerabilities(before: ScanResult, after: ScanResult) -> VulnerabilityDiff:
    """Compare vulnerability associations between scans.

    An app that became (or stopped being) injectable is linked only to injection
    CVEs whose version range covers that app or that scan's macOS.
    """
    loaded = _load_vulnerability_diff_registry()
    if loaded is None:
        return VulnerabilityDiff()
    enriched, registry = loaded

    before_injectable = {a.bundle_id: a for a in before.applications if a.injection_methods}
    after_injectable = {a.bundle_id: a for a in after.applications if a.injection_methods}
    injection_ids = _injection_cve_ids(registry)
    candidates = [entry for cve_id, entry in enriched.items() if cve_id in injection_ids]

    new_associations = _new_injection_cve_associations(
        [after_injectable[b] for b in sorted(after_injectable.keys() - before_injectable.keys())],
        after.macos_version,
        candidates,
    )
    return VulnerabilityDiff(
        new_cve_associations=new_associations,
        resolved_cve_associations=_resolved_injection_cve_associations(
            [
                before_injectable[b]
                for b in sorted(before_injectable.keys() - after_injectable.keys())
            ],
            before.macos_version,
            candidates,
        ),
        new_kev_entries=_new_kev_entries(
            enriched,
            {a.bundle_id for a in after.applications},
            {a.bundle_id for a in before.applications},
            {assoc["cve_id"] for assoc in new_associations},
        ),
        kev_status_unknown=any(entry.in_kev is None for entry in enriched.values()),
    )


def _load_vulnerability_diff_registry() -> tuple[dict, dict] | None:
    try:
        from ..vulnerability.cve_enrichment import enrich_registry
        from ..vulnerability.cve_reference_catalog import REGISTRY
    except ImportError:
        return None

    enriched = enrich_registry()
    if not enriched:
        return None
    return enriched, REGISTRY


def _injection_cve_ids(registry: dict) -> set[str]:
    injection_related_categories = {
        "injectable_fda",
        "dyld_injection",
        "tcc_bypass",
        "blastpass_class",
        "running_processes",
    }
    return {
        cve.cve_id
        for category, context in registry.items()
        if category in injection_related_categories
        for cve in context.cves
    }


def _affects(entry, app: ApplicationData, macos_version: str) -> bool:
    """Whether this version of the app or of macOS is in the CVE's range."""
    cve = entry.base
    is_macos = extract_macos_max_version(cve.affected_versions) is not None
    if cve.affected_bundle_ids and app.bundle_id not in cve.affected_bundle_ids:
        return False
    if not is_macos and not cve.affected_bundle_ids:
        return False
    record = {"app_version": app.version, "bundle_id": app.bundle_id}
    return precise_record_is_affected(
        cve, record | {"macos_version": macos_version}, is_macos=is_macos
    )


def _new_injection_cve_associations(
    newly_injectable: list[ApplicationData],
    macos_version: str,
    candidates: list,
) -> list[dict]:
    return [
        {
            "app": app.name,
            "bundle_id": app.bundle_id,
            "cve_id": entry.base.cve_id,
            "cvss_score": entry.base.cvss_score,
            "reason": "app_became_injectable",
        }
        for app in newly_injectable
        for entry in candidates
        if _affects(entry, app, macos_version)
    ]


def _resolved_injection_cve_associations(
    no_longer_injectable: list[ApplicationData],
    macos_version: str,
    candidates: list,
) -> list[dict]:
    return [
        {
            "app": app.name,
            "bundle_id": app.bundle_id,
            "reason": "app_no_longer_injectable",
        }
        for app in no_longer_injectable
        if any(_affects(entry, app, macos_version) for entry in candidates)
    ]


def _new_kev_entries(
    enriched: dict,
    after_bundle_ids: set[str],
    before_bundle_ids: set[str],
    associated_cve_ids: set[str],
) -> list[dict]:
    """List KEV CVEs that became relevant between the two scans, sorted by CVE id.

    A KEV CVE is included when its registry entry names an affected bundle id
    that is present in the newer scan but was absent from the older one, or when
    the diff already associates it with a newly injectable app
    (``associated_cve_ids``).
    """
    return [
        {
            "cve_id": cve_id,
            "title": entry.base.title,
            "kev_date_added": entry.kev_date_added,
        }
        for cve_id, entry in sorted(enriched.items())
        if entry.in_kev
        and entry.kev_date_added
        and (
            cve_id in associated_cve_ids
            or (
                after_bundle_ids.intersection(entry.base.affected_bundle_ids)
                and not before_bundle_ids.intersection(entry.base.affected_bundle_ids)
            )
        )
    ]
