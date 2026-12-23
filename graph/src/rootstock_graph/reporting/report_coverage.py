"""What the loaded scans cover, for the CLI report and the API download."""

from __future__ import annotations

import re

from ..constants import ATTACKER_BUNDLE_ID, CORE_SETTING_LABELS, RATED_SETTING_LABELS
from .markdown_text import escape_report_value

_SCOPE = "This assessment covers the current loaded graph."


def coverage_note(session, metadata: dict, scope: str = _SCOPE) -> str:
    """The quoted note above a report.

    Also records ``rating_gaps`` and ``loaded_apps`` in ``metadata``, so that one host with
    missing or unscored data keeps the whole report from being rated low.
    """
    row = (
        session.run(
            """
        MATCH (a:Application)
        WHERE coalesce(a.bundle_id, '') <> $attacker_id
        WITH count(a) AS loaded_apps
        OPTIONAL MATCH (c:Computer)
        RETURN loaded_apps,
               count(c) AS scans,
               count(c.collection_error_count) AS known,
               sum(c.collection_error_count) AS errors,
               sum(c.tcc_grants_skipped) AS skipped,
               collect(c {.hostname, .import_status, .collection_error_count,
                          .collection_error_sources, .tcc_grants_skipped}) AS hosts
    """,
            attacker_id=ATTACKER_BUNDLE_ID,
        ).single()
        or {}
    )
    if row.get("hosts"):
        metadata["rating_gaps"] = [gap for host in row["hosts"] if (gap := rating_gap(host))]
    if "loaded_apps" in row:
        metadata["loaded_apps"] = row["loaded_apps"]
    scans = row.get("scans", 0)
    if not scans or row.get("known", 0) != scans:
        coverage = "Collection coverage is unavailable for some or all loaded scans."
    else:
        coverage = (
            f"Loaded scans: {scans}. Recorded collection errors: {row.get('errors', 0)}. "
            f"Skipped TCC grants: {row.get('skipped', 0)}. "
            "These counts do not establish complete collection coverage."
        )
    return (
        f"> {scope} {_metadata_source(metadata)} {coverage} "
        "Modeled relationships are not confirmation of compromise.\n\n"
    )


# Their gaps cannot change a rating: the posture names each setting that was not read, the
# collector does not record which apps may read a keychain item, and packages and login
# sessions feed no score. Every other source counts, also one this version does not know.
_UNRATED_SOURCES = frozenset(
    {"Host Posture", "Physical Security", "Keychain", "Installed Packages", "Login Sessions"}
)
_LEVELS = ("informational", "low", "medium", "high", "critical")
_SOURCE_COUNT_RE = re.compile(r" \(\d+\)$")


def rating_gap(host: dict) -> str:
    """What this host's scan or import left out that a rating rests on; empty when nothing."""
    name = host.get("hostname") or "an unnamed host"
    status = host.get("import_status")
    if status not in {"complete", "partial"}:
        return f"the import of {name} is {status or 'unknown'}"
    skipped = host.get("tcc_grants_skipped")
    gaps = [f"{skipped} TCC grant(s) of {name} belong to unknown apps"] if skipped else []
    if status == "partial" and (unread := _unread_sources(host, name, explained=bool(gaps))):
        gaps.append(unread)
    return "; ".join(gaps)


def _unread_sources(host: dict, name: str, *, explained: bool) -> str:
    sources = [_SOURCE_COUNT_RE.sub("", s) for s in host.get("collection_error_sources") or []]
    if not sources:
        return "" if explained else f"{name} was imported only in part"
    rated = [source for source in sources if source not in _UNRATED_SOURCES]
    return f"not fully read on {name}: {', '.join(rated)}" if rated else ""


def _metadata_source(metadata: dict) -> str:
    status = metadata.get("import_status")
    status = status if status in {"complete", "partial"} else "unknown"
    if metadata.get("from_scan_file"):
        return (
            "Scan metadata below comes from the scan file given with --scan-json. "
            f"Import status of that scan: {status}."
        )
    return (
        "Scan metadata below describes the most recent imported host scan. "
        f"Latest scan import status: {status}."
    )


def not_assessed_reason(metadata: dict, scored_apps: int, postures: list[tuple]) -> str:
    """Why the loaded data cannot support a low rating; empty when it can.

    ``postures`` holds (hostname, level, findings, unread settings) per host, followed by
    the level the host could have if the unread settings were at their worst.
    """
    if not metadata.get("app_count"):
        return "no applications are loaded"
    if import_gap := _import_gap(metadata):
        return import_gap
    if not metadata.get("tcc_grant_count"):
        return "no privacy (TCC) grants are loaded"
    loaded = metadata.get("loaded_apps", metadata["app_count"])
    if scored_apps < loaded:
        return f"only {scored_apps} of {loaded} apps are scored"
    return _posture_reason(postures)


def _import_gap(metadata: dict) -> str:
    gaps = metadata.get("rating_gaps")
    if gaps is None:
        status = metadata.get("import_status")
        return "" if status == "complete" else f"import status is {status or 'unknown'}"
    if len(gaps) < 2:
        return "".join(gaps)
    others = len(gaps) - 1
    return f"{gaps[0]} (and gaps on {others} more host{'s' if others > 1 else ''})"


def _posture_reason(postures: list[tuple]) -> str:
    if not postures:
        return "host settings were not assessed"
    for hostname, level, _findings, unread, *possible in postures:
        if level == "unknown":
            return f"{hostname} has no posture assessment"
        missing = [setting for setting in unread if setting in CORE_SETTING_LABELS]
        if missing:
            return f"core settings were not read on {hostname}: {', '.join(missing)}"
        if possible and _could_raise_the_rating(level, possible[0]):
            named = ", ".join(setting for setting in unread if setting in RATED_SETTING_LABELS)
            return f"settings that could raise the rating were not read on {hostname}: {named}"
    return ""


def _could_raise_the_rating(level: str, possible: str) -> bool:
    """Informational and low give the same rating."""
    if level not in _LEVELS or possible not in _LEVELS:
        return False
    return _LEVELS.index(possible) > max(1, _LEVELS.index(level))


def headline(rating: str, levels: dict[str, int], not_assessed: str) -> str:
    """Missing data can only raise a rating: it is a lower bound, and never "LOW"."""
    if rating == "LOW" and not levels:
        not_assessed = not_assessed or "risk scoring has not run"
    if not not_assessed:
        return f"**Overall Risk: {rating}**"
    shown = "NOT ASSESSED" if rating == "LOW" else f"at least {rating}"
    return f"**Overall Risk: {shown}** ({escape_report_value(not_assessed)})"


def coverage_gap_lines(metadata: dict) -> list[str]:
    """Name the latest scan's recorded gaps near the top of the report."""
    gaps = []
    if metadata.get("import_status") != "complete":
        gaps.append(f"import status {metadata.get('import_status') or 'unknown'}")
    errors = metadata.get("collection_error_count")
    if errors:
        sources = metadata.get("collection_error_sources") or []
        named = ", ".join(str(source) for source in sources)
        gaps.append(f"{errors} collection error(s)" + (f" from {named}" if named else ""))
    skipped = metadata.get("tcc_grants_skipped")
    if skipped:
        gaps.append(f"{skipped} TCC grant(s) skipped")
    if not gaps:
        return []
    return [f"> **Coverage gaps:** {escape_report_value('; '.join(gaps))}.", ""]
