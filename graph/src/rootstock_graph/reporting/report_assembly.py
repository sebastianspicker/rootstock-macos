"""report_assembly.py - Report assembly, recommendations, and HTML conversion."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from .markdown_text import code_span, markdown_table
from .query_header import row_limit_note
from .query_runner import discover_queries
from .report_coverage import coverage_gap_lines, not_assessed_reason
from .report_vulnerability_intelligence import append_vulnerability_intelligence
from .report_recommendations import append_recommendations_section
from .report_formatters_host import host_evidence_summary_lines, host_inventory_metadata_rows
from .report_sections_host import append_host_evidence_sections
from .report_sections import (
    append_extended_query_sections,
    append_threat_landscape,
    append_tier_classification_section,
    no_rows_text,
    append_vulnerability_mapping,
    collect_active_categories,
)
from .report_diagrams import mermaid_attack_paths_block, mermaid_tcc_pie
from .report_formatters import (
    escape_report_value,
    escape_table_cell,
    format_generic_table,
    format_injectable_fda_table,
    format_electron_table,
    format_apple_event_table,
    format_tcc_overview_table,
    format_private_entitlement_table,
    format_executive_summary,
    HostPosture,
)

__all__ = ["assemble_report"]


@dataclass
class ReportRows:
    """Normalized query subsets shared by report sections and recommendations."""

    injectable: list[dict]
    path: list[dict]
    electron: list[dict]
    private_entitlement: list[dict]
    apple_event: list[dict]
    tcc_overview: list[dict]
    tier_counts: dict[str, int]
    icloud: tuple[list[dict], list[dict], list[dict]]
    certificate: tuple[list[dict], list[dict], list[dict]]
    risk_distribution: list[dict]
    posture: list[dict]
    recommendations: list[dict]


# ── Themed Section Builders ──────────────────────────────────────────────────


# ── Report Assembly ───────────────────────────────────────────────────────────


def _get_query_rows(
    query_results: dict[str, list[dict] | str],
    filename: str,
) -> list[dict]:
    result = query_results.get(filename, [])
    return result if isinstance(result, list) else []


def _metadata_bool(value, true_label="Yes", false_label="No") -> str:
    if value is True:
        return true_label
    if value is False:
        return false_label
    return "unknown"


def _build_tier_counts(tier_rows: list[dict]) -> dict[str, int]:
    tier_counts: dict[str, int] = {}
    for row in tier_rows:
        raw_tier = row.get("tier")
        tier_label = f"Tier {raw_tier}" if raw_tier is not None else "Unclassified"
        tier_counts[tier_label] = tier_counts.get(tier_label, 0) + 1
    return tier_counts


def _build_top_attack_paths(
    injectable_rows: list[dict],
    electron_rows: list[dict],
) -> list[str]:
    top_paths: list[str] = []
    for row in injectable_rows[:2]:
        app = escape_report_value(row.get("app_name", "?"))
        methods = code_span(row.get("injection_methods", []))
        top_paths.append(f"{app} has Full Disk Access and is injectable via {methods}.")
    for row in electron_rows[:1]:
        app = escape_report_value(row.get("app_name", "?"))
        perms = escape_report_value(row.get("inherited_permissions", []))
        top_paths.append(
            f"{app} (Electron) inherits TCC permissions ({perms}) via ELECTRON_RUN_AS_NODE abuse."
        )
    return top_paths


def _append_scan_metadata(sections: list[str], metadata: dict, now: str) -> None:
    rows = _scan_metadata_rows(metadata, now)
    escaped_rows = [[escape_table_cell(cell) for cell in row] for row in rows]
    sections.extend(
        [
            "## Scan Metadata",
            markdown_table(["Field", "Value"], escaped_rows),
            "",
        ]
    )


def _scan_metadata_rows(metadata: dict, now: str) -> list[list[str]]:
    return [
        *_base_scan_metadata_rows(metadata, now),
        *_count_scan_metadata_rows(metadata),
        *host_inventory_metadata_rows(metadata),
        *_icloud_metadata_rows(metadata),
    ]


def _base_scan_metadata_rows(metadata: dict, now: str) -> list[list[str]]:
    return [
        ["Hostname", metadata.get("hostname") or "unknown"],
        ["macOS Version", metadata.get("macos_version") or "unknown"],
        ["Scan Timestamp", metadata.get("timestamp") or now],
        ["Scan ID", metadata.get("scan_id") or "unknown"],
        ["Collector Version", metadata.get("collector_version") or "unknown"],
        ["Elevation", _metadata_bool(metadata.get("is_root"), "root", "user")],
        ["Full Disk Access (collector)", _metadata_bool(metadata.get("has_fda"))],
    ]


def _count_scan_metadata_rows(metadata: dict) -> list[list[str]]:
    return [
        ["Total Apps Scanned", _metadata_count(metadata, "app_count", "unknown")],
        ["TCC Grants Found", _metadata_count(metadata, "tcc_grant_count", "unknown")],
        [
            "Entitlements Extracted",
            _metadata_count(metadata, "entitlement_count", "unknown"),
        ],
        [
            "Bluetooth Devices",
            _metadata_count(metadata, "bluetooth_device_count", " - "),
        ],
        ["File ACLs Audited", _metadata_count(metadata, "file_acl_count", " - ")],
        ["Login Sessions", _metadata_count(metadata, "login_session_count", " - ")],
    ]


def _metadata_count(metadata: dict, key: str, fallback: str) -> str:
    return str(metadata[key]) if key in metadata else fallback


def _icloud_metadata_rows(metadata: dict) -> list[list[str]]:
    icloud_signed = metadata.get("icloud_signed_in")
    if icloud_signed is False:
        return [
            ["iCloud Signed In", "No"],
            ["iCloud Drive", "No"],
            ["iCloud Keychain", "No"],
        ]
    return [
        ["iCloud Signed In", _metadata_bool(icloud_signed)],
        ["iCloud Drive", _metadata_bool(metadata.get("icloud_drive_enabled"))],
        ["iCloud Keychain", _metadata_bool(metadata.get("icloud_keychain_enabled"))],
    ]


def _risk_level_counts(rows: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        level = str(row.get("risk_level") or "").lower()
        if level:
            counts[level] = counts.get(level, 0) + int(row.get("app_count") or 0)
    return counts


def _host_posture(row: dict) -> HostPosture:
    findings = row.get("posture_findings")
    unknown = row.get("posture_unknown")
    return (
        str(row.get("hostname") or "unknown"),
        str(row.get("posture_level") or "unknown").lower(),
        [str(item) for item in findings] if isinstance(findings, list) else [],
        [str(item) for item in unknown] if isinstance(unknown, list) else [],
        str(row.get("posture_possible_level") or "").lower(),
    )


def _distinct_app_count(groups: tuple[list[dict], ...]) -> int:
    """Apps across query results, counted once per host that names them."""
    hosts: dict[str, set[str]] = {}
    for row in (row for group in groups for row in group):
        key = str(row.get("bundle_id") or row.get("app") or row.get("app_name"))
        seen = hosts.setdefault(key, set())
        if row.get("hostname"):
            seen.add(str(row["hostname"]))
    return sum(max(1, len(seen)) for seen in hosts.values())


def _top_recommendation_titles(rows: list[dict], limit: int = 5) -> list[str]:
    titles: list[str] = []
    for row in rows:
        title = row.get("title") or row.get("recommendation_key")
        if title:
            count = int(row.get("affected_count") or 0)
            scope = "host" if row.get("scope") == "host" else f"{count} app(s)"
            titles.append(f"{escape_report_value(title)} ({row.get('priority', '?')}, {scope})")
        if len(titles) >= limit:
            break
    return titles


def _append_executive_summary(
    sections: list[str],
    rows: ReportRows,
    metadata: dict,
) -> None:
    postures = [_host_posture(row) for row in rows.posture]
    levels = _risk_level_counts(rows.risk_distribution)
    sections.append("## Executive Summary")
    sections.append(
        format_executive_summary(
            len(rows.injectable) + len(rows.path),
            len(rows.electron) + len(rows.apple_event),
            _build_top_attack_paths(rows.injectable, rows.electron),
            tier_counts=rows.tier_counts or None,
            icloud_exposure_count=_distinct_app_count(rows.icloud),
            certificate_risk_count=_distinct_app_count(rows.certificate),
            risk_levels=levels,
            host_postures=postures,
            not_assessed=not_assessed_reason(metadata, sum(levels.values()), postures),
            top_recommendations=_top_recommendation_titles(rows.recommendations),
        )
    )
    sections.append("")


def _append_core_finding_sections(
    sections: list[str],
    rows: ReportRows,
) -> None:
    _append_critical_finding_section(sections, rows.injectable, rows.path)
    _append_high_finding_sections(sections, rows.electron, rows.apple_event)
    _append_informational_finding_sections(
        sections,
        rows.tcc_overview,
        rows.private_entitlement,
    )


def _append_critical_finding_section(
    sections: list[str],
    injectable_rows: list[dict],
    path_rows: list[dict],
) -> None:
    sections.append("## Critical Findings: Injectable Apps with Privileged TCC Grants")
    sections.append(
        "> Risk: An attacker who controls a dylib can inject it into these apps "
        "and inherit their Full Disk Access grant - enabling read/write of TCC.db, "
        "Mail, SSH keys, and all user files without prompting the user."
    )
    sections.append("")
    sections.append(format_injectable_fda_table(injectable_rows))
    sections.append("")

    if path_rows:
        sections.append("### Attack Path Diagrams (Shortest Paths to Full Disk Access)")
        sections.append(mermaid_attack_paths_block(path_rows, max_paths=3))
    elif injectable_rows:
        sections.append("### Attack Path Diagrams")
        synthetic = [
            {
                "node_names": [
                    "attacker_payload",
                    r.get("app_name", "?"),
                    "Full Disk Access",
                ],
                "rel_types": ["CAN_INJECT_INTO", "HAS_TCC_GRANT"],
                "path_length": 2,
            }
            for r in injectable_rows[:3]
        ]
        sections.append(mermaid_attack_paths_block(synthetic, max_paths=3))
    sections.append("")


def _append_high_finding_sections(
    sections: list[str],
    electron_rows: list[dict],
    apple_event_rows: list[dict],
) -> None:
    sections.append("## High Findings: Electron TCC Inheritance")
    sections.append(
        "> Risk: Electron apps can be abused via the `ELECTRON_RUN_AS_NODE` environment "
        "variable to spawn a Node.js interpreter that inherits the parent process's TCC "
        "permissions. An attacker with local code execution can exploit this silently."
    )
    sections.append("")
    sections.append(format_electron_table(electron_rows))
    sections.append("")

    sections.append("## High Findings: Apple Event TCC Cascade")
    sections.append(
        "> Risk: An app with Apple Event automation permission over a privileged app "
        "can invoke that app's capabilities transitively, gaining effective access to the "
        "target's TCC grants without holding those grants directly."
    )
    sections.append("")
    sections.append(format_apple_event_table(apple_event_rows))
    sections.append("")


def _append_informational_finding_sections(
    sections: list[str],
    tcc_overview_rows: list[dict],
    private_ent_rows: list[dict],
) -> None:
    sections.append("## Informational: TCC Grant Overview")
    sections.append(format_tcc_overview_table(tcc_overview_rows))
    sections.append("")
    if tcc_overview_rows:
        sections.append("### TCC Permission Distribution")
        sections.append(mermaid_tcc_pie(tcc_overview_rows))
        sections.append("")

    sections.append("## Informational: Private Entitlement Audit")
    sections.append(
        "> Private Apple entitlements (`com.apple.private.*`) grant capabilities not "
        "available to App Store apps. Third-party apps holding these are high-value "
        "targets: compromising them may yield elevated privileges."
    )
    sections.append("")
    sections.append(format_private_entitlement_table(private_ent_rows))
    sections.append("")


def _append_raw_query_appendix(
    sections: list[str],
    query_results: dict[str, list[dict] | str],
    queries: list[dict],
) -> None:
    sections.append("## Appendix: Raw Query Results")
    sections.append("Output of each query. A query with a row limit says when it was reached.")
    sections.append("")

    for q in queries:
        filename = q["filename"]
        result = query_results.get(filename)
        sections.append(f"### {filename}")
        if result is None:
            sections.append("_Not executed._")
        elif isinstance(result, str):
            sections.append(f"> Error: {result}")
        elif not result:
            sections.append(no_rows_text(q, "_No results._"))
        else:
            sections.append(format_generic_table(result))
            if note := row_limit_note(q, result):
                sections.append(f"\n> {note}")
        sections.append("")


def _collect_report_rows(query_results: dict[str, list[dict] | str]) -> ReportRows:
    """Collect known query results while treating missing or failed queries as empty."""
    return ReportRows(
        injectable=_get_query_rows(query_results, "01-injectable-fda-apps.cypher"),
        path=_get_query_rows(query_results, "02-shortest-path-to-fda.cypher"),
        electron=_get_query_rows(query_results, "03-electron-tcc-inheritance.cypher"),
        private_entitlement=_get_query_rows(query_results, "04-private-entitlement-audit.cypher"),
        apple_event=_get_query_rows(query_results, "05-appleevent-tcc-cascade.cypher"),
        tcc_overview=_get_query_rows(query_results, "07-tcc-grant-overview.cypher"),
        tier_counts=_build_tier_counts(
            _get_query_rows(query_results, "46-tier-classification.cypher")
        ),
        icloud=(
            _get_query_rows(query_results, "68-injectable-icloud-sync.cypher"),
            _get_query_rows(query_results, "69-cloudkit-container-injection.cypher"),
            _get_query_rows(query_results, "70-icloud-keychain-sync-exposure.cypher"),
        ),
        certificate=(
            _get_query_rows(query_results, "60-expired-cert-with-tcc.cypher"),
            _get_query_rows(query_results, "61-adhoc-signed-with-tcc.cypher"),
            _get_query_rows(query_results, "62-non-apple-ca-chain.cypher"),
        ),
        risk_distribution=_get_query_rows(query_results, "96-risk-score-distribution.cypher"),
        posture=_get_query_rows(query_results, "67-physical-security-overview.cypher"),
        recommendations=_get_query_rows(query_results, "100-top-recommendations.cypher"),
    )


def _append_report_body(
    sections: list[str],
    query_results: dict[str, list[dict] | str],
    queries: list[dict],
    rows: ReportRows,
) -> None:
    """Append sections in the stable public report order from normalized rows."""
    append_vulnerability_intelligence(sections)
    _append_core_finding_sections(sections, rows)
    append_extended_query_sections(sections, query_results, queries, rows.icloud[0])
    append_host_evidence_sections(sections, query_results, queries)
    append_tier_classification_section(sections, query_results, queries, rows.tier_counts)
    append_vulnerability_mapping(
        sections,
        collect_active_categories(
            query_results,
            rows.injectable,
            rows.electron,
            rows.apple_event,
            rows.icloud,
            rows.certificate,
        ),
    )
    append_threat_landscape(sections, query_results)
    append_recommendations_section(
        sections,
        query_results,
        rows,
    )
    _append_raw_query_appendix(sections, query_results, queries)


def assemble_report(
    query_results: dict[str, list[dict] | str],
    metadata: dict,
) -> str:
    """Assemble the full Markdown report from query results and metadata."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    queries = discover_queries()
    rows = _collect_report_rows(query_results)
    sections: list[str] = []

    sections.append("# Rootstock Security Assessment Report")
    sections.append(f"_Generated: {now}_")
    sections.append("")
    sections.extend(coverage_gap_lines(metadata))
    _append_scan_metadata(sections, metadata, now)
    _append_executive_summary(sections, rows, metadata)
    sections.extend(host_evidence_summary_lines(query_results, metadata))
    _append_report_body(sections, query_results, queries, rows)

    return "\n".join(sections)
