"""import_nodes_core.py - Core node imports (computer, applications, and their links)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from neo4j import Session

from ..host_identity import Host, host_of
from ..models import (
    ApplicationData,
    ComputerData,
)

__all__ = [
    "ComputerImportContext",
    "import_applications",
    "import_computer",
    "import_installed_on",
    "import_local_to",
    "import_signed_by_team",
]


@dataclass(frozen=True)
class ComputerImportContext:
    """Collector posture and import-quality fields attached to the host node."""

    gatekeeper_enabled: bool | None = None
    sip_enabled: bool | None = None
    filevault_enabled: bool | None = None
    lockdown_mode_enabled: bool | None = None
    bluetooth_enabled: bool | None = None
    bluetooth_discoverable: bool | None = None
    screen_lock_enabled: bool | None = None
    screen_lock_delay: int | None = None
    display_sleep_timeout: int | None = None
    thunderbolt_security_level: str | None = None
    secure_boot_level: str | None = None
    external_boot_allowed: bool | None = None
    icloud_signed_in: bool | None = None
    icloud_drive_enabled: bool | None = None
    icloud_keychain_enabled: bool | None = None
    collection_error_count: int = 0
    collection_error_sources: list[str] | None = None
    tcc_grants_linked: int = 0
    tcc_grants_skipped: int = 0
    import_status: str = "complete"


def computer_import_context(
    scan,
    grants_linked: int = 0,
    grants_skipped: int = 0,
    import_status: str = "complete",
) -> ComputerImportContext:
    """Build the shared host-posture context used by single and merged imports."""
    return ComputerImportContext(
        gatekeeper_enabled=scan.gatekeeper_enabled,
        sip_enabled=scan.sip_enabled,
        filevault_enabled=scan.filevault_enabled,
        lockdown_mode_enabled=scan.lockdown_mode_enabled,
        bluetooth_enabled=scan.bluetooth_enabled,
        bluetooth_discoverable=scan.bluetooth_discoverable,
        screen_lock_enabled=scan.screen_lock_enabled,
        screen_lock_delay=scan.screen_lock_delay,
        display_sleep_timeout=scan.display_sleep_timeout,
        thunderbolt_security_level=scan.thunderbolt_security_level,
        secure_boot_level=scan.secure_boot_level,
        external_boot_allowed=scan.external_boot_allowed,
        icloud_signed_in=scan.icloud_signed_in,
        icloud_drive_enabled=scan.icloud_drive_enabled,
        icloud_keychain_enabled=scan.icloud_keychain_enabled,
        collection_error_count=len(scan.problems),
        collection_error_sources=_error_source_summary(scan.problems),
        tcc_grants_linked=grants_linked,
        tcc_grants_skipped=grants_skipped,
        import_status=import_status,
    )


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _error_source_summary(errors) -> list[str]:
    """One entry per source, most frequent first: ``"Entitlements (2)"``."""
    counts: dict[str, int] = {}
    for error in errors or []:
        counts[error.source] = counts.get(error.source, 0) + 1
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [f"{source} ({count})" if count > 1 else source for source, count in ordered]


def import_computer(
    session: Session,
    computer: ComputerData,
    context: ComputerImportContext | None = None,
) -> int:
    """MERGE a Computer node representing the scanned host. Returns 1."""
    context = context or ComputerImportContext()
    params = _computer_import_params(computer, context)
    session.run(
        """
        MERGE (c:Computer {computer_key: $computer_key})
        SET c.macos_version = $macos_version,
            c.hostname = $hostname,
            c.host_key = $host_key,
            c.hardware_uuid = $hardware_uuid,
            c.scan_id = $scan_id,
            c.scanned_at = $scanned_at,
            c.collector_version = $collector_version,
            c.elevation_is_root = $elevation_is_root,
            c.elevation_has_fda = $elevation_has_fda,
            c.gatekeeper_enabled = $gatekeeper_enabled,
            c.sip_enabled = $sip_enabled,
            c.filevault_enabled = $filevault_enabled,
            c.lockdown_mode_enabled = $lockdown_mode_enabled,
            c.bluetooth_enabled = $bluetooth_enabled,
            c.bluetooth_discoverable = $bluetooth_discoverable,
            c.screen_lock_enabled = $screen_lock_enabled,
            c.screen_lock_delay = $screen_lock_delay,
            c.display_sleep_timeout = $display_sleep_timeout,
            c.thunderbolt_security_level = $thunderbolt_security_level,
            c.secure_boot_level = $secure_boot_level,
            c.external_boot_allowed = $external_boot_allowed,
            c.icloud_signed_in = $icloud_signed_in,
            c.icloud_drive_enabled = $icloud_drive_enabled,
            c.icloud_keychain_enabled = $icloud_keychain_enabled,
            c.collection_error_count = $collection_error_count,
            c.collection_error_sources = $collection_error_sources,
            c.tcc_grants_linked = $tcc_grants_linked,
            c.tcc_grants_skipped = $tcc_grants_skipped,
            c.import_status = $import_status,
            c.imported_at = $imported_at
        """,
        imported_at=_now_iso(),
        **params,
    )
    return 1


def _computer_import_params(
    computer: ComputerData,
    context: ComputerImportContext,
) -> dict[str, object]:
    params = _computer_identity_params(computer)
    params.update(_computer_context_params(context))
    return params


def _computer_identity_params(computer: ComputerData) -> dict[str, object]:
    return {
        "computer_key": f"{computer.scan_id}:{computer.hostname}",
        "host_key": host_of(computer).key,
        "hostname": computer.hostname,
        "hardware_uuid": computer.hardware_uuid,
        "macos_version": computer.macos_version,
        "scan_id": computer.scan_id,
        "scanned_at": computer.scanned_at,
        "collector_version": computer.collector_version,
        "elevation_is_root": computer.elevation_is_root,
        "elevation_has_fda": computer.elevation_has_fda,
    }


def _computer_context_params(context: ComputerImportContext) -> dict[str, object]:
    return {
        "gatekeeper_enabled": context.gatekeeper_enabled,
        "sip_enabled": context.sip_enabled,
        "filevault_enabled": context.filevault_enabled,
        "lockdown_mode_enabled": context.lockdown_mode_enabled,
        "bluetooth_enabled": context.bluetooth_enabled,
        "bluetooth_discoverable": context.bluetooth_discoverable,
        "screen_lock_enabled": context.screen_lock_enabled,
        "screen_lock_delay": context.screen_lock_delay,
        "display_sleep_timeout": context.display_sleep_timeout,
        "thunderbolt_security_level": context.thunderbolt_security_level,
        "secure_boot_level": context.secure_boot_level,
        "external_boot_allowed": context.external_boot_allowed,
        "icloud_signed_in": context.icloud_signed_in,
        "icloud_drive_enabled": context.icloud_drive_enabled,
        "icloud_keychain_enabled": context.icloud_keychain_enabled,
        "collection_error_count": context.collection_error_count,
        "collection_error_sources": context.collection_error_sources or [],
        "tcc_grants_linked": context.tcc_grants_linked,
        "tcc_grants_skipped": context.tcc_grants_skipped,
        "import_status": context.import_status,
    }


def import_installed_on(session: Session, hostname: str, scan_id: str) -> int:
    """Create INSTALLED_ON edges from this scan's Application nodes to the Computer node. Returns edge count."""
    result = session.run(
        """
        MATCH (a:Application), (c:Computer {computer_key: $computer_key})
        WHERE a.scan_id = $scan_id
        MERGE (a)-[r:INSTALLED_ON]->(c)
        RETURN count(r) AS n
        """,
        computer_key=f"{scan_id}:{hostname}",
        scan_id=scan_id,
    )
    return result.single()["n"]


def import_local_to(
    session: Session, host: Host, scan_id: str, user_names: tuple[str, ...] = ()
) -> int:
    """Create LOCAL_TO edges from Users linked to this scan's data to the Computer node.

    Discovers users via five sources:
    1. LaunchItem RUNS_AS chains (launch daemons/agents)
    2. LocalGroup memberships (MEMBER_OF edges)
    3. LoginSession HAS_SESSION edges
    4. Sudoers rules (SUDO_NOPASSWD edges)
    5. The accounts the scan lists (``user_names``)

    Returns edge count.
    """
    result = session.run(
        """
        MATCH (c:Computer {computer_key: $computer_key})
        WITH c
        // Source 1: users with sessions on this host
        OPTIONAL MATCH (u1:User {host_key: $host_key})-[:HAS_SESSION {scan_id: $scan_id}]->(:LoginSession)
        WITH c, collect(DISTINCT u1) AS session_users
        // Source 2: users running launch items belonging to this scan's apps
        OPTIONAL MATCH (:Application {scan_id: $scan_id})-[:PERSISTS_VIA]->(:LaunchItem)
                       -[:RUNS_AS {scan_id: $scan_id}]->(u2:User)
        WITH c, session_users, collect(DISTINCT u2) AS launch_users
        // Source 3: users in host-local groups discovered for this scan
        OPTIONAL MATCH (u3:User)-[m:MEMBER_OF]->(:LocalGroup)
        WHERE m.scan_id = $scan_id
        WITH c, session_users, launch_users, collect(DISTINCT u3) AS group_users
        OPTIONAL MATCH (u4:User)-[s:SUDO_NOPASSWD]->()
        WHERE s.scan_id = $scan_id
        WITH c, session_users, launch_users, group_users, collect(DISTINCT u4) AS sudo_users
        OPTIONAL MATCH (u5:User {host_key: $host_key})
        WHERE u5.name IN $user_names
        WITH c, session_users, launch_users, group_users, sudo_users,
             collect(DISTINCT u5) AS listed_users
        WITH c,
             session_users + launch_users + group_users + sudo_users + listed_users AS all_users
        UNWIND all_users AS u
        WITH DISTINCT c, u
        WHERE u IS NOT NULL
        MERGE (u)-[r:LOCAL_TO]->(c)
        RETURN count(r) AS n
        """,
        computer_key=f"{scan_id}:{host.name}",
        host_key=host.key,
        scan_id=scan_id,
        user_names=list(user_names),
    )
    return result.single()["n"]


def import_applications(session: Session, apps: list[ApplicationData], scan_id: str) -> int:
    """MERGE Application nodes. Returns the number of apps processed."""
    if not apps:
        return 0

    now = _now_iso()
    records = [_application_record(app, scan_id, now) for app in apps]
    _merge_application_records(session, records)
    return len(records)


def _merge_application_records(
    session: Session,
    records: list[dict[str, object]],
) -> None:
    session.run(
        """
        UNWIND $records AS r
        MERGE (a:Application {app_key: r.app_key})
        SET a.bundle_id        = r.bundle_id,
            a.name             = r.name,
            a.path             = r.path,
            a.version          = r.version,
            a.executable_path  = r.executable_path,
            a.executable_sha256 = r.executable_sha256,
            a.team_id          = r.team_id,
            a.hardened_runtime = r.hardened_runtime,
            a.library_validation = r.library_validation,
            a.is_electron      = r.is_electron,
            a.electron_run_as_node = r.electron_run_as_node,
            a.is_system        = r.is_system,
            a.signed           = r.signed,
            a.code_signing_analysis_error = r.code_signing_analysis_error,
            a.is_sip_protected = r.is_sip_protected,
            a.is_sandboxed     = r.is_sandboxed,
            a.sandbox_exceptions = r.sandbox_exceptions,
            a.entitlements_available = r.entitlements_available,
            a.entitlement_extraction_error = r.entitlement_extraction_error,
            a.is_notarized     = r.is_notarized,
            a.gatekeeper_assessment = r.gatekeeper_assessment,
            a.is_adhoc_signed  = r.is_adhoc_signed,
            a.signing_certificate_cn = r.signing_certificate_cn,
            a.signing_certificate_sha256 = r.signing_certificate_sha256,
            a.certificate_expires = r.certificate_expires,
            a.is_certificate_expired = r.is_certificate_expired,
            a.certificate_chain_length = r.certificate_chain_length,
            a.certificate_trust_valid = r.certificate_trust_valid,
            a.injection_methods = r.injection_methods,
            a.launch_constraint_category = r.launch_constraint_category,
            a.has_quarantine_flag = r.has_quarantine_flag,
            a.quarantine_agent = r.quarantine_agent,
            a.quarantine_timestamp = r.quarantine_timestamp,
            a.was_user_approved = r.was_user_approved,
            a.was_translocated = r.was_translocated,
            a.origin_host      = r.origin_host,
            a.scan_id          = r.scan_id,
            a.imported_at      = r.imported_at
        """,
        records=records,
    )


def _application_record(
    app: ApplicationData,
    scan_id: str,
    imported_at: str,
) -> dict[str, object]:
    return {
        "app_key": f"{scan_id}:{app.bundle_id}:{app.path}",
        "bundle_id": app.bundle_id,
        "name": app.name,
        "path": app.path,
        "version": app.version,
        "executable_path": app.executable_path,
        "executable_sha256": app.executable_sha256,
        "team_id": app.team_id,
        "hardened_runtime": app.hardened_runtime,
        "library_validation": app.library_validation,
        "is_electron": app.is_electron,
        "electron_run_as_node": app.electron_run_as_node,
        "is_system": app.is_system,
        "signed": app.signed,
        "code_signing_analysis_error": app.code_signing_analysis_error,
        "is_sip_protected": app.is_sip_protected,
        "is_sandboxed": app.is_sandboxed,
        "sandbox_exceptions": app.sandbox_exceptions,
        "entitlements_available": app.entitlements_available,
        "entitlement_extraction_error": app.entitlement_extraction_error,
        "is_notarized": app.is_notarized,
        "gatekeeper_assessment": app.gatekeeper_assessment,
        "is_adhoc_signed": app.is_adhoc_signed,
        "signing_certificate_cn": app.signing_certificate_cn,
        "signing_certificate_sha256": app.signing_certificate_sha256,
        "certificate_expires": app.certificate_expires,
        "is_certificate_expired": app.is_certificate_expired,
        "certificate_chain_length": app.certificate_chain_length,
        "certificate_trust_valid": app.certificate_trust_valid,
        "injection_methods": app.injection_methods,
        "launch_constraint_category": app.launch_constraint_category,
        **_application_quarantine_record(app),
        "scan_id": scan_id,
        "imported_at": imported_at,
    }


def _application_quarantine_record(app: ApplicationData) -> dict[str, object]:
    quarantine = app.quarantine_info
    if quarantine is None:
        return {
            "has_quarantine_flag": None,
            "quarantine_agent": None,
            "quarantine_timestamp": None,
            "was_user_approved": None,
            "was_translocated": None,
            "origin_host": None,
        }
    return {
        "has_quarantine_flag": quarantine.has_quarantine_flag,
        "quarantine_agent": quarantine.quarantine_agent,
        "quarantine_timestamp": quarantine.quarantine_timestamp,
        "was_user_approved": quarantine.was_user_approved,
        "was_translocated": quarantine.was_translocated,
        "origin_host": quarantine.origin_host,
    }


def import_signed_by_team(session: Session, scan_id: str) -> int:
    """
    Create SIGNED_BY_SAME_TEAM edges between Application pairs of one scan sharing a team_id.
    Groups by team_id first to avoid an O(N^2) cross-join across all applications.
    Edges go from lexicographically smaller bundle_id to larger to avoid duplicates.
    Returns number of relationships created or merged.
    """
    result = session.run(
        """
        MATCH (a:Application {scan_id: $scan_id})
        WHERE a.team_id IS NOT NULL
        WITH a.team_id AS tid, collect(a) AS apps
        WHERE size(apps) > 1
        UNWIND apps AS a
        UNWIND apps AS b
        WITH a, b WHERE a.bundle_id < b.bundle_id
        MERGE (a)-[r:SIGNED_BY_SAME_TEAM]->(b)
        SET r.team_id = a.team_id
        RETURN count(r) AS rels
        """,
        scan_id=scan_id,
    )
    return result.single()["rels"]
