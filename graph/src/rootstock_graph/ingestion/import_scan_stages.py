"""Later-stage import phases for a scan: security, enrichment, computer, device identity, host evidence."""

from __future__ import annotations

from ..host_identity import host_of
from ..models import ComputerData
from .host_facts import scan_firewall_enabled
from .import_nodes_core import computer_import_context, import_computer, import_installed_on
from .import_nodes_enrichment import (
    import_bluetooth_devices,
    import_file_acls,
    import_running_processes,
    import_user_details,
)
from .import_nodes_inventory import (
    import_browser_extensions,
    import_installed_packages,
    import_trusted_certificates,
)
from .import_nodes_network import (
    import_host_settings,
    import_network_listeners,
    import_processes,
)
from .import_nodes_sandbox import import_sandbox_profiles
from .import_nodes_security import (
    import_authorization_plugins,
    import_authorization_rights,
    import_firewall_status,
    import_local_groups,
    import_login_sessions,
    import_remote_access_services,
    import_system_extensions,
)
from .import_nodes_security_enterprise import import_ad_binding, import_kerberos_artifacts
from .import_nodes_services import import_launch_items
from .import_sudoers import import_sudoers_rules, scan_accounts


IMPORT_INCOMPLETE = "incomplete"


def _scan_computer(scan) -> ComputerData:
    return ComputerData(
        hostname=scan.hostname,
        hardware_uuid=scan.hardware_uuid,
        macos_version=scan.macos_version,
        scan_id=scan.scan_id,
        scanned_at=scan.timestamp,
        collector_version=scan.collector_version,
        elevation_is_root=scan.elevation.is_root,
        elevation_has_fda=scan.elevation.has_fda,
    )


def write_computer(session, scan, grants_linked: int = 0, grants_skipped: int = 0) -> None:
    """Write the scan's Computer node, marked incomplete.

    Call it before anything else: a later import finds this scan's nodes through it
    and can replace what an interrupted import left behind.
    """
    import_computer(
        session,
        _scan_computer(scan),
        computer_import_context(
            scan,
            grants_linked=grants_linked,
            grants_skipped=grants_skipped,
            import_status=IMPORT_INCOMPLETE,
        ),
    )


def mark_import_finished(session, scan, import_status: str) -> None:
    session.run(
        """
        MATCH (c:Computer {computer_key: $computer_key})
        SET c.import_status = $import_status
        """,
        computer_key=f"{scan.scan_id}:{scan.hostname}",
        import_status=import_status,
    )


def import_security_inventory(session, scan) -> None:
    """Import security and persistence records that depend on the core identities."""
    host = host_of(scan)
    n_groups, n_member = import_local_groups(session, scan.local_groups, scan.scan_id, host=host)
    print(f"  Local groups:  {n_groups} nodes, {n_member} MEMBER_OF edges")

    n_items, n_persists, n_runs, n_hijack = import_launch_items(
        session, scan.launch_items, scan.scan_id, host=host
    )
    print(
        f"  Launch items:  {n_items} nodes, {n_persists} PERSISTS_VIA, {n_runs} RUNS_AS, {n_hijack} CAN_HIJACK edges"
    )

    n_remote, n_access = import_remote_access_services(
        session, scan.remote_access_services, scan.scan_id, host=host
    )
    print(f"  Remote access: {n_remote} nodes, {n_access} ACCESSIBLE_BY edges")

    n_fw, n_fw_rules = import_firewall_status(
        session, scan.firewall_status, scan.scan_id, host=host
    )
    print(f"  Firewall:      {n_fw} nodes, {n_fw_rules} HAS_FIREWALL_RULE edges")

    n_sessions, n_has_session = import_login_sessions(
        session, scan.login_sessions, host, scan.scan_id
    )
    print(f"  Sessions:      {n_sessions} nodes, {n_has_session} HAS_SESSION edges")

    n_rights = import_authorization_rights(session, scan.authorization_rights, host=host)
    print(f"  Auth rights:   {n_rights}")
    n_plugins = import_authorization_plugins(session, scan.authorization_plugins, host=host)
    print(f"  Auth plugins:  {n_plugins}")
    n_extensions = import_system_extensions(
        session, scan.system_extensions, host=host, scan_id=scan.scan_id
    )
    print(f"  Sys extensions:{n_extensions}")

    n_sudoers, n_sudo_edges = import_sudoers_rules(
        session, scan.sudoers_rules, scan.scan_id, scan_accounts(scan), host=host
    )
    print(f"  Sudoers:       {n_sudoers} nodes, {n_sudo_edges} SUDO_NOPASSWD edges")


def import_enrichment_inventory(session, scan) -> None:
    n_running = import_running_processes(session, scan.running_processes, scan.scan_id)
    print(f"  Running procs: {n_running} apps flagged")

    host = host_of(scan)
    n_user_details = import_user_details(session, scan.user_details, host=host)
    print(f"  User details:  {n_user_details}")

    n_file_acls = import_file_acls(session, scan.file_acls, host, scan.scan_id)
    print(f"  File ACLs:     {n_file_acls}")


def import_computer_inventory(session, scan, grants_linked: int, grants_skipped: int) -> None:
    write_computer(session, scan, grants_linked, grants_skipped)
    n_installed = import_installed_on(session, scan.hostname, scan.scan_id)
    print(f"  Computer:      1 node, {n_installed} INSTALLED_ON edges")


def import_device_identity_inventory(session, scan) -> None:
    n_bt, n_paired = import_bluetooth_devices(
        session, scan.bluetooth_devices, scan.hostname, scan.scan_id
    )
    print(f"  BT devices:    {n_bt} nodes, {n_paired} PAIRED_WITH edges")

    host = host_of(scan)
    n_adgroups, n_mapped = import_ad_binding(session, scan.ad_binding, host, scan.scan_id)
    print(f"  AD binding:    {n_adgroups} ADGroup nodes, {n_mapped} MAPPED_TO edges")

    n_ka, n_found, n_cache, n_kt = import_kerberos_artifacts(
        session, scan.kerberos_artifacts, host, scan.scan_id
    )
    print(
        f"  Kerberos:      {n_ka} artifacts, {n_found} FOUND_ON, {n_cache} HAS_KERBEROS_CACHE, {n_kt} HAS_KEYTAB edges"
    )

    n_sandbox, n_sandbox_edges = import_sandbox_profiles(
        session, scan.sandbox_profiles, scan.scan_id
    )
    print(f"  Sandbox:       {n_sandbox} profiles, {n_sandbox_edges} HAS_SANDBOX_PROFILE edges")


def import_host_evidence(session, scan) -> dict[str, tuple[int, ...]]:
    """Import per-scan host evidence attached to the Computer node (run after import_computer)."""
    host, scan_id = scan.hostname, scan.scan_id
    return {
        "settings": (import_host_settings(session, scan),),
        "processes": import_processes(session, scan.running_processes, host, scan_id),
        "listeners": import_network_listeners(
            session, scan.network_listeners, host, scan_id, scan_firewall_enabled(scan)
        ),
        "certificates": import_trusted_certificates(
            session, scan.certificate_trust_settings, host, scan_id
        ),
        "extensions": import_browser_extensions(session, scan.browser_extensions, host, scan_id),
        "packages": import_installed_packages(
            session, scan.installed_packages, scan.applications, host, scan_id
        ),
    }


def import_host_evidence_inventory(session, scan) -> None:
    counts = import_host_evidence(session, scan)
    print(f"  Host settings: {counts['settings'][0]} Computer node updated")
    n_proc, n_inst, n_parent, n_runs = counts["processes"]
    print(
        f"  Processes:     {n_proc} nodes, {n_inst} INSTANCE_OF, {n_parent} PARENT_OF, {n_runs} RUNS_ON edges"
    )
    n_listen, n_listens_on, n_exposed = counts["listeners"]
    print(
        f"  Listeners:     {n_listen} nodes, {n_listens_on} LISTENS_ON, {n_exposed} EXPOSED_ON edges"
    )
    n_cert, n_trusts, n_same = counts["certificates"]
    print(
        f"  Trusted certs: {n_cert} nodes, {n_trusts} TRUSTS_CERTIFICATE, {n_same} SAME_CERTIFICATE edges"
    )
    n_ext, n_has_ext, n_ext_on = counts["extensions"]
    print(
        f"  Browser exts:  {n_ext} nodes, {n_has_ext} HAS_EXTENSION, {n_ext_on} INSTALLED_ON edges"
    )
    n_pkg, n_pkg_on, n_by = counts["packages"]
    print(f"  Packages:      {n_pkg} nodes, {n_pkg_on} INSTALLED_ON, {n_by} INSTALLED_BY edges")
