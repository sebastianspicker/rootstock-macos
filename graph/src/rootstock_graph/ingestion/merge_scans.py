#!/usr/bin/env python3
"""
rootstock-graph-merge-scans - Import multiple Rootstock scan JSONs with hostname namespacing.

Enables multi-host correlation by importing scans from different macOS hosts
into the same Neo4j graph. Each scan creates a Computer node and all
Application/User nodes get linked via INSTALLED_ON/LOCAL_TO edges.

Usage:
    rootstock-graph-merge-scans --input scan1.json scan2.json [--neo4j bolt://localhost:7687]
        [--replace-host]  # delete earlier scans of each Mac (hostname + hardware UUID) first

Exit code 0 on success, 1 on failure.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from . import import_nodes_certificates
from . import import_nodes_core
from . import import_nodes_enrichment
from . import import_nodes_permissions
from . import import_nodes_sandbox
from . import import_nodes_security
from . import import_nodes_security_enterprise
from . import import_sudoers
from . import import_nodes_keychain
from . import import_nodes_services
from . import import_scan_stages
from ..constants import terminal_safe
from ..host_identity import host_of, refuse_legacy_graph
from ..neo4j import add_neo4j_args, connect_from_args
from ..models import ScanResult

from .bloodhound_import import import_same_identity_edges
from .import_scan import classify_import_status
from .replace_host import add_replace_host_arg, replace_host_requested, replace_host_scans
from .scan_loader import load_scan


def _report_scan_errors(scan: ScanResult) -> None:
    for err in scan.problems:
        print(
            terminal_safe(f"  [{scan.hostname}] WARNING: {err.source}: {err.message}"),
            file=sys.stderr,
        )


def _import_scan_entities(session, scan: ScanResult) -> tuple[int, int, int]:
    """Import core, security and enrichment records (the Computer node exists already)."""
    n_apps = import_nodes_core.import_applications(session, scan.applications, scan.scan_id)
    grants_linked, grants_skipped = import_nodes_permissions.import_tcc_grants(
        session, scan.tcc_grants, scan.scan_id
    )
    import_nodes_permissions.import_entitlements(session, scan.applications, scan.scan_id)
    import_nodes_core.import_signed_by_team(session, scan.scan_id)
    import_nodes_certificates.import_certificate_authorities(
        session, scan.applications, scan.scan_id
    )
    _import_host_local(session, scan)
    return n_apps, grants_linked, grants_skipped


def _import_host_local(session, scan: ScanResult) -> None:
    """Import what exists once per Mac, keyed by this scan's Mac."""
    host, scan_id = host_of(scan), scan.scan_id
    import_nodes_services.import_xpc_services(session, scan.xpc_services, scan_id, host=host)
    import_nodes_keychain.import_keychain_items(session, scan.keychain_acls, scan_id, host=host)
    import_nodes_services.import_mdm_profiles(session, scan.mdm_profiles, scan_id)
    # Local groups first: launch-item hijack edges depend on admin membership.
    import_nodes_security.import_local_groups(session, scan.local_groups, scan_id, host=host)
    import_nodes_services.import_launch_items(session, scan.launch_items, scan_id, host=host)
    import_nodes_security.import_remote_access_services(
        session, scan.remote_access_services, scan_id, host=host
    )
    import_nodes_security.import_firewall_status(session, scan.firewall_status, scan_id, host=host)
    import_nodes_security.import_login_sessions(session, scan.login_sessions, host, scan_id)
    import_nodes_security.import_authorization_rights(session, scan.authorization_rights, host=host)
    import_nodes_security.import_authorization_plugins(
        session, scan.authorization_plugins, host=host
    )
    import_nodes_security.import_system_extensions(
        session, scan.system_extensions, host=host, scan_id=scan_id
    )
    import_sudoers.import_sudoers_rules(
        session, scan.sudoers_rules, scan_id, import_sudoers.scan_accounts(scan), host=host
    )
    import_nodes_enrichment.import_running_processes(session, scan.running_processes, scan_id)
    import_nodes_enrichment.import_user_details(session, scan.user_details, host=host)
    import_nodes_enrichment.import_file_acls(session, scan.file_acls, host, scan_id)


def _import_device_identity(session, scan: ScanResult) -> None:
    """Import records attached to the Computer node (must run after import_computer)."""
    import_nodes_security_enterprise.import_ad_binding(
        session, scan.ad_binding, host_of(scan), scan.scan_id
    )
    import_nodes_security_enterprise.import_kerberos_artifacts(
        session, scan.kerberos_artifacts, host_of(scan), scan.scan_id
    )
    import_nodes_sandbox.import_sandbox_profiles(session, scan.sandbox_profiles, scan.scan_id)
    import_nodes_enrichment.import_bluetooth_devices(
        session, scan.bluetooth_devices, scan.hostname, scan.scan_id
    )


def import_scan(session, scan: ScanResult, replace_host: bool = True) -> None:
    """Import a single scan with all its data."""
    hostname = scan.hostname

    _report_scan_errors(scan)

    import_scan_stages.write_computer(session, scan)
    n_apps, grants_linked, grants_skipped = _import_scan_entities(session, scan)
    import_status = classify_import_status(len(scan.problems), grants_skipped)
    import_scan_stages.write_computer(session, scan, grants_linked, grants_skipped)
    _import_device_identity(session, scan)
    import_scan_stages.import_host_evidence(session, scan)
    n_installed = import_nodes_core.import_installed_on(session, hostname, scan.scan_id)
    n_local_to = import_nodes_core.import_local_to(
        session, host_of(scan), scan.scan_id, tuple(u.name for u in scan.user_details)
    )
    # AD users imported earlier get their links to the accounts of this scan.
    import_same_identity_edges(session)
    # Earlier scans go only now that this one is in the graph.
    if replace_host:
        n_removed = replace_host_scans(session, hostname, scan.scan_id, scan.hardware_uuid)
        print(terminal_safe(f"  [{hostname}] replaced earlier scans: {n_removed} nodes removed"))
    import_scan_stages.mark_import_finished(session, scan, import_status)

    print(
        f"  [{hostname}] {n_apps} apps, {grants_linked} grants, "
        f"{n_installed} INSTALLED_ON, {n_local_to} LOCAL_TO"
    )


def main() -> int:
    args = _parse_args()
    input_paths = _input_paths_from_args(args)
    if input_paths is None:
        return 1

    hostnames = _input_scan_hostnames(input_paths)
    if hostnames is None:
        return 1

    if not _validate_unique_hostnames(hostnames):
        return 1

    driver = connect_from_args(args)
    if refuse_legacy_graph(driver):
        driver.close()
        return 1
    if not _import_scans(driver, input_paths, replace_host=replace_host_requested(args)):
        return 1
    print(f"\nMerged {len(input_paths)} scans from hosts: {terminal_safe(', '.join(hostnames))}")
    return 0


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Import multiple Rootstock scans for multi-host correlation"
    )
    parser.add_argument("--input", nargs="+", required=False, default=[], help="Scan JSON file(s)")
    parser.add_argument("--input-dir", help="Directory of scan JSON files to import")
    add_neo4j_args(parser)
    add_replace_host_arg(parser)
    return parser.parse_args()


def _input_paths_from_args(args: argparse.Namespace) -> list[str] | None:
    input_paths = list(args.input)
    if args.input_dir:
        dir_path = Path(args.input_dir)
        if not dir_path.is_dir():
            print(f"ERROR: Not a directory: {dir_path}", file=sys.stderr)
            return None
        input_paths.extend(str(p) for p in sorted(dir_path.glob("*.json")))

    if not input_paths:
        print("ERROR: No input files. Use --input or --input-dir.", file=sys.stderr)
        return None
    return input_paths


def _input_scan_hostnames(input_paths: list[str]) -> list[str] | None:
    """Validate every scan before any import; keep only hostnames so memory stays per-scan."""
    hostnames = []
    for path_str in input_paths:
        path = Path(path_str)
        if not path.exists():
            print(f"ERROR: File not found: {path}", file=sys.stderr)
            return None
        scan = load_scan(path)
        if scan is None:
            return None
        hostnames.append(scan.hostname)
    return hostnames


def _validate_unique_hostnames(hostnames: list[str]) -> bool:
    if len(set(hostnames)) != len(hostnames):
        dupes = [h for h, c in Counter(hostnames).items() if c > 1]
        print(
            f"ERROR: Duplicate hostnames detected: {dupes}. "
            f"Each scan must have a unique hostname to prevent data overwrite. "
            f"Use different hostnames or import one scan at a time.",
            file=sys.stderr,
        )
        return False
    return True


def _import_scans(driver, input_paths: list[str], replace_host: bool = True) -> bool:
    """Load and import one scan at a time. Returns False if a file stopped validating."""
    print(f"Importing {len(input_paths)} scan(s)...")

    try:
        with driver.session() as session:
            for path_str in input_paths:
                scan = load_scan(Path(path_str))
                if scan is None:
                    return False
                import_scan(session, scan, replace_host=replace_host)
    finally:
        driver.close()
    return True


if __name__ == "__main__":
    sys.exit(main())
