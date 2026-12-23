"""host_facts.py - Per-scan host facts written onto the scan's Computer node.

FirewallPolicy, RemoteAccessService, SudoersRule and CriticalFile nodes are shared
across scans, so host rules read these Computer properties instead of the nodes.
"""

from __future__ import annotations

from .import_nodes_enrichment import mode_digit_allows_write
from .import_sudoers import runs_as_root

PRIVILEGED_FILE_CATEGORIES = (
    "tcc_database",
    "sudoers",
    "launch_daemon_dir",
    "authorization_db",
    "ssh_config",
)


def scan_firewall_enabled(scan) -> bool | None:
    """The application firewall state recorded by this scan (None when not collected)."""
    states = [status.enabled for status in scan.firewall_status]
    return states[0] if states else None


def _service_enabled(scan, name: str) -> bool | None:
    states = [s.enabled for s in scan.remote_access_services if s.service == name]
    return states[0] if states else None


def _unread(scan, name: str) -> bool:
    """Whether the scan reports a problem with this file or setting."""
    return any(name in error.message for error in scan.problems)


def _unread_settings(scan) -> dict[str, object]:
    """Settings whose value in the scan looks the same as "not set" when they were not read."""
    facts: dict[str, object] = {}
    if scan.host_security_settings is None or _unread(scan, "com.apple.loginwindow.plist"):
        facts["login_settings_unread"] = True
    if _unread(scan, "askForPasswordDelay"):
        facts["screen_lock_delay_unread"] = True
    if _unread(scan, "/SystemConfiguration/preferences.plist"):
        facts.update(proxy_count=None, proxy_settings=None)
    if _unread(scan, "/etc/hosts"):
        facts.update(hosts_entry_count=None, hosts_entries=None)
    return facts


def host_fact_properties(scan) -> dict[str, object]:
    """Firewall, remote access, sudo and file-permission facts of this scan."""
    nopasswd = {
        (r.user, r.host, r.command) for r in scan.sudoers_rules if r.nopasswd and runs_as_root(r)
    }
    privileged = {
        f.path
        for f in scan.file_acls
        if f.is_writable_by_non_root and f.category in PRIVILEGED_FILE_CATEGORIES
    }
    shell_hooks = {
        f.path
        for f in scan.file_acls
        if f.category == "shell_hook"
        and (mode_digit_allows_write(f.mode, 1) or mode_digit_allows_write(f.mode, 2))
    }
    # The sudoers source reports an error for every file it could not read.
    sudoers_incomplete = any(error.source.lower() == "sudoers" for error in scan.problems)
    return {
        "firewall_enabled": scan_firewall_enabled(scan),
        "ssh_enabled": _service_enabled(scan, "ssh"),
        "screen_sharing_enabled": _service_enabled(scan, "screen_sharing"),
        "nopasswd_rule_count": None if sudoers_incomplete and not nopasswd else len(nopasswd),
        **({"sudoers_incomplete": True} if sudoers_incomplete else {}),
        **_unread_settings(scan),
        "writable_privileged_file_count": len(privileged),
        "writable_shell_hook_count": len(shell_hooks),
    }
