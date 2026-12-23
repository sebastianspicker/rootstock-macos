"""scan_areas.py - The record collections of a scan: item identity and error sources."""

from __future__ import annotations

from ..models import CollectionErrorData, ScanResult

# Identity deliberately excludes mutable facts, scan IDs and collection timestamps.
COLLECTIONS = {
    "applications": ("bundle_id", "path"),
    "launch_items": ("type", "path", "label"),
    "running_processes": ("pid",),
    "network_listeners": ("protocol", "address", "port", "pid"),
    "browser_extensions": ("browser", "profile", "extension_id"),
    "certificate_trust_settings": ("domain", "sha256"),
    "installed_packages": ("package_id",),
    "tcc_grants": ("service", "client", "client_type", "scope"),
    "file_acls": ("path",),
    "xpc_services": ("path", "label"),
    "remote_access_services": ("service",),
    "firewall_status": (),
    "system_extensions": ("identifier", "team_id", "extension_type"),
    "authorization_plugins": ("path", "name"),
    "authorization_rights": ("name",),
    "sudoers_rules": ("user", "host", "command"),
    "mdm_profiles": ("identifier",),
    "local_groups": ("name", "gid"),
    "user_details": ("name", "is_ad_user"),
}
SOURCE_NAMES = {
    "applications": ("entitlement", "appdiscovery", "codesigning"),
    "launch_items": ("persistence", "launchd", "launchctl"),
    "running_processes": ("processsnapshot",),
    "network_listeners": ("networklisteners",),
    "browser_extensions": ("browserextensions",),
    "certificate_trust_settings": ("trustsettings",),
    "installed_packages": ("installedpackages",),
    "tcc_grants": ("tcc",),
    "file_acls": ("fileacl",),
    "xpc_services": ("xpc",),
    "remote_access_services": ("remoteaccess", "ssh"),
    "firewall_status": ("firewall",),
    "system_extensions": ("systemextensions",),
    "authorization_plugins": ("authorization",),
    "authorization_rights": ("authorization",),
    "sudoers_rules": ("sudoers",),
    "mdm_profiles": ("mdm",),
    "local_groups": ("localgroups", "groups"),
    # The collector reads user accounts together with the groups.
    "user_details": ("localgroups", "groups"),
    "host_posture": ("hostposture", "physicalsecurity"),
}


def collection_errors(scan: ScanResult, collection: str) -> list[CollectionErrorData]:
    """The scan errors whose source feeds this collection."""
    return [
        error
        for error in scan.problems
        if any(
            name in "".join(char for char in error.source.lower() if char.isalnum())
            for name in SOURCE_NAMES[collection]
        )
    ]
