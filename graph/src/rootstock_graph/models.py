"""
models.py - Pydantic v2 models mirroring the Rootstock collector JSON schema.

These models validate scan output early and provide typed access throughout
the importer pipeline. They intentionally mirror
`contracts/collector-scan/legacy-unversioned.schema.json`.
"""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .models_inventory import (
    BrowserExtensionData,
    HostSecuritySettingsData,
    InstalledPackageData,
    NetworkConfigurationData,
    NetworkListenerData,
    TrustedCertificateData,
)


class ElevationInfo(BaseModel):
    is_root: bool
    has_fda: bool


class EntitlementData(BaseModel):
    name: str = Field(min_length=1)
    is_private: bool
    category: Literal[
        "tcc",
        "injection",
        "privilege",
        "sandbox",
        "keychain",
        "network",
        "icloud",
        "other",
    ]
    is_security_critical: bool


InjectionMethod = Literal[
    "dyld_insert",
    "dyld_insert_via_entitlement",
    "missing_library_validation",
    "electron_env_var",
]

PostureFlag = bool | None
PostureDelay = int | None
PostureLevel = str | None


class CertificateDetailData(BaseModel):
    common_name: str | None = None
    organization: str | None = None
    sha256: str = Field(min_length=1)
    valid_from: str | None = None
    valid_to: str | None = None
    is_root: bool = False


class SandboxProfileData(BaseModel):
    bundle_id: str = Field(min_length=1)
    profile_source: str = Field(min_length=1)
    file_read_rules: list[str] = Field(default_factory=list)
    file_write_rules: list[str] = Field(default_factory=list)
    mach_lookup_rules: list[str] = Field(default_factory=list)
    network_rules: list[str] = Field(default_factory=list)
    iokit_rules: list[str] = Field(default_factory=list)
    exception_count: int = 0
    has_unconstrained_network: bool = False
    has_unconstrained_file_read: bool = False


class QuarantineInfoData(BaseModel):
    has_quarantine_flag: bool
    quarantine_agent: str | None = None
    quarantine_timestamp: str | None = None
    was_user_approved: bool = False
    was_translocated: bool = False
    origin_host: str | None = None


class ApplicationData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    bundle_id: str = Field(min_length=1)
    path: str = Field(min_length=1)
    version: str | None = None
    executable_path: str | None = None
    executable_sha256: str | None = None
    team_id: str | None = None
    hardened_runtime: bool | None = None
    library_validation: bool | None = None
    is_electron: bool
    electron_run_as_node: bool | None = None
    is_system: bool
    signed: bool | None = None
    code_signing_analysis_error: bool = False
    is_sip_protected: bool = False
    is_sandboxed: bool = False
    sandbox_exceptions: list[str] = Field(default_factory=list)
    entitlements_available: bool = True
    entitlement_extraction_error: str | None = None
    is_notarized: bool | None = None
    gatekeeper_assessment: str | None = None
    is_adhoc_signed: bool = False
    signing_certificate_cn: str | None = None
    signing_certificate_sha256: str | None = None
    certificate_expires: str | None = None
    is_certificate_expired: bool = False
    certificate_chain_length: int | None = None
    certificate_trust_valid: bool | None = None
    certificate_chain: list[CertificateDetailData] = Field(default_factory=list)
    entitlements: list[EntitlementData] = Field(default_factory=list)
    injection_methods: list[InjectionMethod] = Field(default_factory=list)
    launch_constraint_category: str | None = None
    sandbox_profile: SandboxProfileData | None = None
    quarantine_info: QuarantineInfoData | None = None


class TCCGrantData(BaseModel):
    service: str = Field(min_length=1)
    display_name: str = Field(min_length=1)
    client: str = Field(min_length=1)
    client_type: int
    auth_value: int
    auth_reason: int
    scope: Literal["user", "system"]
    last_modified: int  # Intentionally stored as integer (Unix timestamp format from TCC.db)

    @property
    def allowed(self) -> bool:
        """auth_value 2 = allowed, 3 = limited (also allowed)."""
        return self.auth_value in (2, 3)

    @property
    def auth_reason_label(self) -> str:
        # Apple does not document these codes; the names come from public research.
        labels = {
            1: "error",
            2: "user_consent",
            3: "user_set",
            4: "system_set",
            5: "service_policy",
            6: "mdm",
            11: "entitled",
        }
        return labels.get(self.auth_reason, f"unknown_{self.auth_reason}")


class TCCPolicyData(BaseModel):
    service: str = Field(min_length=1)
    client_bundle_id: str = Field(min_length=1)
    allowed: bool


class MDMProfileData(BaseModel):
    identifier: str = Field(min_length=1)
    display_name: str = Field(min_length=1)
    organization: str | None = None
    install_date: str | None = None
    tcc_policies: list[TCCPolicyData] = Field(default_factory=list)


KeychainSensitivity = Literal["critical", "high", "medium", "low"]


class KeychainItemData(BaseModel):
    label: str = Field(min_length=1)
    kind: Literal["generic_password", "internet_password", "certificate", "key"]
    service: str | None = None
    access_group: str | None = None
    trusted_apps: list[str] = Field(default_factory=list)
    sensitivity: KeychainSensitivity | None = None


LaunchTrigger = Literal[
    "start_interval",
    "start_calendar_interval",
    "watch_paths",
    "queue_directories",
    "sockets",
    "mach_services",
    "launch_events",
    "inetd_compatibility",
]


class LaunchItemData(BaseModel):
    label: str = Field(min_length=1)
    path: str = Field(min_length=1)
    type: Literal["daemon", "agent", "login_item", "cron", "login_hook"]
    program: str | None = None
    run_at_load: bool = False
    user: str | None = None
    plist_owner: str | None = None
    program_owner: str | None = None
    plist_writable_by_non_root: bool = False
    program_writable_by_non_root: bool = False
    program_team_id: str | None = None
    program_signing_id: str | None = None
    program_arguments: list[str] = Field(default_factory=list)
    environment_variable_names: list[str] = Field(default_factory=list)
    dyld_environment: dict[str, str] = Field(default_factory=dict)
    triggers: list[LaunchTrigger] = Field(default_factory=list)
    interval_seconds: int | None = None
    session_type: str | None = None
    disabled: bool = False
    loaded: bool | None = None
    program_exists: bool | None = None
    program_sha256: str | None = None
    plist_modified: str | None = None
    bundle_path: str | None = None


class XPCServiceData(BaseModel):
    label: str = Field(min_length=1)
    path: str = Field(min_length=1)
    program: str | None = None
    type: Literal["daemon", "agent"]
    user: str | None = None
    run_at_load: bool = False
    keep_alive: bool = False
    mach_services: list[str] = Field(default_factory=list)
    entitlements: list[str] = Field(default_factory=list)
    has_client_verification: bool = False


class LocalGroupData(BaseModel):
    name: str = Field(min_length=1)
    gid: int
    members: list[str] = Field(default_factory=list)


class RemoteAccessServiceData(BaseModel):
    service: Literal["ssh", "screen_sharing"]
    enabled: bool | None = None
    port: int | None = None
    config: dict[str, str] = Field(default_factory=dict)


class FirewallAppRuleData(BaseModel):
    bundle_id: str = Field(min_length=1)
    allow_incoming: bool | None = None


class FirewallStatusData(BaseModel):
    enabled: bool | None = None
    stealth_mode: bool | None = None
    allow_signed: bool | None = None
    allow_built_in: bool | None = None
    app_rules: list[FirewallAppRuleData] = Field(default_factory=list)


class LoginSessionData(BaseModel):
    username: str = Field(min_length=1)
    terminal: str = Field(min_length=1)
    login_time: str = Field(min_length=1)
    session_type: Literal["console", "ssh", "screen_sharing", "tmux"]


class AuthorizationRightData(BaseModel):
    name: str = Field(min_length=1)
    rule: str | None = None
    allow_root: bool = False
    require_authentication: bool = True


class AuthorizationPluginData(BaseModel):
    name: str = Field(min_length=1)
    path: str = Field(min_length=1)
    team_id: str | None = None


class SystemExtensionData(BaseModel):
    identifier: str = Field(min_length=1)
    team_id: str | None = None
    extension_type: Literal["network", "endpoint_security", "driver", "kernel_extension"]
    enabled: bool
    subscribed_events: list[str] = Field(default_factory=list)


class SudoersRuleData(BaseModel):
    user: str = Field(min_length=1)
    host: str = "ALL"
    command: str = Field(min_length=1)
    nopasswd: bool
    # Users the command may run as, in sudo's order; None in scans that did not record it.
    run_as: list[str] | None = None


class RunningProcessData(BaseModel):
    pid: int
    user: str = Field(min_length=1)
    command: str = Field(min_length=1)
    bundle_id: str | None = None
    ppid: int | None = None


class UserDetailData(BaseModel):
    name: str = Field(min_length=1)
    shell: str | None = None
    home_dir: str | None = None
    is_hidden: bool = False
    is_ad_user: bool = False


FileACLCategory = Literal[
    "tcc_database",
    "keychain",
    "sudoers",
    "ssh_config",
    "launch_agent_dir",
    "launch_daemon_dir",
    "authorization_db",
    "shell_hook",
]


class FileACLData(BaseModel):
    path: str = Field(min_length=1)
    owner: str = Field(min_length=1)
    group: str = Field(min_length=1)
    mode: str = Field(min_length=1)
    acl_entries: list[str] = Field(default_factory=list)
    is_sip_protected: bool = False
    is_writable_by_non_root: bool = False
    category: FileACLCategory


class BluetoothDeviceData(BaseModel):
    name: str = Field(min_length=1)
    address: str = Field(min_length=1)
    device_type: str = Field(min_length=1)
    connected: bool


class ADGroupMappingData(BaseModel):
    ad_group: str = Field(min_length=1)
    local_group: str = Field(min_length=1)


class ADBindingData(BaseModel):
    is_bound: bool
    realm: str | None = None
    forest: str | None = None
    computer_account: str | None = None
    organizational_unit: str | None = None
    preferred_dc: str | None = None
    group_mappings: list[ADGroupMappingData] = Field(default_factory=list)


KerberosArtifactType = Literal["ccache", "keytab", "config"]


class KerberosArtifactData(BaseModel):
    path: str = Field(min_length=1)
    artifact_type: KerberosArtifactType
    owner: str | None = None
    group: str | None = None
    mode: str | None = None
    modification_time: str | None = None
    principal_hint: str | None = None
    is_readable: bool = False
    is_world_readable: bool = False
    is_group_readable: bool = False
    # krb5.conf parsed fields (config type only)
    default_realm: str | None = None
    permitted_enc_types: list[str] | None = None
    realm_names: list[str] | None = None
    is_forwardable: bool | None = None


class CollectionErrorData(BaseModel):
    source: str = Field(min_length=1)
    message: str = Field(min_length=1)
    recoverable: bool
    # Explains a value or a limit of the method; nothing failed in the scan.
    note: bool = False


class ComputerData(BaseModel):
    """Represents a scanned macOS host. Auto-derived from ScanResult metadata."""

    hostname: str = Field(min_length=1)
    hardware_uuid: str | None = Field(default=None, min_length=1)
    macos_version: str = Field(min_length=1)
    scan_id: str = Field(min_length=1)
    scanned_at: str = Field(min_length=1)
    collector_version: str = Field(min_length=1)
    elevation_is_root: bool = False
    elevation_has_fda: bool = False


class ScanResult(BaseModel):
    """Strict collector-to-graph payload; unknown fields fail instead of drifting."""

    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(min_length=1)
    timestamp: str = Field(min_length=1)
    hostname: str = Field(min_length=1)
    hardware_uuid: str | None = Field(default=None, min_length=1)
    macos_version: str = Field(min_length=1)
    collector_version: str = Field(min_length=1)
    elevation: ElevationInfo
    applications: list[ApplicationData] = Field(default_factory=list)
    tcc_grants: list[TCCGrantData] = Field(default_factory=list)
    xpc_services: list[XPCServiceData] = Field(default_factory=list)
    keychain_acls: list[KeychainItemData] = Field(default_factory=list)
    mdm_profiles: list[MDMProfileData] = Field(default_factory=list)
    launch_items: list[LaunchItemData] = Field(default_factory=list)
    local_groups: list[LocalGroupData] = Field(default_factory=list)
    remote_access_services: list[RemoteAccessServiceData] = Field(default_factory=list)
    firewall_status: list[FirewallStatusData] = Field(default_factory=list)
    login_sessions: list[LoginSessionData] = Field(default_factory=list)
    authorization_rights: list[AuthorizationRightData] = Field(default_factory=list)
    authorization_plugins: list[AuthorizationPluginData] = Field(default_factory=list)
    system_extensions: list[SystemExtensionData] = Field(default_factory=list)
    sudoers_rules: list[SudoersRuleData] = Field(default_factory=list)
    running_processes: list[RunningProcessData] = Field(default_factory=list)
    user_details: list[UserDetailData] = Field(default_factory=list)
    file_acls: list[FileACLData] = Field(default_factory=list)
    bluetooth_devices: list[BluetoothDeviceData] = Field(default_factory=list)
    ad_binding: ADBindingData | None = None
    kerberos_artifacts: list[KerberosArtifactData] = Field(default_factory=list)
    sandbox_profiles: list[SandboxProfileData] = Field(default_factory=list)
    network_listeners: list[NetworkListenerData] = Field(default_factory=list)
    certificate_trust_settings: list[TrustedCertificateData] = Field(default_factory=list)
    browser_extensions: list[BrowserExtensionData] = Field(default_factory=list)
    installed_packages: list[InstalledPackageData] = Field(default_factory=list)
    host_security_settings: HostSecuritySettingsData | None = None
    network_configuration: NetworkConfigurationData | None = None
    gatekeeper_enabled: PostureFlag = None
    sip_enabled: PostureFlag = None
    filevault_enabled: PostureFlag = None
    lockdown_mode_enabled: PostureFlag = None
    bluetooth_enabled: PostureFlag = None
    bluetooth_discoverable: PostureFlag = None
    screen_lock_enabled: PostureFlag = None
    screen_lock_delay: PostureDelay = None
    display_sleep_timeout: PostureDelay = None
    thunderbolt_security_level: PostureLevel = None
    secure_boot_level: PostureLevel = None
    external_boot_allowed: PostureFlag = None
    icloud_signed_in: PostureFlag = None
    icloud_drive_enabled: PostureFlag = None
    icloud_keychain_enabled: PostureFlag = None
    errors: list[CollectionErrorData] = Field(default_factory=list)

    @property
    def problems(self) -> list[CollectionErrorData]:
        """The errors without the notes."""
        return [error for error in self.errors if not error.note]

    @model_validator(mode="after")
    def check_unique_applications(self) -> ScanResult:
        import logging

        _logger = logging.getLogger(__name__)
        seen: set[tuple[str, str]] = set()
        deduped: list[ApplicationData] = []
        for app in self.applications:
            app_key = (app.bundle_id, app.path)
            if app_key in seen:
                _logger.warning(
                    "Duplicate bundle_id/path '%s' at '%s' - keeping first occurrence",
                    app.bundle_id,
                    app.path,
                )
                continue
            seen.add(app_key)
            deduped.append(app)
        self.applications = deduped
        return self
