"""
constants.py - Shared constants for the Rootstock graph pipeline.
"""

from __future__ import annotations

import re

from .host_identity import HOST_LOCAL_LABELS

ATTACKER_BUNDLE_ID = "attacker.payload"
ATTACKER_NAME = "Attacker Payload"

ALLOW_DYLD_ENTITLEMENT = "com.apple.security.cs.allow-dyld-environment-variables"

# TCC service identifiers - canonical names matching Apple's internal strings
FDA_SERVICE = "kTCCServiceSystemPolicyAllFiles"
APPLE_EVENTS_SERVICE = "kTCCServiceAppleEvents"
ACCESSIBILITY_SERVICE = "kTCCServiceAccessibility"

# Bundle IDs of common scripting interpreters that should not have FDA via MDM
SCRIPTING_INTERPRETERS = (
    "com.apple.Terminal",
    "org.python.python",
    "com.apple.ScriptEditor2",
    "com.apple.osascript",
    "com.googlecode.iterm2",
    "io.alacritty",
    "com.github.wez.wezterm",
)

# Owned-node workflow properties
OWNED_PROPERTY = "owned"
OWNED_AT_PROPERTY = "owned_at"
TIER_PROPERTY = "tier"

# Risk scoring properties (set by infer_risk_score.py)
RISK_SCORE_PROPERTY = "risk_score"
RISK_LEVEL_PROPERTY = "risk_level"
RISK_REASONS_PROPERTY = "risk_reasons"
ATTACK_CATEGORIES_PROPERTY = "attack_categories"
CRITICAL_FINDING_COUNT_PROPERTY = "critical_finding_count"
HIGH_FINDING_COUNT_PROPERTY = "high_finding_count"

# Viewer/API availability limits shared by live and generated graph surfaces.
INTERACTIVE_GRAPH_MAX_NODES = 10_000
INTERACTIVE_GRAPH_MAX_EDGES = 50_000

# Canonical mapping of Neo4j labels to their unique key property.
# Used by rootstock-graph-mark-owned (node lookup) and
# rootstock-graph-opengraph-export (ID generation).
# What exists once per Mac is keyed by node_key (see host_identity).
NODE_KEY_PROPERTY: dict[str, str] = {
    **dict.fromkeys(HOST_LOCAL_LABELS, "node_key"),
    "Application": "bundle_id",
    "TCC_Permission": "service",
    "Entitlement": "name",
    "MDM_Profile": "identifier",
    "Computer": "hostname",
    "CertificateAuthority": "sha256",
    "BluetoothDevice": "address",
    "ADGroup": "name",
    "Vulnerability": "cve_id",
    "AttackTechnique": "technique_id",
    "SandboxProfile": "bundle_id",
    "ADUser": "object_id",
    "ThreatGroup": "group_id",
    "CWE": "cwe_id",
    "Recommendation": "key",
    "Asset": "id",
    "AssetContext": "id",
    "Certificate": "id",
    "CoverageGap": "id",
    "DataContext": "id",
    "Finding": "id",
    "Host": "id",
    "Protection": "id",
    "IdentityContext": "id",
    "Manifest": "id",
    "Owner": "id",
    "Package": "id",
    "Remediation": "id",
    "Repository": "id",
    "Service": "id",
    "WebApp": "id",
    "Process": "process_key",
    "NetworkListener": "listener_key",
    "TrustedCertificate": "certificate_key",
    "BrowserExtension": "extension_key",
    "InstalledPackage": "package_key",
}

# Default values for parameterised saved queries
DEFAULT_PARAMS = {
    "target_service": FDA_SERVICE,
    "min_permissions": 3,
    "team_id": "",
    "bundle_id": "",
    "days_old": 365,
    "min_methods": 1,
    "username": "",
    "scope": None,
    "app_name": None,
    "days": 30,
}

# Core protections; a rating needs every one of them to have been read.
CORE_SETTING_LABELS = (
    "System Integrity Protection",
    "Gatekeeper",
    "FileVault",
    "screen lock",
    "application firewall",
)
# Everything the host posture scores. While one of them is unread, the rating may be too low.
RATED_SETTING_LABELS = (
    *CORE_SETTING_LABELS,
    "Remote Login",
    "Screen Sharing",
    "root account",
    "guest account and automatic login",
    "Remote Apple Events",
    "Remote Management",
    "Software Update settings",
    "Secure Boot level",
    "screen lock delay",
    "Bluetooth discoverability",
    "proxy settings",
    "hosts file",
    "passwordless sudo rules",
)

# C0 controls (including ESC), DEL, C1 controls (including the 8-bit CSI) and the
# characters that reorder text direction.
_TERMINAL_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
_TERMINAL_SPACE_RE = re.compile(r"[\t\n\r]")


def terminal_safe(value: object) -> str:
    """``value`` as one line without control characters, so scan-supplied names (app
    names, bundle ids, versions) cannot move the cursor or inject terminal escapes."""
    return _TERMINAL_CONTROL_RE.sub("", _TERMINAL_SPACE_RE.sub(" ", str(value)))
