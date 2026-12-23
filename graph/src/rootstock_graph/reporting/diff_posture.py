"""diff_posture.py - Host posture, remote access and iCloud sections of a scan diff."""

from __future__ import annotations

from ..models import ScanResult
from .diff_models import ICloudPostureDiff, PhysicalPostureDiff, RemoteAccessDiff


def _diff_fields(
    before: ScanResult, after: ScanResult, field_names: tuple[str, ...]
) -> dict[str, dict]:
    """Compare named fields between two scans, returning only changed fields."""
    changes: dict[str, dict] = {}
    for field_name in field_names:
        bv = getattr(before, field_name, None)
        av = getattr(after, field_name, None)
        if bv != av:
            changes[field_name] = {"before": bv, "after": av}
    return changes


def diff_system_posture(before: ScanResult, after: ScanResult) -> dict:
    """Compare system-level security posture flags."""
    return _diff_fields(
        before,
        after,
        ("sip_enabled", "gatekeeper_enabled", "filevault_enabled", "lockdown_mode_enabled"),
    )


def diff_physical_posture(before: ScanResult, after: ScanResult) -> PhysicalPostureDiff:
    """Compare physical security posture fields."""
    return PhysicalPostureDiff(
        changes=_diff_fields(
            before,
            after,
            (
                "bluetooth_enabled",
                "bluetooth_discoverable",
                "screen_lock_enabled",
                "screen_lock_delay",
                "display_sleep_timeout",
                "thunderbolt_security_level",
                "secure_boot_level",
                "external_boot_allowed",
            ),
        )
    )


def diff_remote_access(before: ScanResult, after: ScanResult) -> RemoteAccessDiff:
    """Compare remote access service changes."""
    before_map = {s.service: s for s in before.remote_access_services}
    after_map = {s.service: s for s in after.remote_access_services}
    before_keys = set(before_map)
    after_keys = set(after_map)

    return RemoteAccessDiff(
        added=_remote_access_rows(after_map, after_keys - before_keys),
        removed=_remote_access_rows(before_map, before_keys - after_keys),
        changed=_changed_remote_access_rows(before_map, after_map, before_keys & after_keys),
    )


def _remote_access_rows(service_map: dict, service_names: set[str]) -> list[dict]:
    return [_remote_access_row(service_map[name]) for name in sorted(service_names)]


def _remote_access_row(service) -> dict:
    return {"service": service.service, "enabled": service.enabled, "port": service.port}


def _changed_remote_access_rows(
    before_map: dict,
    after_map: dict,
    service_names: set[str],
) -> list[dict]:
    changed = []
    for name in sorted(service_names):
        diffs = _changed_remote_access_fields(before_map[name], after_map[name])
        if diffs:
            changed.append({"service": name, **diffs})
    return changed


def _changed_remote_access_fields(before_service, after_service) -> dict[str, dict]:
    diffs: dict[str, dict] = {}
    if before_service.enabled != after_service.enabled:
        diffs["enabled"] = {
            "before": before_service.enabled,
            "after": after_service.enabled,
        }
    if before_service.port != after_service.port:
        diffs["port"] = {"before": before_service.port, "after": after_service.port}
    config = _changed_config(before_service, after_service)
    if config:
        diffs["config"] = config
    return diffs


def _changed_config(before_service, after_service) -> dict[str, dict]:
    """Changed settings such as ``PermitRootLogin``; None stands for not set."""
    if not all("config" in s.model_fields_set for s in (before_service, after_service)):
        return {}
    old, new = before_service.config, after_service.config
    return {
        key: {"before": old.get(key), "after": new.get(key)}
        for key in sorted(old.keys() | new.keys())
        if old.get(key) != new.get(key)
    }


def diff_icloud_posture(before: ScanResult, after: ScanResult) -> ICloudPostureDiff:
    """Compare iCloud posture fields."""
    return ICloudPostureDiff(
        changes=_diff_fields(
            before,
            after,
            (
                "icloud_signed_in",
                "icloud_drive_enabled",
                "icloud_keychain_enabled",
            ),
        )
    )
