// Name: Physical Security Overview
// Purpose: List imported host posture and paired Bluetooth-device metadata
// Category: Blue Team
// Severity: Informational
// Parameters: none
// Prerequisites: rootstock-graph-import-scan must have run

MATCH (c:Computer)
OPTIONAL MATCH (bt:BluetoothDevice)-[pw:PAIRED_WITH]->(c)
WITH c,
     collect(CASE WHEN bt IS NOT NULL THEN {
       name: bt.name,
       address: bt.address,
       type: bt.device_type,
       connected: pw.connected
     } END) AS bluetooth_devices,
     count(bt) AS bt_device_count
RETURN c.hostname                    AS hostname,
       c.lockdown_mode_enabled       AS lockdown_mode,
       c.bluetooth_enabled           AS bluetooth_enabled,
       c.bluetooth_discoverable      AS bluetooth_discoverable,
       bt_device_count,
       bluetooth_devices,
       c.screen_lock_enabled         AS screen_lock,
       c.screen_lock_delay           AS screen_lock_delay_sec,
       c.display_sleep_timeout       AS display_sleep_min,
       c.thunderbolt_security_level  AS thunderbolt_security,
       c.secure_boot_level           AS secure_boot,
       c.external_boot_allowed       AS external_boot,
       c.filevault_enabled           AS filevault,
       c.sip_enabled                 AS sip,
       c.gatekeeper_enabled          AS gatekeeper,
       c.risk_level                  AS posture_level,
       c.posture_findings            AS posture_findings,
       c.posture_unknown             AS posture_unknown,
       c.posture_possible_level      AS posture_possible_level
ORDER BY c.hostname
