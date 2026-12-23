// Name: iCloud Keychain Sync Exposure
// Purpose: Correlate Keychain ACL, host sync state, and modeled injection conditions
// Category: Red Team
// Severity: Critical
// Parameters: none
// Prerequisites: rootstock-graph-import-scan must have run
// Data gap: the bundled collector does not record keychain ACL trusted apps yet, so
// CAN_READ_KEYCHAIN edges exist only when imported data carries them; no rows is not a result.
// CVE: CVE-2024-44204
// ATT&CK: T1555.001, T1537

MATCH (a:Application)-[:CAN_READ_KEYCHAIN]->(k:Keychain_Item)
WHERE size(a.injection_methods) > 0
MATCH (a)-[:INSTALLED_ON]->(c:Computer {icloud_keychain_enabled: true})
WITH a, c, collect(DISTINCT k.label) AS readable_keychain_items,
     count(DISTINCT k) AS keychain_item_count
RETURN a.name            AS app,
       a.bundle_id       AS bundle_id,
       a.injection_methods AS injection_methods,
       readable_keychain_items,
       keychain_item_count,
       c.hostname        AS hostname
ORDER BY keychain_item_count DESC, a.name
