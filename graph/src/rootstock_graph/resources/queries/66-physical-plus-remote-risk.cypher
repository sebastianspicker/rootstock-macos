// Name: Physical + Remote Combined Risk
// Purpose: Hosts with weak physical posture and enabled remote access
// Category: Blue Team
// Severity: Critical
// Parameters: none
// Prerequisites: rootstock-graph-import-scan must have run
// Note: only settings that were read count; unread ones are listed in unknown_settings.
// A Mac whose screen settings were all unread is listed with screen_status 'unknown'.
// Remote Login that is on without a recorded allowed user shows remote_users_status 'unknown'.

MATCH (c:Computer)
WHERE coalesce(c.lockdown_mode_enabled, false) = false
  AND (c.screen_lock_enabled = false
       OR c.screen_lock_delay > 5
       OR c.display_sleep_timeout > 15
       OR (c.screen_lock_enabled IS NULL AND c.screen_lock_delay IS NULL
           AND c.display_sleep_timeout IS NULL))
// Scans of one Mac share the service node; the edge exists only where this scan had it enabled.
OPTIONAL MATCH (svc:RemoteAccessService)-[access:ACCESSIBLE_BY]->(u:User)-[:LOCAL_TO]->(c)
WHERE access.scan_id = c.scan_id
WITH c, svc, collect(DISTINCT u.name) AS users
WITH c, collect(CASE WHEN svc IS NOT NULL
                     THEN {service: svc.service, port: svc.port, users: users} END) AS known
WITH c, known +
     [s IN [CASE WHEN c.ssh_enabled = true THEN 'ssh' END,
            CASE WHEN c.screen_sharing_enabled = true THEN 'screen_sharing' END]
      WHERE s IS NOT NULL AND none(k IN known WHERE k.service = s) |
      {service: s, port: null, users: []}] AS remotes
UNWIND remotes AS remote
RETURN c.hostname              AS hostname,
       c.lockdown_mode_enabled AS lockdown_mode,
       CASE WHEN c.screen_lock_enabled = false OR c.screen_lock_delay > 5
                 OR c.display_sleep_timeout > 15
            THEN 'weak' ELSE 'unknown' END AS screen_status,
       c.screen_lock_enabled   AS screen_lock,
       c.screen_lock_delay     AS screen_lock_delay_sec,
       c.filevault_enabled     AS filevault,
       remote.service          AS remote_service,
       remote.port             AS port,
       remote.users            AS remote_users,
       size(remote.users)      AS remote_user_count,
       CASE WHEN size(remote.users) = 0 THEN 'unknown' ELSE 'known' END AS remote_users_status,
       [x IN [
         CASE WHEN c.lockdown_mode_enabled IS NULL THEN 'lockdown_mode' END,
         CASE WHEN c.screen_lock_enabled IS NULL THEN 'screen_lock' END,
         CASE WHEN c.filevault_enabled IS NULL THEN 'filevault' END
       ] WHERE x IS NOT NULL]  AS unknown_settings
ORDER BY remote_user_count DESC
