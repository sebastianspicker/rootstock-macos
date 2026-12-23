// Name: Remote Access Attack Surface
// Purpose: Correlate enabled remote-access services with modeled app injection conditions
// Category: Red Team
// Severity: High
// Parameters: none
// Attack model: remote-access service → user context → injection relationship
// Prerequisites: rootstock-graph-import-scan + rootstock-graph-infer must have run; remote access + groups modules collected
// ATT&CK: T1021.004, T1021.005

MATCH (svc:RemoteAccessService)
WHERE svc.enabled = true OR EXISTS { (svc)-[:ACCESSIBLE_BY]->() }
OPTIONAL MATCH (svc)-[:ACCESSIBLE_BY]->(u:User)
WITH svc, collect(DISTINCT u.name) AS remote_users
// Find injectable apps available to any user on this system
OPTIONAL MATCH (:Application {bundle_id: 'attacker.payload'})-[inj:CAN_INJECT_INTO]->(app:Application)
              -[:INSTALLED_ON]->(:Computer {host_key: svc.host_key})
WITH svc, remote_users,
     collect(DISTINCT app.name)           AS injectable_apps,
     collect(DISTINCT inj.method)         AS injection_methods
RETURN svc.hostname                       AS hostname,
       svc.service                        AS service,
       svc.port                           AS port,
       remote_users,
       size(remote_users)                 AS remote_user_count,
       injectable_apps,
       injection_methods,
       size(injectable_apps)              AS injectable_app_count
ORDER BY injectable_app_count DESC
