// Name: Cross-Host Injection Chain (SSH + Injectable FDA)
// Purpose: Find paths where SSH access to a remote host enables injection of FDA apps on that host
// Category: Red Team
// Severity: Critical
// Parameters: none
// Attack: SSH to Host B + injectable FDA apps on Host B = remote privilege escalation
// Prerequisites: rootstock-graph-merge-scans must have been used to import scans from multiple hosts; rootstock-graph-infer must have run
// ATT&CK: T1021.004

// Joins across Macs on purpose: the same account name on two Macs, each with its own node.
MATCH (local:User)-[:LOCAL_TO]->(src:Computer)
MATCH (u:User {name: local.name})-[:LOCAL_TO]->(dst:Computer)
WHERE src.host_key <> dst.host_key
MATCH (remote_svc:RemoteAccessService {service: 'ssh'})-[access:ACCESSIBLE_BY]->(u)
WHERE access.scan_id = dst.scan_id
MATCH (target:Application)-[:INSTALLED_ON]->(dst)
MATCH (:Application {bundle_id: 'attacker.payload'})-[:CAN_INJECT_INTO]->(target)
MATCH (target)-[:HAS_TCC_GRANT {allowed: true}]->(perm:TCC_Permission)
RETURN u.name                              AS username,
       src.hostname                        AS source_host,
       dst.hostname                        AS target_host,
       target.name                         AS injectable_app,
       target.bundle_id                    AS bundle_id,
       collect(DISTINCT perm.display_name) AS tcc_grants
ORDER BY u.name, dst.hostname
