// Name: Machine Keytab Exposure
// Purpose: Checks whether machine keytabs are world-readable or accessible via injection - a leaked keytab allows impersonating the machine account in AD
// Category: Blue Team
// Severity: High
// Parameters: none
// Prerequisites: rootstock-graph-import-scan + rootstock-graph-infer must have run

MATCH (ka:KerberosArtifact {artifact_type: 'keytab'})
OPTIONAL MATCH (a:Application)-[r:CAN_READ_KERBEROS]->(ka)
WHERE size(a.injection_methods) > 0
WITH ka, collect(DISTINCT CASE WHEN a IS NOT NULL THEN {app: a.name, method: r.method} END) AS injectable_readers
RETURN ka.hostname          AS hostname,
       ka.path              AS keytab_path,
       ka.owner             AS owner,
       ka.mode              AS permissions,
       ka.is_world_readable AS world_readable,
       injectable_readers
ORDER BY ka.path
