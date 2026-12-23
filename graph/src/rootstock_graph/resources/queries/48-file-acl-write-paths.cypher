// Name: Critical File Write Access Audit
// Purpose: Identify users who can write to TCC databases, sudoers, sshd_config, or other security-critical files
// Category: Blue Team
// Severity: Critical
// Parameters: none
// Prerequisites: rootstock-graph-import-scan + rootstock-graph-infer must have run (with file_acls data)
// CVE: CVE-2024-23296, CVE-2023-40404
// ATT&CK: T1098
// Note: a file that non-root users can write, with no writer identified, shows 'unresolved'.

// File values are per Mac (FOUND_ON); the node's own values serve graphs imported before.
MATCH (cf:CriticalFile)
// Only files that a retained scan found; a file that is gone has no FOUND_ON edge.
MATCH (cf)-[f:FOUND_ON]->(c:Computer)
OPTIONAL MATCH (u:User)-[w:CAN_WRITE]->(cf)
WHERE w.scan_id = c.scan_id
WITH cf, c, u,
     f.owner AS file_owner,
     f.mode AS permissions,
     f.is_writable_by_non_root AS writable
WHERE u IS NOT NULL OR writable = true
OPTIONAL MATCH (cf)-[:PROTECTS]->(target)
WITH cf, c, u, file_owner, permissions,
     collect(DISTINCT coalesce(
         target.display_name, target.service, target.label, '?'
     )) AS protects
RETURN coalesce(u.name, 'unresolved')      AS username,
       c.hostname                          AS host,
       cf.path                             AS critical_file,
       cf.category                         AS category,
       file_owner,
       permissions,
       cf.is_sip_protected                 AS sip_protected,
       protects
ORDER BY category, username, host
