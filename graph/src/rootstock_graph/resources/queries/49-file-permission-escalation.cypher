// Name: File Permission Escalation Chains
// Purpose: Full chain: user → write critical file → modify security policy → gain access to protected resources
// Category: Red Team
// Severity: Critical
// Parameters: none
// Attack: A user who can write TCC.db can grant themselves FDA; a user who can write sudoers can grant NOPASSWD
// Prerequisites: rootstock-graph-import-scan + rootstock-graph-infer must have run (with file_acls data)
// CVE: CVE-2024-23296, CVE-2023-40404
// ATT&CK: T1098

// TCC database write → modify any TCC grant; other privileged files are listed by path
MATCH (u:User)-[edge:CAN_MODIFY_TCC|CAN_WRITE]->(target)
WHERE type(edge) = 'CAN_MODIFY_TCC'
   OR target.category IN ['sudoers', 'launch_daemon_dir', 'authorization_db', 'ssh_config']
OPTIONAL MATCH (c:Computer {scan_id: edge.scan_id})
RETURN DISTINCT u.name                          AS username,
       coalesce(c.hostname, u.hostname)         AS host,
       CASE type(edge) WHEN 'CAN_MODIFY_TCC' THEN 'TCC database write'
            ELSE target.category + ' write' END AS attack_vector,
       coalesce(target.display_name, target.path) AS target_permission,
       target.service                           AS target_service
ORDER BY username, target_permission, host
