// Name: Shell Hook Injection Paths
// Purpose: Identify writable shell hooks that enable credential theft and persistent code injection
// Category: Red Team
// Severity: High
// Parameters: none
// Attack: Writable .zshrc/.bashrc enables injecting keyloggers, credential harvesters, or SSH agent hijacking
// Prerequisites: rootstock-graph-import-scan + rootstock-graph-infer must have run (with shell hook data)
// CVE: CVE-2023-32364
// ATT&CK: T1546.004

MATCH (u:User)-[r:CAN_INJECT_SHELL]->(cf:CriticalFile {category: 'shell_hook'})
OPTIONAL MATCH (cf)-[f:FOUND_ON]->(c:Computer)
WHERE f.scan_id = r.scan_id
OPTIONAL MATCH (u)-[:HAS_SESSION]->(s:LoginSession)
WITH u, c, cf, f,
     collect(DISTINCT s.session_type)    AS active_session_types,
     count(DISTINCT s)                   AS active_session_count
RETURN u.name                              AS username,
       coalesce(c.hostname, u.hostname)    AS host,
       cf.path                             AS shell_hook_path,
       f.mode                              AS permissions,
       f.owner                             AS file_owner,
       active_session_types,
       active_session_count
ORDER BY active_session_count DESC, username, host
