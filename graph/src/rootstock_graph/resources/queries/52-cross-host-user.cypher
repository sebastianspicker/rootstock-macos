// Name: Cross-Host User Presence (Lateral Movement Indicators)
// Purpose: Find users present on multiple hosts - potential lateral movement paths
// Category: Red Team
// Severity: High
// Parameters: none
// Attack: A user account on multiple hosts enables lateral movement via SSH, shared credentials, or key reuse
// Prerequisites: rootstock-graph-merge-scans must have been used to import scans from multiple hosts
// ATT&CK: T1021.004

// Joins across Macs on purpose: each Mac has its own account node, matched by name.
MATCH (u:User)-[:LOCAL_TO]->(c:Computer)
WITH u.name AS username, collect(DISTINCT c.hostname) AS hosts,
     count(DISTINCT u.host_key) AS host_count, collect(DISTINCT u) AS accounts
WHERE host_count > 1
UNWIND accounts AS account
OPTIONAL MATCH (account)-[:MEMBER_OF]->(g:LocalGroup)
OPTIONAL MATCH (account)-[:SUDO_NOPASSWD]->(sr:SudoersRule)
RETURN username,
       hosts,
       host_count,
       collect(DISTINCT g.name)            AS groups,
       count(DISTINCT sr)                  AS sudo_rules
ORDER BY host_count DESC, username
