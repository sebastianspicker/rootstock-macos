// Name: AD Group to Local Admin Mapping
// Purpose: List AD groups mapped to a local admin group in imported host data
// Category: Red Team
// Severity: Critical
// Parameters: none
// Prerequisites: rootstock-graph-import-scan must have run

MATCH (ag:ADGroup)-[:MAPPED_TO]->(lg:LocalGroup {name: 'admin'})
OPTIONAL MATCH (u:User)-[:MEMBER_OF]->(lg)
WITH ag, lg, collect(DISTINCT u.name) AS local_admin_members
RETURN ag.name                     AS ad_group,
       lg.name                     AS local_group,
       lg.hostname                 AS hostname,
       local_admin_members
ORDER BY ad_group, hostname
