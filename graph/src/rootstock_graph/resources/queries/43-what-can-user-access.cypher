// Name: User-Centric Access Enumeration
// Purpose: Given a username, show modeled TCC, Keychain, and application relationships
// Category: Red Team
// Severity: High
// Parameters: $username (e.g. "admin")
// Attack model: traverse group, session, sudo, and application relationships for a user
// Prerequisites: rootstock-graph-import-scan + rootstock-graph-infer must have run

// The name matches that account on every Mac; each Mac's account is its own row.
MATCH (u:User {name: $username})

// Direct edges from user
OPTIONAL MATCH (u)-[:MEMBER_OF]->(g:LocalGroup)
OPTIONAL MATCH (u)-[:HAS_SESSION]->(s:LoginSession)
OPTIONAL MATCH (u)-[:SUDO_NOPASSWD]->(sr:SudoersRule)

// Apps running as this user (via launch items)
OPTIONAL MATCH (li:LaunchItem)-[:RUNS_AS]->(u)
OPTIONAL MATCH (app:Application)-[:PERSISTS_VIA]->(li)

// TCC grants reachable through those apps
OPTIONAL MATCH (app)-[:HAS_TCC_GRANT {allowed: true}]->(perm:TCC_Permission)

// Keychain items readable by those apps
OPTIONAL MATCH (app)-[:CAN_READ_KEYCHAIN]->(kc:Keychain_Item)

WITH u,
     collect(DISTINCT g.name)                              AS groups,
     collect(DISTINCT s.terminal)                          AS sessions,
     collect(DISTINCT sr.user + ':' + sr.host + ':' + sr.command) AS sudo_rules,
     collect(DISTINCT app.bundle_id)                       AS apps_running_as_user,
     collect(DISTINCT perm.display_name)                   AS reachable_tcc,
     collect(DISTINCT kc.label)                            AS reachable_keychain
RETURN u.name                                                AS username,
       u.hostname                                            AS hostname,
       groups,
       sessions,
       sudo_rules,
       apps_running_as_user,
       reachable_tcc,
       reachable_keychain
