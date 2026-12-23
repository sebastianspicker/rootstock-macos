// Name: Sudoers NOPASSWD Rules
// Purpose: Find sudoers rules that allow password-less privilege escalation
// Category: Red Team
// Severity: High
// Parameters: none
// Attack: Use NOPASSWD sudo rule to execute privileged commands without authentication
// ATT&CK: T1548.003
// Prerequisites: rootstock-graph-import-scan must have run

// Rules without an account in the graph (ALL, #uid, unknown groups) and rules for
// accounts other than root have no SUDO_NOPASSWD relationship, so the rules lead.
MATCH (sr:SudoersRule {nopasswd: true})
OPTIONAL MATCH (u:User)-[:SUDO_NOPASSWD]->(sr)
RETURN sr.hostname               AS hostname,
       coalesce(u.name, sr.user) AS username,
       sr.host      AS host,
       sr.command   AS command,
       sr.nopasswd  AS nopasswd,
       sr.run_as    AS run_as,
       CASE
         WHEN sr.runs_as_root = false THEN 'Medium: password-less sudo as another account, not as root'
         WHEN sr.command = 'ALL' THEN 'Critical: unrestricted sudo without password'
         ELSE 'High: password-less sudo for specific command'
       END AS risk_assessment
ORDER BY coalesce(sr.runs_as_root, true) DESC, sr.command = 'ALL' DESC, username ASC
