// Name: Unconstrained Injectable Applications
// Purpose: Find modeled injection relationships into apps without Apple launch constraints
// Category: Red Team
// Severity: Critical
// Parameters: none
// Attack model: missing launch constraints combined with an inferred injection method
// Prerequisites: rootstock-graph-import-scan + rootstock-graph-infer must have run

MATCH (attacker:Application {bundle_id: 'attacker.payload'})-[inj:CAN_INJECT_INTO]->(target:Application)
WHERE coalesce(target.launch_constraint_category, 'unconstrained') <> 'apple_signed'
OPTIONAL MATCH (target)-[:HAS_TCC_GRANT {allowed: true}]->(perm:TCC_Permission)
RETURN target.name                         AS app_name,
       target.bundle_id                    AS bundle_id,
       target.launch_constraint_category   AS constraint_category,
       collect(DISTINCT inj.method)        AS injection_methods,
       collect(DISTINCT perm.display_name) AS tcc_grants,
       size(collect(DISTINCT perm))        AS grant_count
ORDER BY grant_count DESC, target.name
