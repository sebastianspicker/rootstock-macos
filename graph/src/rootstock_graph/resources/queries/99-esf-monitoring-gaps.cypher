// Name: ESF Monitoring Gaps
// Purpose: Report per Mac the critical ESF event types that none of its active SystemExtensions monitors; a Mac with no recorded endpoint-security extension, or none that reported its subscriptions, gets one row saying so
// Category: Blue Team
// Severity: High
// Prerequisites: rootstock-graph-import-scan + rootstock-graph-infer must have run
// Each Mac is judged by its own agents; another Mac's agent covers nothing here.
OPTIONAL MATCH (c:Computer)
OPTIONAL MATCH (se:SystemExtension {extension_type: 'endpoint_security', enabled: true})
               -[found:FOUND_ON]->(c)
WHERE found.scan_id = c.scan_id
WITH c.host_key AS mac, max(c.hostname) AS hostname, collect(DISTINCT se) AS esf_extensions
WITH hostname,
     size(esf_extensions) AS recorded,
     size([se IN esf_extensions
           WHERE size(coalesce(se.subscribed_events, [])) = 0]) AS unreported,
     reduce(all_events = [], se IN esf_extensions |
       all_events + coalesce(se.subscribed_events, [])) AS monitored_events,
     ['AUTH_EXEC', 'AUTH_OPEN', 'AUTH_KEXTLOAD', 'AUTH_MOUNT', 'AUTH_SIGNAL',
      'NOTIFY_EXEC', 'NOTIFY_FORK', 'NOTIFY_EXIT', 'NOTIFY_CREATE', 'NOTIFY_WRITE',
      'NOTIFY_RENAME', 'NOTIFY_LINK', 'NOTIFY_UNLINK', 'NOTIFY_MMAP',
      'NOTIFY_KEXTLOAD', 'NOTIFY_MOUNT', 'NOTIFY_UNMOUNT'] AS critical_events
// With any extension's subscriptions unknown, a missing event is unknown, not unmonitored.
WITH hostname, CASE
       WHEN recorded = 0
         THEN [{event: 'ALL', monitored: false,
                status: 'NO ENDPOINT-SECURITY EXTENSION RECORDED'}]
       WHEN unreported = recorded
         THEN [{event: 'ALL', monitored: null, status: 'SUBSCRIPTIONS UNKNOWN'}]
       ELSE [event IN critical_events WHERE NOT event IN monitored_events |
             {event: event,
              monitored: CASE WHEN unreported = 0 THEN false END,
              status: CASE WHEN unreported = 0 THEN 'NO ACTIVE MONITOR'
                           ELSE 'SUBSCRIPTIONS UNKNOWN' END}]
     END AS gaps
UNWIND gaps AS gap
RETURN hostname,
       gap.event     AS critical_event,
       gap.monitored AS is_monitored,
       gap.status    AS status
ORDER BY hostname, critical_event;
