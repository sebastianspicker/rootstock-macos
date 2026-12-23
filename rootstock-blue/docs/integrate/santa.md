# Santa integration

Rootstock Blue can add supported Santa decision-log records to an existing case
timeline:

```bash
rootstock-blue santa ingest <log.jsonl> --case <path.rsbcase>
```

`RootstockBlueIntegrations.SantaBridge` reads three line formats:

- Santa's `action=EXEC|decision=...|path=...` lines, with or without a syslog
  prefix such as `[2026-01-15T12:00:00.000Z] I santad: `;
- Santa's protobuf records written as one JSON object per line;
- flat JSON objects with `decision`, `path`, `sha256`, `reason` and `timestamp`.

Execution decisions become timeline events. Other Santa records (file, fork,
exit and so on) are counted and skipped. Lines in no known format are counted
and make the command exit non-zero; the decisions that were read are kept.
Comma-separated input is not accepted. A record without a usable time gets the
1970 epoch and `timestamp_missing=true`. Santa continues to own MONITOR and
LOCKDOWN decisions, rule deployment, and client management.

Santa is maintained at [northpolesec/santa](https://github.com/northpolesec/santa).
