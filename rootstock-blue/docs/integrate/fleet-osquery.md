# Fleet and osquery

Blue has no osquery or Fleet adapter. To move a timeline into another system,
export the case as JSONL, one event envelope per line:

```bash
rootstock-blue export jsonl <path.rsbcase> <out.jsonl>
```

Blue stops at the JSONL file. Connect and map that output to
your Fleet or SIEM deployment separately; the project does not include a Fleet
server, query scheduler, or live osquery virtual table.
