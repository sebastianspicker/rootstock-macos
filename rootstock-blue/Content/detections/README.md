# Detection content

Each detection rule is a YAML file paired with a synthetic JSONL fixture in the
ruleset's `fixtures/` directory. Name the fixture in the rule's `fixture`
field. `make content-validate` checks that the file exists.

## Format

```yaml
id: sample.rule_id
title: Human title
severity: low|medium|high|critical
description: Factual description
attack_techniques:
  - T0000
match:
  event_type: NOTIFY_EXEC
  field_equals:
    process.code_signature.signed: "false"
  field_contains:
    file.path: "/Library/LaunchAgents/"
  field_in:
    event.type:
      - NOTIFY_CREATE
      - NOTIFY_WRITE
fixture: my_fixture.jsonl
atomic_mapping: optional ART id
```

To evaluate each rule against its named fixture:

```bash
rootstock-blue detect run --ruleset samples
```

To evaluate the same rules against events in a case:

```bash
rootstock-blue detect run --ruleset samples --case ./incident.rsbcase
```

The loader reads only this subset of YAML and rejects anything else with the
file and line: unknown or repeated keys, lists outside `attack_techniques` and
`field_in`,
empty sections, an unknown `severity` (`info` is also accepted) and rules
without a match criterion.

All conditions must hold. `field_equals` compares a whole value,
`field_contains` a substring, and `field_in` a whole value against each listed
one. A rule whose title says "(demonstration)" shows the format and does not
match real evidence as its subject suggests.

Keep matching conditions explicit and reviewable. Add only synthetic host data
to the repository.
