# Policies and your own rules

A policy is a TOML file that adjusts a scan. It can only choose among built-in
settings; it can never run a command. Use it with `aegis scan --policy FILE` or
**Choose a policy** in Studio. `examples/policy.toml` is a tested starting point.

| Setting | Meaning | Default |
|---|---|---|
| `version` | Format version, always 1 | 1 |
| `minimum_severity` | Lowest severity to list; the rest are counted | `informational` |
| `mask_secrets` | Mask likely passwords and keys | `true` |
| `builtin_rules` | Use the rules shipped with Aegis | `true` |
| `rules` | More Sigma rule files or folders on this computer, relative to the policy. Network paths are refused | none |
| `disabled_rules` | IDs of rules to leave out | none |
| `[severity]` | New severity by rule ID | none |
| `[[suppress]]` | Accepted activity, see below | none |
| `[limits]` | `max_files`, `max_file_bytes`, `max_record_bytes`, `max_events`, `max_seconds`, `max_findings`, `max_evidence`, `max_correlated_events` | see `aegis_sdk::Limits` |

Misspelled settings are errors, so a typo cannot silently weaken a policy.

## Accepted activity

Every `[[suppress]]` entry needs `rule`, `match`, `reason`, `approved_by` and
`expires`. All `match` values must equal the event's values, ignoring letter
case. The finding stays in the case and report under "Accepted by policy". After
the expiry date the exception is ignored and the case says so.

## Your own rules

Rules use the [Sigma](https://sigmahq.io) format. Aegis reads an optional
`aegis:` section for its plain-language help and tests, as in
`examples/rules/remote-support.yml`. A rule whose log source Aegis does not
know is listed as skipped, never silently ignored.

Check a policy and run the tests in its rules:

```powershell
aegis validate --policy examples\policy.toml
```

## Automation

`aegis scan logs --policy policy.toml --quiet --json result.json --fail-on high`
returns one of these exit codes:

| Code | Meaning |
|---|---|
| 0 | Everything was read, and no active finding is high or critical |
| 10 | At least one active finding is high or critical |
| 11 | None is, but part of the logs could not be checked. The reason is printed |
| 1 | The scan failed |

Treat every code except 0 as a failed check. Rules that cannot run here, for
example because Aegis does not know their log source, do not change the exit
code: run `aegis validate` after adding rules to see them.
