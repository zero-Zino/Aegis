# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

Aegis Studio is a Windows 10/11 64-bit desktop application. Its screens are planned as HTML, CSS and plain JavaScript inside a Tauri window; everything else is Rust.

## Users

Two groups, served equally:

- **IT support people and small managed service providers** without a security team. They must answer "did something bad happen on this PC?" and explain the answer to a client.
- **Security analysts** who work through many findings quickly and want the raw event, the rule and the ATT&CK reference.

Demand is an assumption. It has not yet been tested with outside users.

## Product Purpose

Open a Windows log file. Aegis shows what deserves attention, why, and the evidence. The user reviews each finding and exports a report someone else can understand.

Success means a reviewer can go from a log file to a defensible report without needing another tool to understand the findings.

## Positioning

Guided review of a log file, offline, where every finding carries its explanation, harmless causes, next checks and original evidence, and every report says what could not be checked. It does not compete on number of rules.

## Operating Context

- Input: `.evtx` and JSON Lines log files, often from someone else's computer.
- Workflow: choose logs and an optional policy, scan, review findings, save the case, export HTML, CSV or JSON.
- Studio and the command line use the same public SDK and must give the same findings.

## Capabilities and Constraints

- 18 documented rules, including multi-event correlation; users can add their own Sigma rules with embedded tests.
- Policies with exceptions that expire; decisions *Suspicious*, *Expected* and *Needs follow-up*, with notes.
- Hash-chained case history that reveals accidental or simple changes. It is not a digital signature.
- Coverage reporting, secret masking (imperfect by nature), and limits on file size, events and findings.
- Reads files only: no monitoring, blocking, telemetry or network features. No accounts, server or central management.
- Log content is untrusted and may contain personal data.
- Undecided: Studio's licence and paid features, code signing, and whether the name "Aegis" can be used publicly.

## Brand Commitments

- Name: Aegis; applications: Aegis Studio and the `aegis` command.
- Plain, direct wording that a non-specialist can follow.
- Never claim to detect all threats. "No findings" must never read as "safe".

## Evidence on Hand

- Synthetic samples: a compromised office PC (12 findings) and a clean one (0 findings).
- 27 public EVTX files: 38,418 events, 48 findings, 22 unreadable records.
- Mixed synthetic log of 100,000 events: scanned in about 2 to 2.5 seconds on the development PC.
- No customers, testimonials, certifications or independent evaluation exist. Do not invent any.

## Product Principles

1. Evidence before verdict: every finding can be traced to its original record.
2. Say what was not checked as clearly as what was found.
3. The reviewer decides; Aegis never takes action on a computer.
4. Plain explanation first, expert detail one step away.
5. The user's work is never lost silently.

## Accessibility & Inclusion

- Full keyboard use with visible focus.
- Severity and status never shown by colour alone.
- Light and dark themes with readable contrast, usable at 200% scaling and with a screen reader.
