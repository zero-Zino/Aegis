<div align="center">

<picture>
  <source media="(max-width: 600px)" srcset="docs/images/banner-mobile.svg">
  <img src="docs/images/banner.svg" width="100%" alt="Aegis: a terminal scans a sample Windows log and lists 12 findings: 2 critical, 5 high, 4 medium and 1 low">
</picture>

# Aegis

**Offline Windows log triage, written in Rust.**

Open a Windows log. See what deserves attention, why, and the evidence.
Record your decisions and export a report that other people can understand.

![Version 0.1.0](https://img.shields.io/badge/version-0.1.0-ff4fa0)
![Rust 1.97.1 or newer](https://img.shields.io/badge/rust-1.97.1%2B-orange)
![Windows 10 and 11](https://img.shields.io/badge/windows-10%20%7C%2011-28d7e8)
![SDK and CLI: MIT or Apache-2.0](https://img.shields.io/badge/SDK%20%26%20CLI-MIT%20or%20Apache--2.0-b9a5ff)

[How it works](#how-it-works) ·
[Quick start](#quick-start) ·
[Features](#features) ·
[Command line](#command-line) ·
[SDK](#sdk) ·
[Architecture](#architecture) ·
[Limits](#limits) ·
[Author](#author)

</div>

![Aegis Studio with a sample case: 12 findings by severity, and the most serious one open](docs/images/studio-findings.png)

> **Status:** first test version. The SDK, command line and desktop application
> work, but outside users have not tried them yet. Aegis uses a small set of
> documented rules. It does not detect every threat.

## Why Aegis

"Did something bad happen on this PC?" is a hard question for an IT support
person without a security team. Event logs are huge, and most tools expect an
expert. Aegis answers with plain language:

- **What happened,** and why it matters
- **What to check next,** and which harmless causes are possible
- **The evidence:** the original events and the rule that matched
- **What could not be checked,** because "no findings" does not mean "safe"

## How it works

<picture>
  <source media="(max-width: 600px)" srcset="docs/images/workflow-mobile.svg">
  <img src="docs/images/workflow.svg" width="100%" alt="Open log files, scan them offline with 18 rules, read the findings with their evidence, record your decision, export a report">
</picture>

## Features

| | |
|---|---|
| **Reads real logs** | `.evtx`, `.jsonl` and `.ndjson`; many files and folders in one scan |
| **18 built-in rules** | In [Sigma](https://sigmahq.io) format, with MITRE ATT&CK references, including rules that combine several events |
| **Guided review** | Mark each finding as suspicious, expected or needing follow-up, with a note |
| **Reports** | HTML for people, CSV for spreadsheets, JSON for other tools |
| **Coverage** | Shows which log types were missing and which rules could not run |
| **Policies** | Accept known activity with a reason, an approver and an expiry date |
| **Your own rules** | Add Sigma rules, with tests inside the rule file |
| **Case history** | Reveals casual or accidental edits of a saved case |
| **Automation** | Clear exit codes for scripts |

<details>
<summary><b>What the built-in rules look for</b></summary>

| Area | Rules |
|---|---|
| Sign-ins | Many failed sign-ins for one account · failed sign-ins for many accounts from one address · successful sign-in after many failures |
| Accounts | Local user created · user added to an administrator group |
| Logs and auditing | Security log cleared · Windows event log cleared · audit policy changed |
| Microsoft Defender | Protection turned off · harmful software found |
| Services and tasks | Service installed · service runs a script or temporary program · scheduled task created · scheduled task created in the Microsoft folder |
| Programs | Encoded PowerShell command · program run from a temporary folder · Office program started a script tool · backup copies deleted |

</details>

<details>
<summary><b>More screenshots: evidence and coverage</b></summary>

| Evidence | Coverage, light theme |
|---|---|
| ![The original events behind a finding, shown in a terminal style](docs/images/studio-evidence.png) | ![A table of the log types that were checked and the rules that need them](docs/images/studio-coverage.png) |

</details>

## Quick start

You need Windows 10 or 11 (64-bit), [Rust](https://rustup.rs) 1.97.1 or newer
and the Microsoft C++ Build Tools. From the project folder:

```powershell
cargo run --release -p aegis-studio
```

Choose **Try a sample case** to review a made-up break-in on an office PC.

Studio draws its screens with Microsoft Edge WebView2. It is part of Windows 11
and present on most Windows 10 PCs. If it is missing, install the
[WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/).

## Command line

```powershell
cargo build --release

# Write two synthetic logs, then scan one of them
.\target\release\aegis.exe demo demo-logs
.\target\release\aegis.exe scan demo-logs\compromised-office-pc.jsonl --case demo.aegis-case.json --html demo.html

# Check that the saved case was not changed
.\target\release\aegis.exe verify demo.aegis-case.json
```

| Command | Purpose |
|---|---|
| `scan` | Scan log files or folders |
| `review` | Record a decision about a finding |
| `report` | Create reports from a saved case |
| `verify` | Check whether a case was changed outside Aegis |
| `rules` | List the active rules |
| `validate` | Check a policy and run the tests in its rules |
| `demo` | Write two synthetic logs |

| Exit code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error |
| 2 | Wrong usage |
| 3 | Failed check |
| 10 | `scan --fail-on` found something at least that severe |
| 11 | It did not, but part of the logs could not be checked |

## SDK

Studio and the command line use the same public Rust API that you can use:

```rust
use aegis_sdk::{CancelToken, Policy, Scanner, report};

let scanner = Scanner::new(Policy::default())?;
let case = scanner.scan(&[log], "Office PC", "Alex", &CancelToken::new(), |_| {})?;
for finding in case.active_findings() {
    println!("{}: {}", finding.severity, finding.title);
}
let html = report::html(&case, &report::Details::default());
```

The SDK is not on crates.io yet. `cargo doc -p aegis-sdk --open` shows its
documentation.

## Architecture

```mermaid
flowchart TD
    Studio["Aegis Studio<br/>Rust and Tauri"] --> SDK
    CLI["Command line"] --> SDK
    Apps["Your own tools"] --> SDK
    SDK["aegis-sdk<br/>import, review, report"] --> Detect["aegis-detect<br/>rule matching"]
    SDK --> Core["aegis-core<br/>shared types"]
    Detect --> Core
```

| Crate | Job |
|---|---|
| `aegis-core` | Shared types |
| `aegis-detect` | Loads rules and matches events, using [RSigma](https://github.com/timescale/rsigma) |
| `aegis-sdk` | Public API |
| `aegis-cli` | The `aegis` command |
| `aegis-studio` | Desktop application. The screens are HTML, CSS and plain JavaScript; everything else is Rust |

## Security and privacy

- **Reads only.** Aegis never changes a log and has no monitoring, blocking or
  command execution.
- **Offline.** Aegis has no network features and no telemetry. WebView2 is a
  browser component, so Studio blocks its network access, and
  `scripts\check-network.ps1` measures the result.
- **Logs are untrusted.** File size, record size, event count and time are
  limited. Log text is never run as code, in Studio or in reports.
- **No `unsafe` code** in the Aegis crates.
- **Secrets are masked by default,** but some can be missed. Logs, cases and
  reports also contain names and addresses. Read a report before you share it.

## Limits

- No finding does not mean that a computer is safe. Look at **Coverage**.
- Rules can flag harmless activity. That is why each finding needs a decision.
- The case history is not a digital signature.
- Windows records program starts only when process auditing or Sysmon is on.
- Times are in UTC, and the interface is in English only.
- Builds are not signed, so Windows may show a warning.

## Development

```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check                    # needs cargo-deny
```

| Script | Purpose |
|---|---|
| `node scripts\screens\run.mjs` | Tests the real Studio window. Needs a release build and Node 22 |
| `scripts\check-network.ps1` | Lists any connection Studio makes. Run it before each release |
| `scripts\package.ps1` | Builds a portable ZIP with a checksum and third-party licences |

## Documentation

- [Policies, your own rules and automation](docs/POLICY.md)
- [Tester guide and feedback questions](docs/TESTER-GUIDE.md)
- [Design of Studio](DESIGN.md)

Feedback is welcome. Please never attach real logs, case files or reports.

## Author

Created by **Rekhis Zinedine** ([@zero-Zino](https://github.com/zero-Zino)).

## Licence

`aegis-core`, `aegis-detect`, `aegis-sdk` and `aegis-cli` are available under
[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

The licence of `aegis-studio` has not been decided, so no licence is granted for
it yet. The bundled fonts, Rubik and Spline Sans Mono, are under OFL-1.1.
