//! Synthetic logs for demonstrations and tests. No real person, computer or
//! attack is involved. Addresses come from ranges reserved for documentation.

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339, macros::datetime};

use crate::{Error, files};

const START: OffsetDateTime = datetime!(2026-12-14 08:00 UTC);
const PC: &str = "OFFICE-PC-07.example.test";

struct Log {
    lines: Vec<String>,
}

impl Log {
    fn add(&mut self, seconds: i64, channel: &str, provider: &str, id: u32, data: &Value) {
        let time = START
            .checked_add(Duration::seconds(seconds))
            .and_then(|t| t.format(&Rfc3339).ok())
            .unwrap_or_default();
        self.lines.push(
            json!({"Event": {
                "System": {
                    "Provider": {"#attributes": {"Name": provider}},
                    "EventID": id,
                    "TimeCreated": {"#attributes": {"SystemTime": time}},
                    "EventRecordID": self.lines.len() + 1,
                    "Channel": channel,
                    "Computer": PC,
                },
                "EventData": data,
            }})
            .to_string(),
        );
    }

    fn security(&mut self, seconds: i64, id: u32, data: &Value) {
        self.add(
            seconds,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            id,
            data,
        );
    }

    fn process(&mut self, seconds: i64, user: &str, parent: &str, image: &str, command: &str) {
        self.security(
            seconds,
            4688,
            &json!({
                "SubjectUserName": user,
                "ParentProcessName": parent,
                "NewProcessName": image,
                "CommandLine": command,
            }),
        );
    }

    fn into_text(self) -> String {
        let mut text = self.lines.join("\n");
        text.push('\n');
        text
    }
}

fn ordinary_morning(log: &mut Log) {
    log.security(
        0,
        4624,
        &json!({"TargetUserName": "m.lopez", "LogonType": "2", "IpAddress": "-"}),
    );
    log.process(
        40,
        "m.lopez",
        r"C:\Windows\explorer.exe",
        r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
        "OUTLOOK.EXE",
    );
    log.process(
        95,
        "SYSTEM",
        r"C:\Windows\System32\svchost.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r"powershell.exe -ExecutionPolicy RemoteSigned -File C:\IT\inventory.ps1",
    );
    // A user mistypes a password twice, then signs in.
    for n in 0..2 {
        log.security(
            300 + n,
            4625,
            &json!({"TargetUserName": "m.lopez", "LogonType": "3", "IpAddress": "192.0.2.15"}),
        );
    }
    log.security(
        310,
        4624,
        &json!({"TargetUserName": "m.lopez", "LogonType": "3", "IpAddress": "192.0.2.15"}),
    );
    log.add(
        600,
        "System",
        "Service Control Manager",
        7036,
        &json!({"param1": "Windows Update", "param2": "running"}),
    );
    log.add(
        900,
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-Windows Defender",
        1001,
        &json!({"Scan Type": "Antimalware"}),
    );
}

/// An ordinary morning. The built-in rules report nothing.
#[must_use]
pub fn clean_log() -> String {
    let mut log = Log { lines: Vec::new() };
    ordinary_morning(&mut log);
    log.into_text()
}

/// The same morning followed by a break-in through a guessed password.
#[must_use]
pub fn compromised_log() -> String {
    let mut log = Log { lines: Vec::new() };
    ordinary_morning(&mut log);
    let at = 7_200;
    for n in 0..24 {
        log.security(
            at + n * 4,
            4625,
            &json!({"TargetUserName": "frontdesk", "LogonType": "10", "IpAddress": "203.0.113.45"}),
        );
    }
    log.security(
        at + 130,
        4624,
        &json!({"TargetUserName": "frontdesk", "LogonType": "10", "IpAddress": "203.0.113.45"}),
    );
    log.process(
        at + 210,
        "frontdesk",
        r"C:\Windows\explorer.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        // Decodes to: Write-Host 'Aegis demo'
        "powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACcAQQBlAGcAaQBzACAAZABlAG0AbwAnAA==",
    );
    log.add(
        at + 240,
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-Windows Defender",
        5001,
        &json!({"Product Name": "Microsoft Defender Antivirus"}),
    );
    log.process(
        at + 300,
        "frontdesk",
        r"C:\Windows\explorer.exe",
        r"C:\Users\frontdesk\AppData\Local\Temp\invoice-viewer.exe",
        "invoice-viewer.exe",
    );
    log.process(
        at + 358,
        "frontdesk",
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\System32\net.exe",
        "net user helpdesk2 Winter-2026! /add",
    );
    log.security(
        at + 360,
        4720,
        &json!({"TargetUserName": "helpdesk2", "TargetSid": "S-1-5-21-100-200-300-1105", "SubjectUserName": "frontdesk"}),
    );
    log.security(
        at + 372,
        4732,
        &json!({"MemberSid": "S-1-5-21-100-200-300-1105", "TargetUserName": "Administrators", "TargetSid": "S-1-5-32-544", "SubjectUserName": "frontdesk"}),
    );
    log.add(
        at + 420,
        "System",
        "Service Control Manager",
        7045,
        &json!({"ServiceName": "PrintSpoolHelper", "ImagePath": r"C:\Windows\Temp\psh.exe", "StartType": "auto start", "AccountName": "LocalSystem"}),
    );
    log.security(
        at + 480,
        4698,
        &json!({"TaskName": r"\OfficeUpdateCheck", "SubjectUserName": "frontdesk", "TaskContent": r"<Exec><Command>C:\Windows\Temp\psh.exe</Command></Exec>"}),
    );
    log.process(
        at + 540,
        "frontdesk",
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\System32\vssadmin.exe",
        "vssadmin.exe delete shadows /all /quiet",
    );
    log.add(
        at + 600,
        "Security",
        "Microsoft-Windows-Eventlog",
        1102,
        &json!({"SubjectUserName": "frontdesk"}),
    );
    log.into_text()
}

/// Writes both logs to `folder` and returns their paths. Existing files are
/// not replaced.
///
/// # Errors
/// Fails when a file exists or cannot be written.
pub fn write_samples(folder: &Path) -> Result<[PathBuf; 2], Error> {
    fs::create_dir_all(folder).map_err(Error::io(folder))?;
    let compromised = folder.join("compromised-office-pc.jsonl");
    let clean = folder.join("clean-office-pc.jsonl");
    for path in [&compromised, &clean] {
        if path.exists() {
            return Err(Error::AlreadyExists(path.clone()));
        }
    }
    files::replace(&compromised, compromised_log().as_bytes())?;
    files::replace(&clean, clean_log().as_bytes())?;
    Ok([compromised, clean])
}
