//! Maps Sigma log sources to Windows channels and event IDs.
//!
//! Without this step, a rule meant for one log could match unrelated events.

use aegis_core::Event;
use rsigma_parser::LogSource;

const SECURITY: &str = "Security";
const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
const POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";

/// One channel, optionally limited to certain event IDs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Source {
    channel: &'static str,
    ids: &'static [u32],
}

const fn all(channel: &'static str) -> Source {
    Source { channel, ids: &[] }
}

const fn only(channel: &'static str, ids: &'static [u32]) -> Source {
    Source { channel, ids }
}

/// The events a rule may look at.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Target {
    pub(crate) label: &'static str,
    sources: Vec<Source>,
}

impl Target {
    pub(crate) fn accepts(&self, event: &Event) -> bool {
        self.sources.iter().any(|s| {
            s.channel.eq_ignore_ascii_case(&event.channel)
                && (s.ids.is_empty() || s.ids.contains(&event.event_id))
        })
    }

    /// Returns `None` when Aegis cannot tell which events the rule means.
    pub(crate) fn from_logsource(source: &LogSource) -> Option<Self> {
        if !source.custom.is_empty()
            || source
                .product
                .as_deref()
                .is_some_and(|p| !p.eq_ignore_ascii_case("windows"))
        {
            return None;
        }
        // A rule naming both must satisfy both, which these simple tables
        // cannot express, so it is reported as unsupported.
        match (source.category.as_deref(), source.service.as_deref()) {
            (Some(category), None) => from_category(category),
            (None, Some(service)) => from_service(service),
            _ => None,
        }
    }
}

fn from_category(category: &str) -> Option<Target> {
    let (label, sources) = match category {
        "process_creation" => (
            "Process creation (Security 4688 or Sysmon 1)",
            vec![only(SECURITY, &[4688]), only(SYSMON, &[1])],
        ),
        "ps_script" => (
            "PowerShell script blocks (event 4104)",
            vec![only(POWERSHELL, &[4104])],
        ),
        "ps_module" => (
            "PowerShell modules (event 4103)",
            vec![only(POWERSHELL, &[4103])],
        ),
        "network_connection" => ("Sysmon network connections", vec![only(SYSMON, &[3])]),
        "driver_load" => ("Sysmon driver loads", vec![only(SYSMON, &[6])]),
        "image_load" => ("Sysmon image loads", vec![only(SYSMON, &[7])]),
        "create_remote_thread" => ("Sysmon remote threads", vec![only(SYSMON, &[8])]),
        "process_access" => ("Sysmon process access", vec![only(SYSMON, &[10])]),
        "file_event" => ("Sysmon file creation", vec![only(SYSMON, &[11])]),
        "registry_add" => ("Sysmon registry keys", vec![only(SYSMON, &[12])]),
        "registry_set" => ("Sysmon registry values", vec![only(SYSMON, &[13])]),
        "registry_event" => ("Sysmon registry events", vec![only(SYSMON, &[12, 13, 14])]),
        "dns_query" => ("Sysmon DNS queries", vec![only(SYSMON, &[22])]),
        _ => return None,
    };
    Some(Target { label, sources })
}

fn from_service(service: &str) -> Option<Target> {
    let (label, channel) = match service {
        "security" => ("Security log", SECURITY),
        "system" => ("System log", "System"),
        "application" => ("Application log", "Application"),
        "sysmon" => ("Sysmon log", SYSMON),
        "powershell" => ("PowerShell operational log", POWERSHELL),
        "powershell-classic" => ("Windows PowerShell log", "Windows PowerShell"),
        "windefend" => (
            "Microsoft Defender log",
            "Microsoft-Windows-Windows Defender/Operational",
        ),
        "taskscheduler" => (
            "Task Scheduler log",
            "Microsoft-Windows-TaskScheduler/Operational",
        ),
        "terminalservices-localsessionmanager" => (
            "Remote Desktop session log",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        ),
        "firewall-as" => (
            "Windows Firewall log",
            "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
        ),
        "bits-client" => (
            "BITS client log",
            "Microsoft-Windows-Bits-Client/Operational",
        ),
        "wmi" => (
            "WMI activity log",
            "Microsoft-Windows-WMI-Activity/Operational",
        ),
        _ => return None,
    };
    Some(Target {
        label,
        sources: vec![all(channel)],
    })
}
