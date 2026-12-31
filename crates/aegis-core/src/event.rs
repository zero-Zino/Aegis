use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// One normalized Windows event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Position of the source file in the case's source list.
    pub source: usize,
    /// Windows record number, or the line number when the log has none.
    pub record: u64,
    /// When the event was recorded, in UTC. `None` when missing or unreadable.
    #[serde(with = "time::serde::rfc3339::option")]
    pub time: Option<OffsetDateTime>,
    /// Log channel, such as `Security`.
    pub channel: String,
    /// Component that wrote the event.
    pub provider: String,
    /// Windows event ID.
    pub event_id: u32,
    /// Computer that recorded the event.
    pub computer: String,
    /// Event-specific values.
    pub fields: BTreeMap<String, String>,
}

impl Event {
    /// Looks up an event value, including the common header values
    /// `Computer`, `Channel`, `EventID` and `Provider_Name`.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<String> {
        match name {
            "Computer" => Some(self.computer.clone()),
            "Channel" => Some(self.channel.clone()),
            "Provider_Name" => Some(self.provider.clone()),
            "EventID" => Some(self.event_id.to_string()),
            _ => self.fields.get(name).cloned(),
        }
    }
}
