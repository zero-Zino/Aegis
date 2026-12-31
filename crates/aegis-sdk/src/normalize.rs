//! Turns the JSON forms of a Windows event into an [`Event`].

use std::collections::BTreeMap;

use aegis_core::Event;
use serde_json::{Map, Value};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

const MAX_FIELDS: usize = 256;
const MAX_VALUE_CHARS: usize = 32 * 1024;
const MAX_DEPTH: usize = 8;

/// Accepts `{"Event": {"System": …, "EventData": …}}`, as written by common
/// EVTX converters, and the flat form
/// `{"time", "channel", "event_id", "provider", "computer", "record", "fields"}`.
pub(crate) fn event(value: &Value, source: usize, fallback: u64) -> Result<Event, &'static str> {
    let root = value.as_object().ok_or("not a JSON object")?;
    let mut event = match root.get("Event").and_then(Value::as_object) {
        Some(nested) => from_nested(nested)?,
        None => from_flat(root)?,
    };
    event.source = source;
    if event.record == 0 {
        event.record = fallback;
    }
    if event.channel.is_empty() {
        return Err("the channel is missing");
    }
    Ok(event)
}

fn from_nested(root: &Map<String, Value>) -> Result<Event, &'static str> {
    let system = root
        .get("System")
        .and_then(Value::as_object)
        .ok_or("the System section is missing")?;
    let mut fields = BTreeMap::new();
    for section in ["EventData", "UserData"] {
        if let Some(value) = root.get(section) {
            collect(value, None, 0, &mut fields);
        }
    }
    Ok(Event {
        source: 0,
        record: system
            .get("EventRecordID")
            .and_then(text)
            .and_then(|t| t.parse().ok())
            .unwrap_or(0),
        time: system
            .get("TimeCreated")
            .and_then(|t| attribute(t, "SystemTime").or_else(|| text(t)))
            .and_then(|t| parse_time(&t)),
        channel: system.get("Channel").and_then(text).unwrap_or_default(),
        provider: system
            .get("Provider")
            .and_then(|p| attribute(p, "Name").or_else(|| text(p)))
            .unwrap_or_default(),
        event_id: system
            .get("EventID")
            .and_then(text)
            .and_then(|t| t.parse().ok())
            .ok_or("the event ID is missing or invalid")?,
        computer: system.get("Computer").and_then(text).unwrap_or_default(),
        fields,
    })
}

fn from_flat(root: &Map<String, Value>) -> Result<Event, &'static str> {
    let get = |name: &str| root.get(name).and_then(text);
    let mut fields = BTreeMap::new();
    if let Some(value) = root.get("fields") {
        collect(value, None, 0, &mut fields);
    }
    Ok(Event {
        source: 0,
        record: get("record").and_then(|t| t.parse().ok()).unwrap_or(0),
        time: get("time").and_then(|t| parse_time(&t)),
        channel: get("channel").unwrap_or_default(),
        provider: get("provider").unwrap_or_default(),
        event_id: get("event_id")
            .and_then(|t| t.parse().ok())
            .ok_or("the event ID is missing or invalid")?,
        computer: get("computer").unwrap_or_default(),
        fields,
    })
}

/// Flattens event data into name/value pairs, keeping the innermost name.
fn collect(value: &Value, name: Option<&str>, depth: usize, out: &mut BTreeMap<String, String>) {
    if depth > MAX_DEPTH || out.len() >= MAX_FIELDS {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, inner) in map {
                match key.as_str() {
                    // XML attributes such as namespaces carry no event data.
                    "#attributes" => {}
                    "#text" => collect(inner, name, depth + 1, out),
                    _ => collect(inner, Some(key), depth + 1, out),
                }
            }
        }
        Value::Array(items) => {
            // Unnamed values have only a position: Data1, Data2, …
            let name = name.unwrap_or("Data");
            for (index, item) in items.iter().enumerate() {
                collect(item, Some(&format!("{name}{}", index + 1)), depth + 1, out);
            }
        }
        _ => {
            if let (Some(name), Some(text)) = (name, text(value)) {
                insert(name, text, out);
            }
        }
    }
}

fn insert(name: &str, value: String, out: &mut BTreeMap<String, String>) {
    let value = match value.char_indices().nth(MAX_VALUE_CHARS) {
        Some((end, _)) => format!("{}…", &value[..end]),
        None => value,
    };
    // Keep both values when a name repeats, rather than losing one.
    let mut key = name.to_owned();
    let mut suffix = 2;
    while out.contains_key(&key) {
        key = format!("{name}_{suffix}");
        suffix += 1;
    }
    out.insert(key, value);
}

fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Object(map) => map.get("#text").and_then(text),
        Value::Null | Value::Array(_) => None,
    }
}

fn attribute(value: &Value, name: &str) -> Option<String> {
    value.get("#attributes")?.get(name).and_then(text)
}

fn parse_time(text: &str) -> Option<OffsetDateTime> {
    let text = text.trim().replacen(' ', "T", 1);
    OffsetDateTime::parse(&text, &Rfc3339)
        // Windows records UTC, and some converters leave out the marker.
        .or_else(|_| OffsetDateTime::parse(&format!("{text}Z"), &Rfc3339))
        .ok()
        .and_then(|t| t.checked_to_offset(UtcOffset::UTC))
        // Only four-digit years can be written back.
        .filter(|t| (0..=9999).contains(&t.year()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use time::macros::datetime;

    use super::*;

    #[test]
    fn reads_the_nested_form() {
        let value = json!({"Event": {
            "#attributes": {"xmlns": "x"},
            "System": {
                "Provider": {"#attributes": {"Name": "Service Control Manager"}},
                "EventID": {"#attributes": {"Qualifiers": 16384}, "#text": 7045},
                "TimeCreated": {"#attributes": {"SystemTime": "2026-12-31T10:00:00.5Z"}},
                "EventRecordID": 12, "Channel": "System", "Computer": "PC"
            },
            "EventData": {"ServiceName": "Demo", "Empty": null}
        }});
        let event = event(&value, 3, 99).unwrap();
        assert_eq!((event.source, event.record, event.event_id), (3, 12, 7045));
        assert_eq!(event.provider, "Service Control Manager");
        assert_eq!(event.time, Some(datetime!(2026-12-31 10:00:00.5 UTC)));
        assert_eq!(event.fields, [("ServiceName".into(), "Demo".into())].into());
    }

    #[test]
    fn reads_user_data_and_unnamed_values() {
        let cleared = json!({"Event": {
            "System": {"EventID": 1102, "Channel": "Security"},
            "UserData": {"LogFileCleared": {"#attributes": {"xmlns": "x"}, "SubjectUserName": "jdoe"}}
        }});
        assert_eq!(
            event(&cleared, 0, 7).unwrap().fields["SubjectUserName"],
            "jdoe"
        );
        assert_eq!(event(&cleared, 0, 7).unwrap().record, 7);
        let unnamed = json!({"Event": {
            "System": {"EventID": 1, "Channel": "Application"},
            "EventData": {"Data": {"#text": ["a", "b"]}}
        }});
        let fields = event(&unnamed, 0, 1).unwrap().fields;
        assert_eq!(
            (fields["Data1"].as_str(), fields["Data2"].as_str()),
            ("a", "b")
        );
    }

    #[test]
    fn rejects_values_that_are_not_events() {
        for value in [
            json!(1),
            json!([]),
            json!({}),
            json!({"Event": {}}),
            json!({"event_id": 1}),
            json!({"event_id": -1, "channel": "System"}),
            json!({"event_id": "x", "channel": "System"}),
        ] {
            assert!(event(&value, 0, 1).is_err(), "accepted {value}");
        }
    }

    #[test]
    fn times_are_converted_to_utc_and_bad_times_are_dropped() {
        let expected = Some(datetime!(2026-12-31 10:00 UTC));
        for text in [
            "2026-12-31T10:00:00Z",
            "2026-12-31 10:00:00",
            "2026-12-31T12:00:00+02:00",
        ] {
            assert_eq!(parse_time(text), expected, "{text}");
        }
        for text in ["", "yesterday", "0000-01-01T00:00:00+23:00"] {
            assert_eq!(parse_time(text), None, "{text}");
        }
    }
}
