use crate::GovernorError;
use serde::{Deserialize, Deserializer};

/// Parses a human-friendly duration string into whole seconds.
///
/// Accepts plain integers (interpreted as seconds, e.g. `"600"`), single units
/// (`"15s"`, `"10m"`, `"2h"`, `"1d"`), or compound expressions (`"1h30m"`, `"2m15s"`).
pub fn parse_duration_secs(input: &str) -> Result<u64, GovernorError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(GovernorError::InvalidDuration(input.to_string()));
    }
    if let Ok(plain) = trimmed.parse::<u64>() {
        return Ok(plain);
    }

    let mut total: u64 = 0;
    let mut num_buf = String::new();
    let mut saw_unit = false;

    for ch in trimmed.chars() {
        if ch.is_ascii_digit() {
            num_buf.push(ch);
        } else if ch.is_ascii_alphabetic() {
            if num_buf.is_empty() {
                return Err(GovernorError::InvalidDuration(input.to_string()));
            }
            let value: u64 = num_buf
                .parse()
                .map_err(|_| GovernorError::InvalidDuration(input.to_string()))?;
            num_buf.clear();
            let mult: u64 = match ch.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                _ => return Err(GovernorError::InvalidDuration(input.to_string())),
            };
            let part = value
                .checked_mul(mult)
                .ok_or_else(|| GovernorError::InvalidDuration(input.to_string()))?;
            total = total
                .checked_add(part)
                .ok_or_else(|| GovernorError::InvalidDuration(input.to_string()))?;
            saw_unit = true;
        } else if ch.is_ascii_whitespace() {
            continue;
        } else {
            return Err(GovernorError::InvalidDuration(input.to_string()));
        }
    }

    if !num_buf.is_empty() || !saw_unit {
        return Err(GovernorError::InvalidDuration(input.to_string()));
    }

    Ok(total)
}

/// Formats a non-negative duration in seconds into a compact human-readable form (e.g. `42s`, `3m12s`, `1h05m`).
pub fn format_duration_compact(secs: i64) -> String {
    if secs <= 0 {
        return "0s".to_string();
    }
    let secs = secs as u64;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{m}m")
        } else {
            format!("{m}m{s:02}s")
        }
    } else {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h{m:02}m")
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DurationValue {
    Seconds(u64),
    Text(String),
}

pub(crate) fn deserialize_duration_secs<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    match DurationValue::deserialize(deserializer)? {
        DurationValue::Seconds(s) => Ok(s),
        DurationValue::Text(text) => parse_duration_secs(&text).map_err(serde::de::Error::custom),
    }
}

pub(crate) fn deserialize_opt_duration_secs<'de, D>(
    deserializer: D,
) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<DurationValue>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(DurationValue::Seconds(s)) => Ok(Some(s)),
        Some(DurationValue::Text(text)) => parse_duration_secs(&text)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_duration_formats() {
        assert_eq!(parse_duration_secs("600").unwrap(), 600);
        assert_eq!(parse_duration_secs("15s").unwrap(), 15);
        assert_eq!(parse_duration_secs("10m").unwrap(), 600);
        assert_eq!(parse_duration_secs("1h").unwrap(), 3600);
        assert_eq!(parse_duration_secs("1h30m").unwrap(), 5400);
        assert_eq!(parse_duration_secs("2m15s").unwrap(), 135);
        assert_eq!(parse_duration_secs("1d").unwrap(), 86400);
        assert!(parse_duration_secs("").is_err());
        assert!(parse_duration_secs("10x").is_err());
        assert!(parse_duration_secs("m10").is_err());
        assert!(parse_duration_secs("10m5").is_err());
    }

    #[test]
    fn formats_compact_durations() {
        assert_eq!(format_duration_compact(0), "0s");
        assert_eq!(format_duration_compact(-5), "0s");
        assert_eq!(format_duration_compact(42), "42s");
        assert_eq!(format_duration_compact(120), "2m");
        assert_eq!(format_duration_compact(125), "2m05s");
        assert_eq!(format_duration_compact(3600), "1h");
        assert_eq!(format_duration_compact(3900), "1h05m");
    }
}
