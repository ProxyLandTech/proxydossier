//! Normalisation and value checks shared by plan building and (later) editing.

use unicode_normalization::UnicodeNormalization;

/// NFKC, lowercase, whitespace collapsed to single spaces, trimmed. Used for sort keys and for
/// duplicate detection of names and aliases.
pub fn norm_text(s: &str) -> String {
    let folded: String = s.nfkc().collect::<String>().to_lowercase();
    folded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap =
                (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

/// `YYYY`, `YYYY-MM` or `YYYY-MM-DD`, a real calendar date.
pub fn valid_partial_date(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    let num = |p: &str, len: usize| -> Option<u32> {
        (p.len() == len && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse().ok())
            .flatten()
    };
    match parts.as_slice() {
        [y] => num(y, 4).is_some_and(|y| y >= 1),
        [y, m] => {
            num(y, 4).is_some_and(|y| y >= 1) && num(m, 2).is_some_and(|m| (1..=12).contains(&m))
        }
        [y, m, d] => match (num(y, 4), num(m, 2), num(d, 2)) {
            (Some(y), Some(m), Some(d)) => {
                y >= 1 && (1..=12).contains(&m) && d >= 1 && d <= days_in_month(y, m)
            }
            _ => false,
        },
        _ => false,
    }
}

/// Check a custom-field value against its declared type. Returns a static reason on failure
/// (never the value).
pub fn check_value(value_type: &str, value: &str) -> Result<(), &'static str> {
    if value.trim().is_empty() {
        return Err("value is empty");
    }
    let max = if value_type == "long_text" {
        20_000
    } else {
        2000
    };
    if value.chars().count() > max && value_type != "json" {
        return Err("value is too long");
    }
    if value
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err("value contains control characters");
    }
    match value_type {
        "text" | "long_text" | "choice" => Ok(()),
        "person" => uuid::Uuid::parse_str(value)
            .map(|_| ())
            .map_err(|_| "select a person in this vault"),
        "email" => {
            let v = value.trim();
            let (local, domain) = v.split_once('@').ok_or("not an email address")?;
            if v.len() > 254
                || local.is_empty()
                || domain.contains('@')
                || !domain.contains('.')
                || domain.starts_with('.')
                || domain.ends_with('.')
                || v.chars().any(char::is_whitespace)
            {
                return Err("not an email address");
            }
            Ok(())
        }
        "phone" => {
            let v = value.trim();
            let body = v.strip_prefix('+').unwrap_or(v);
            if !body
                .chars()
                .all(|c| c.is_ascii_digit() || " -().".contains(c))
            {
                return Err("not a phone number");
            }
            let digits = body.chars().filter(char::is_ascii_digit).count();
            if (5..=15).contains(&digits) {
                Ok(())
            } else {
                Err("not a phone number")
            }
        }
        "url" => {
            let v = value.trim();
            let rest = v
                .strip_prefix("https://")
                .or_else(|| v.strip_prefix("http://"))
                .ok_or("url must start with http:// or https://")?;
            let host = rest.split(['/', '?', '#']).next().unwrap_or("");
            if host.is_empty() || v.chars().any(char::is_whitespace) {
                return Err("not a valid url");
            }
            Ok(())
        }
        "date" => {
            if valid_partial_date(value.trim()) {
                Ok(())
            } else {
                Err("not a valid date (YYYY, YYYY-MM or YYYY-MM-DD)")
            }
        }
        "number" => match value.trim().parse::<f64>() {
            Ok(n) if n.is_finite() => Ok(()),
            _ => Err("not a number"),
        },
        "bool" => match value.trim().to_lowercase().as_str() {
            "true" | "false" | "yes" | "no" | "1" | "0" => Ok(()),
            _ => Err("not true/false"),
        },
        "json" => {
            if value.len() > 10_000 {
                return Err("json is too long");
            }
            serde_json::from_str::<serde_json::Value>(value)
                .map(|_| ())
                .map_err(|_| "not valid json")
        }
        _ => Err("unknown field type"),
    }
}

/// The deduplication key for a value of the given type. Call only after [`check_value`].
pub fn norm_value(value_type: &str, value: &str) -> String {
    let v = value.trim();
    match value_type {
        "email" | "url" => norm_text(v).trim_end_matches('/').to_string(),
        "phone" => {
            let plus = v.starts_with('+');
            let digits: String = v.chars().filter(char::is_ascii_digit).collect();
            if plus { format!("+{digits}") } else { digits }
        }
        "bool" => match v.to_lowercase().as_str() {
            "true" | "yes" | "1" => "true".into(),
            _ => "false".into(),
        },
        "number" => v
            .parse::<f64>()
            .map(|n| n.to_string())
            .unwrap_or_else(|_| norm_text(v)),
        "json" => serde_json::from_str::<serde_json::Value>(v)
            .map(|j| j.to_string())
            .unwrap_or_else(|_| norm_text(v)),
        "date" => v.to_string(),
        "choice" => value.nfc().collect(),
        "person" => uuid::Uuid::parse_str(v)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| v.to_string()),
        _ => norm_text(v),
    }
}

/// Tag names: letters, digits, `_ . / -`, 1–64 chars (the schema CHECK, plus a length cap).
pub fn valid_tag(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
}

/// Registry keys (field keys, edge-type keys): lowercase start, `[a-z0-9_.]`.
pub fn valid_key(s: &str) -> bool {
    s.len() <= 64
        && s.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_real_calendar_dates() {
        for ok in ["1984", "1984-06", "1984-06-30", "2024-02-29", "0001"] {
            assert!(valid_partial_date(ok), "{ok}");
        }
        for bad in [
            "",
            "84",
            "1984-6",
            "1984-13",
            "1984-00",
            "2023-02-29",
            "1984-04-31",
            "1984-06-00",
            "1984/06",
            "1984-06-30x",
            "abcd",
            "1984-06-30-01",
            " 1984",
            "0000",
        ] {
            assert!(!valid_partial_date(bad), "{bad}");
        }
    }

    #[test]
    fn names_fold_width_case_and_space() {
        assert_eq!(norm_text("  Ｊane   Q.\tExample "), "jane q. example");
        assert_eq!(norm_text("JOSÉ"), norm_text("josé"));
    }

    #[test]
    fn value_types_accept_and_reject() {
        assert!(check_value("email", "jane@example.org").is_ok());
        for bad in ["jane", "a@b", "a@@b.c", "@b.c", "a b@c.d", "a@.c.d"] {
            assert!(check_value("email", bad).is_err(), "{bad}");
        }
        assert!(check_value("phone", "+1 (555) 010-0100").is_ok());
        assert!(check_value("phone", "555-0100").is_ok());
        assert!(check_value("phone", "12").is_err());
        assert!(check_value("phone", "call me").is_err());
        assert!(check_value("url", "https://example.org/a?b=1").is_ok());
        assert!(check_value("url", "javascript:alert(1)").is_err());
        assert!(check_value("url", "https://").is_err());
        assert!(check_value("url", "https://exa mple.org").is_err());
        assert!(check_value("date", "1984-06").is_ok());
        assert!(check_value("date", "June 1984").is_err());
        assert!(check_value("number", "3.5").is_ok());
        assert!(check_value("number", "NaN").is_err());
        assert!(check_value("number", "inf").is_err());
        assert!(check_value("bool", "Yes").is_ok());
        assert!(check_value("bool", "maybe").is_err());
        assert!(check_value("json", "{\"a\":1}").is_ok());
        assert!(check_value("json", "{a:1}").is_err());
        assert!(check_value("text", "   ").is_err());
        assert!(check_value("text", "bad\u{1b}[31m").is_err());
        assert!(check_value("mystery", "x").is_err());
    }

    #[test]
    fn dedupe_keys_ignore_formatting() {
        assert_eq!(norm_value("phone", "+1 (555) 010-0100"), "+15550100100");
        assert_eq!(norm_value("phone", "555 0100"), "5550100");
        assert_eq!(
            norm_value("email", " Jane@Example.ORG "),
            "jane@example.org"
        );
        assert_eq!(
            norm_value("url", "https://Example.org/"),
            "https://example.org"
        );
        assert_eq!(norm_value("bool", "YES"), "true");
        assert_eq!(norm_value("json", "{ \"a\" : 1 }"), "{\"a\":1}");
    }

    #[test]
    fn tag_and_key_syntax() {
        assert!(valid_tag("case-2026-014") && valid_tag("a/b_c.d"));
        assert!(
            !valid_tag("")
                && !valid_tag("has space")
                && !valid_tag("é")
                && !valid_tag(&"a".repeat(65))
        );
        assert!(valid_key("job_title") && valid_key("a.b"));
        assert!(!valid_key("Job") && !valid_key("1a") && !valid_key("a-b") && !valid_key(""));
    }
}
