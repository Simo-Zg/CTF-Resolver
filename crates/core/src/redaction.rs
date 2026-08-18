use regex::Regex;
use std::sync::OnceLock;

fn patterns() -> &'static [Regex] {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            r"(?i)\b(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]+",
            r"(?i)\b(api[_-]?key|token|password|secret)\s*[:=]\s*[^\s,;]+",
            r"\bAKIA[A-Z0-9]{16}\b",
            r"\bgh[pousr]_[A-Za-z0-9]{20,255}\b",
            r"\bsk-[A-Za-z0-9_-]{16,255}\b",
            r"(?i)\bhttps?://[^/\s:@]+:[^/\s@]+@",
        ]
        .into_iter()
        .map(|pattern| Regex::new(pattern).expect("built-in redaction regex must compile"))
        .collect()
    })
}

/// Redacts common credential forms without reading or logging environment values.
#[must_use]
pub fn redact(input: &str) -> String {
    let mut output = input.to_owned();
    for pattern in patterns() {
        output = pattern
            .replace_all(&output, |captures: &regex::Captures<'_>| {
                if captures.len() > 1 {
                    format!("{}[REDACTED]", captures.get(1).map_or("", |m| m.as_str()))
                } else if captures
                    .get(0)
                    .is_some_and(|m| m.as_str().starts_with("http"))
                {
                    let matched = captures.get(0).map_or("", |m| m.as_str());
                    let scheme_end = matched.find("://").map_or(0, |index| index + 3);
                    format!("{}[REDACTED]@", &matched[..scheme_end])
                } else {
                    "[REDACTED]".to_owned()
                }
            })
            .into_owned();
    }
    output
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn redacts_common_secret_shapes() {
        let input = "token=super-secret Authorization: Bearer abc.def password: hunter2";
        let redacted = redact(input);
        assert!(!redacted.contains("super-secret"));
        assert!(!redacted.contains("abc.def"));
        assert!(!redacted.contains("hunter2"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn does_not_redact_normal_findings() {
        assert_eq!(
            redact("flag{deterministic_result}"),
            "flag{deterministic_result}"
        );
    }
}
