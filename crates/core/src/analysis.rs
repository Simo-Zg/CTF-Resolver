use crate::error::{Error, ErrorKind, Result};
use crate::redaction::redact;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

const MAX_PATTERN_COUNT: usize = 16;
const MAX_PATTERN_LENGTH: usize = 256;
const MAX_SINGLE_STRING_BYTES: usize = 4096;

#[derive(Clone, Debug)]
pub struct AnalysisLimits {
    pub min_string_length: usize,
    pub max_strings_bytes: usize,
}

impl Default for AnalysisLimits {
    fn default() -> Self {
        Self {
            min_string_length: 4,
            max_strings_bytes: 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisResult {
    pub file_type: String,
    pub strings: Vec<String>,
    pub strings_truncated: bool,
    pub flag_candidates: Vec<String>,
}

#[must_use]
pub fn default_flag_patterns() -> Vec<String> {
    vec![r"(?i)\bflag\{[ -~]{1,200}\}".to_owned()]
}

/// Compiles user-configurable, bounded flag patterns.
///
/// # Errors
///
/// Returns a policy error when the pattern count, length, syntax, or compiled
/// regex size exceeds the configured safety bounds.
pub fn compile_flag_patterns(patterns: &[String]) -> Result<Vec<Regex>> {
    if patterns.is_empty() {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "at least one flag pattern is required",
        ));
    }
    if patterns.len() > MAX_PATTERN_COUNT {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            format!("at most {MAX_PATTERN_COUNT} flag patterns are allowed"),
        ));
    }
    patterns
        .iter()
        .map(|pattern| {
            if pattern.is_empty() || pattern.len() > MAX_PATTERN_LENGTH {
                return Err(Error::new(
                    ErrorKind::PolicyDenied,
                    format!("flag patterns must contain 1 to {MAX_PATTERN_LENGTH} bytes"),
                ));
            }
            RegexBuilder::new(pattern)
                .size_limit(1024 * 1024)
                .build()
                .map_err(|source| {
                    Error::with_source(
                        ErrorKind::PolicyDenied,
                        "flag pattern is invalid or too complex",
                        source,
                    )
                })
        })
        .collect()
}

/// Performs built-in, read-only file type, printable string, and flag scans.
///
/// # Errors
///
/// Returns an error when the preserved artifact cannot be read or when the
/// requested analysis limits are outside the permitted bounds.
pub fn analyze_file(
    path: impl AsRef<Path>,
    limits: &AnalysisLimits,
    flag_patterns: &[Regex],
) -> Result<AnalysisResult> {
    if limits.min_string_length == 0
        || limits.min_string_length > MAX_SINGLE_STRING_BYTES
        || limits.max_strings_bytes == 0
        || limits.max_strings_bytes > 16 * 1024 * 1024
    {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "analysis string limits are outside the permitted bounds",
        ));
    }

    let path = path.as_ref();
    let mut header = [0_u8; 512];
    let mut file = File::open(path).map_err(|source| {
        Error::with_source(
            ErrorKind::InvalidArtifact,
            "preserved artifact could not be opened",
            source,
        )
    })?;
    let header_len = file.read(&mut header).map_err(|source| {
        Error::with_source(
            ErrorKind::InvalidArtifact,
            "could not inspect artifact header",
            source,
        )
    })?;
    let file_type = detect_file_type(&header[..header_len]).to_owned();
    drop(file);

    let file = File::open(path).map_err(|source| {
        Error::with_source(
            ErrorKind::InvalidArtifact,
            "preserved artifact could not be reopened",
            source,
        )
    })?;
    let mut reader = BufReader::new(file);
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut current = Vec::new();
    let mut strings = Vec::new();
    let mut output_bytes = 0_usize;
    let mut strings_truncated = false;

    loop {
        let read = reader.read(&mut buffer).map_err(|source| {
            Error::with_source(
                ErrorKind::InvalidArtifact,
                "artifact string scan was interrupted",
                source,
            )
        })?;
        if read == 0 {
            flush_string(
                &mut current,
                limits,
                &mut strings,
                &mut output_bytes,
                &mut strings_truncated,
            );
            break;
        }
        for byte in &buffer[..read] {
            if is_safe_printable(*byte) {
                if current.len() < MAX_SINGLE_STRING_BYTES {
                    current.push(*byte);
                }
            } else {
                flush_string(
                    &mut current,
                    limits,
                    &mut strings,
                    &mut output_bytes,
                    &mut strings_truncated,
                );
            }
        }
    }

    let mut candidates = BTreeSet::new();
    for string in &strings {
        for pattern in flag_patterns {
            for candidate in pattern.find_iter(string) {
                candidates.insert(redact(candidate.as_str()));
            }
        }
    }

    Ok(AnalysisResult {
        file_type,
        strings,
        strings_truncated,
        flag_candidates: candidates.into_iter().collect(),
    })
}

fn flush_string(
    current: &mut Vec<u8>,
    limits: &AnalysisLimits,
    strings: &mut Vec<String>,
    output_bytes: &mut usize,
    truncated: &mut bool,
) {
    if current.len() >= limits.min_string_length {
        if let Ok(value) = std::str::from_utf8(current) {
            let value = redact(value);
            if output_bytes.saturating_add(value.len()) <= limits.max_strings_bytes {
                *output_bytes += value.len();
                strings.push(value);
            } else {
                *truncated = true;
            }
        }
    }
    current.clear();
}

const fn is_safe_printable(byte: u8) -> bool {
    matches!(byte, b' '..=b'~')
}

#[must_use]
pub fn detect_file_type(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"\x7fELF") {
        "application/x-elf"
    } else if bytes.starts_with(b"MZ") {
        "application/vnd.microsoft.portable-executable"
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        "image/jpeg"
    } else if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        "application/zip"
    } else if bytes.starts_with(b"%PDF-") {
        "application/pdf"
    } else if bytes.starts_with(b"\x1f\x8b") {
        "application/gzip"
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE") {
        "audio/wav"
    } else if bytes
        .iter()
        .all(|byte| matches!(byte, b'\t' | b'\n' | b'\r' | b' '..=b'~'))
    {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::{
        analyze_file, compile_flag_patterns, default_flag_patterns, detect_file_type,
        AnalysisLimits,
    };
    use crate::ErrorKind;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn detects_known_headers_without_external_parser() {
        assert_eq!(detect_file_type(b"\x89PNG\r\n\x1a\nrest"), "image/png");
        assert_eq!(detect_file_type(b"\x7fELFrest"), "application/x-elf");
        assert_eq!(detect_file_type(b"hello\n"), "text/plain");
    }

    #[test]
    fn extracts_redacted_strings_and_flags() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("sample.bin");
        fs::write(
            &path,
            b"\0hello world\0token=do-not-log\0flag{journaled_evidence}\0",
        )
        .unwrap();
        let patterns = compile_flag_patterns(&default_flag_patterns()).unwrap();
        let result = analyze_file(&path, &AnalysisLimits::default(), &patterns).unwrap();
        assert!(result.strings.iter().any(|value| value == "hello world"));
        assert!(!result
            .strings
            .iter()
            .any(|value| value.contains("do-not-log")));
        assert_eq!(
            result.flag_candidates,
            vec!["flag{journaled_evidence}".to_owned()]
        );
    }

    #[test]
    fn rejects_oversized_or_malformed_pattern_configuration() {
        let too_many = vec!["x".to_owned(); 17];
        assert_eq!(
            compile_flag_patterns(&too_many).unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
        assert_eq!(
            compile_flag_patterns(&["(".to_owned()]).unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
    }
}
