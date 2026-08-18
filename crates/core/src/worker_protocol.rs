//! Bounded, path-free messages for the dedicated out-of-process static worker.

use crate::analysis::{compile_flag_patterns, AnalysisLimits, AnalysisResult};
use crate::error::{Error, ErrorKind, Result};
use serde::{de, Deserialize, Deserializer, Serialize};
use uuid::Uuid;

pub const WORKER_PROTOCOL_VERSION: &str = "ctf-resolver.worker/2";
pub const WORKER_SYSCALL_POLICY_VERSION: &str = "ctf-resolver.seccomp-deny/1";
pub const MAX_WORKER_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_WORKER_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_WORKER_FINDINGS: usize = 10_000;
pub const MAX_WORKER_ARTIFACT_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_WORKER_STRINGS_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROBLEM_BYTES: usize = 8 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct ArtifactId(String);

impl ArtifactId {
    /// Creates an artifact identifier from a lowercase SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns a policy denial unless the value is exactly `sha256:` followed
    /// by 64 lowercase hexadecimal characters.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        let digest = value.strip_prefix("sha256:").ok_or_else(|| {
            Error::new(
                ErrorKind::PolicyDenied,
                "worker artifact id must use the sha256 scheme",
            )
        })?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::new(
                ErrorKind::PolicyDenied,
                "worker artifact id must contain exactly 64 lowercase hexadecimal digits",
            ));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ArtifactId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(value).map_err(de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerAction {
    AnalyzeStatic,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPolicy {
    None,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactReference {
    pub id: ArtifactId,
    pub size: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaticAnalysisConfig {
    pub min_string_length: usize,
    pub max_strings_bytes: usize,
    pub flag_patterns: Vec<String>,
}

impl StaticAnalysisConfig {
    /// Validates the worker's bounded deterministic-analysis configuration.
    ///
    /// # Errors
    ///
    /// Returns a policy denial for invalid string limits or flag patterns.
    pub fn validate(&self) -> Result<()> {
        if self.min_string_length == 0
            || self.min_string_length > 4096
            || self.max_strings_bytes == 0
            || self.max_strings_bytes > MAX_WORKER_STRINGS_BYTES
        {
            return Err(policy_error(
                "sandboxed analysis string limits are outside the permitted bounds",
            ));
        }
        compile_flag_patterns(&self.flag_patterns)?;
        Ok(())
    }

    #[must_use]
    pub const fn limits(&self) -> AnalysisLimits {
        AnalysisLimits {
            min_string_length: self.min_string_length,
            max_strings_bytes: self.max_strings_bytes,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerLimits {
    pub timeout_ms: u64,
    pub memory_bytes: u64,
    pub max_output_bytes: u64,
    pub max_findings: usize,
    pub network: NetworkPolicy,
}

impl WorkerLimits {
    /// Validates every independently enforced worker resource bound.
    ///
    /// # Errors
    ///
    /// Returns a policy denial when any limit is outside the protocol range.
    pub fn validate(&self) -> Result<()> {
        if !(1..=300_000).contains(&self.timeout_ms) {
            return Err(policy_error(
                "worker timeout must be between 1 and 300000 ms",
            ));
        }
        if !(16 * 1024 * 1024..=4 * 1024 * 1024 * 1024).contains(&self.memory_bytes) {
            return Err(policy_error(
                "worker memory limit must be between 16 MiB and 4 GiB",
            ));
        }
        if !(1..=MAX_WORKER_OUTPUT_BYTES).contains(&self.max_output_bytes) {
            return Err(policy_error(
                "worker output limit must be between 1 byte and 16 MiB",
            ));
        }
        if !(1..=MAX_WORKER_FINDINGS).contains(&self.max_findings) {
            return Err(policy_error(
                "worker finding limit must be between 1 and 10000",
            ));
        }
        Ok(())
    }
}

impl Default for WorkerLimits {
    fn default() -> Self {
        Self {
            timeout_ms: 30_000,
            memory_bytes: 256 * 1024 * 1024,
            max_output_bytes: 1024 * 1024,
            max_findings: 1_000,
            network: NetworkPolicy::None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRequest {
    pub protocol: String,
    pub request_id: Uuid,
    pub action: WorkerAction,
    pub artifact: ArtifactReference,
    pub analysis: StaticAnalysisConfig,
    pub limits: WorkerLimits,
}

impl WorkerRequest {
    /// Constructs a valid request without accepting a filesystem path.
    ///
    /// # Errors
    ///
    /// Returns a policy denial when resource limits are invalid.
    pub fn new(
        artifact_id: ArtifactId,
        artifact_size: u64,
        analysis: StaticAnalysisConfig,
        limits: WorkerLimits,
    ) -> Result<Self> {
        limits.validate()?;
        analysis.validate()?;
        if artifact_size > MAX_WORKER_ARTIFACT_BYTES {
            return Err(policy_error(
                "worker artifact exceeds the 1 GiB protocol limit",
            ));
        }
        Ok(Self {
            protocol: WORKER_PROTOCOL_VERSION.to_owned(),
            request_id: Uuid::new_v4(),
            action: WorkerAction::AnalyzeStatic,
            artifact: ArtifactReference {
                id: artifact_id,
                size: artifact_size,
            },
            analysis,
            limits,
        })
    }

    /// Validates the protocol version and all request bounds.
    ///
    /// # Errors
    ///
    /// Returns a policy denial for unsupported versions or invalid limits.
    pub fn validate(&self) -> Result<()> {
        if self.protocol != WORKER_PROTOCOL_VERSION {
            return Err(policy_error(format!(
                "unsupported worker protocol {}; expected {WORKER_PROTOCOL_VERSION}",
                self.protocol
            )));
        }
        if self.artifact.size > MAX_WORKER_ARTIFACT_BYTES {
            return Err(policy_error(
                "worker artifact exceeds the 1 GiB protocol limit",
            ));
        }
        self.analysis.validate()?;
        self.limits.validate()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerOutcome {
    Succeeded,
    Failed,
    Denied,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerStaticResult {
    pub analysis: AnalysisResult,
    pub findings_truncated: bool,
    pub syscall_policy: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerResponse {
    pub protocol: String,
    pub request_id: Uuid,
    pub outcome: WorkerOutcome,
    pub result: Option<WorkerStaticResult>,
    pub problem: Option<String>,
}

impl WorkerResponse {
    /// Validates an untrusted worker response against its originating request.
    ///
    /// # Errors
    ///
    /// Returns a policy denial for version or request mismatches, excessive
    /// findings, malformed analysis text, or inconsistent outcome fields.
    pub fn validate(&self, request: &WorkerRequest) -> Result<()> {
        request.validate()?;
        if self.protocol != WORKER_PROTOCOL_VERSION {
            return Err(policy_error("worker response uses an unsupported protocol"));
        }
        if self.request_id != request.request_id {
            return Err(policy_error("worker response request id does not match"));
        }
        match (&self.outcome, &self.result, &self.problem) {
            (WorkerOutcome::Succeeded, Some(result), None) => {
                validate_static_result(result, request)?;
            }
            (WorkerOutcome::Succeeded, _, _) => {
                return Err(policy_error(
                    "successful worker response requires a result and no problem",
                ));
            }
            (WorkerOutcome::Failed | WorkerOutcome::Denied, None, Some(problem))
                if !problem.is_empty()
                    && problem.len() <= MAX_PROBLEM_BYTES
                    && !problem.chars().any(char::is_control) => {}
            (WorkerOutcome::Failed | WorkerOutcome::Denied, _, _) => {
                return Err(policy_error(
                    "failed or denied worker response requires only a bounded problem",
                ));
            }
        }
        Ok(())
    }
}

/// Parses exactly one bounded JSON message from an untrusted worker-request channel.
///
/// # Errors
///
/// Returns a policy denial for empty, multiline, oversized, malformed, or
/// semantically invalid input.
pub fn parse_request_line(bytes: &[u8]) -> Result<WorkerRequest> {
    validate_message_shape(bytes, MAX_WORKER_REQUEST_BYTES, "worker request")?;
    let request: WorkerRequest = serde_json::from_slice(bytes).map_err(|source| {
        Error::with_source(
            ErrorKind::PolicyDenied,
            "worker request is malformed",
            source,
        )
    })?;
    request.validate()?;
    Ok(request)
}

/// Parses and validates exactly one bounded JSON response from an untrusted worker.
///
/// # Errors
///
/// Returns a policy denial when the message or its relationship to the request
/// violates the protocol.
pub fn parse_response_line(bytes: &[u8], request: &WorkerRequest) -> Result<WorkerResponse> {
    request.validate()?;
    let output_limit = usize::try_from(request.limits.max_output_bytes)
        .map_err(|_| policy_error("worker output limit is not supported on this platform"))?;
    validate_message_shape(bytes, output_limit, "worker response")?;
    let response: WorkerResponse = serde_json::from_slice(bytes).map_err(|source| {
        Error::with_source(
            ErrorKind::PolicyDenied,
            "worker response is malformed",
            source,
        )
    })?;
    response.validate(request)?;
    Ok(response)
}

fn validate_message_shape(bytes: &[u8], limit: usize, label: &str) -> Result<()> {
    if bytes.is_empty() || bytes.len() > limit || bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err(policy_error(format!(
            "{label} must be one non-empty JSON line within its byte limit"
        )));
    }
    Ok(())
}

fn validate_static_result(result: &WorkerStaticResult, request: &WorkerRequest) -> Result<()> {
    if result.syscall_policy != WORKER_SYSCALL_POLICY_VERSION {
        return Err(policy_error(
            "worker response did not attest the required syscall policy",
        ));
    }
    if !valid_file_type(&result.analysis.file_type) {
        return Err(policy_error(
            "worker response contains an unsupported file type",
        ));
    }
    let finding_count = result
        .analysis
        .strings
        .len()
        .saturating_add(result.analysis.flag_candidates.len());
    if finding_count > request.limits.max_findings {
        return Err(policy_error("worker response exceeds its finding limit"));
    }
    let string_bytes = result
        .analysis
        .strings
        .iter()
        .try_fold(0_usize, |total, value| total.checked_add(value.len()))
        .ok_or_else(|| policy_error("worker response string size overflow"))?;
    if string_bytes > request.analysis.max_strings_bytes {
        return Err(policy_error(
            "worker response exceeds its string byte limit",
        ));
    }
    for value in result
        .analysis
        .strings
        .iter()
        .chain(&result.analysis.flag_candidates)
    {
        if value.len() > 4096 || !value.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
            return Err(policy_error(
                "worker analysis values must be bounded printable ASCII",
            ));
        }
    }
    Ok(())
}

fn valid_file_type(value: &str) -> bool {
    matches!(
        value,
        "application/x-elf"
            | "application/vnd.microsoft.portable-executable"
            | "image/png"
            | "image/jpeg"
            | "application/zip"
            | "application/pdf"
            | "application/gzip"
            | "audio/wav"
            | "text/plain"
            | "application/octet-stream"
    )
}

fn policy_error(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::PolicyDenied, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request() -> WorkerRequest {
        WorkerRequest::new(
            ArtifactId::parse(format!("sha256:{}", "a".repeat(64))).unwrap(),
            12,
            StaticAnalysisConfig {
                min_string_length: 4,
                max_strings_bytes: 1024,
                flag_patterns: vec![r"flag\{[^}]+\}".to_owned()],
            },
            WorkerLimits::default(),
        )
        .unwrap()
    }

    fn result(strings: Vec<String>) -> WorkerStaticResult {
        WorkerStaticResult {
            analysis: AnalysisResult {
                file_type: "application/octet-stream".to_owned(),
                strings,
                strings_truncated: false,
                flag_candidates: vec![],
            },
            findings_truncated: false,
            syscall_policy: WORKER_SYSCALL_POLICY_VERSION.to_owned(),
        }
    }

    fn response(request: &WorkerRequest, result: WorkerStaticResult) -> WorkerResponse {
        WorkerResponse {
            protocol: WORKER_PROTOCOL_VERSION.to_owned(),
            request_id: request.request_id,
            outcome: WorkerOutcome::Succeeded,
            result: Some(result),
            problem: None,
        }
    }

    #[test]
    fn valid_request_round_trips_without_a_path() {
        let request = request();
        let encoded = serde_json::to_vec(&request).unwrap();
        let decoded = parse_request_line(&encoded).unwrap();
        assert_eq!(decoded, request);
        assert!(!String::from_utf8(encoded).unwrap().contains("path"));
    }

    #[test]
    fn rejects_traversal_and_noncanonical_artifact_ids() {
        let invalid = [
            "../../artifact".to_owned(),
            "sha512:artifact".to_owned(),
            "sha256:../artifact".to_owned(),
            format!("sha256:{}", "a".repeat(63)),
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}!", "a".repeat(63)),
        ];
        for value in invalid {
            assert_eq!(
                ArtifactId::parse(value).unwrap_err().kind(),
                ErrorKind::PolicyDenied
            );
        }
    }

    #[test]
    fn rejects_unknown_path_field_and_network_policy() {
        let request = request();
        let mut value = serde_json::to_value(request).unwrap();
        value["artifact"]["path"] = json!("../../host");
        assert_eq!(
            parse_request_line(&serde_json::to_vec(&value).unwrap())
                .unwrap_err()
                .kind(),
            ErrorKind::PolicyDenied
        );
        value["artifact"].as_object_mut().unwrap().remove("path");
        value["limits"]["network"] = json!("host");
        assert_eq!(
            parse_request_line(&serde_json::to_vec(&value).unwrap())
                .unwrap_err()
                .kind(),
            ErrorKind::PolicyDenied
        );
    }

    #[test]
    fn rejects_wrong_version() {
        let mut request = request();
        request.protocol = "ctf-resolver.worker/1".to_owned();
        assert_eq!(
            request.validate().unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
    }

    #[test]
    fn rejects_oversized_artifacts_and_analysis_configuration() {
        let mut request = request();
        request.artifact.size = MAX_WORKER_ARTIFACT_BYTES + 1;
        assert_eq!(
            request.validate().unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
        request.artifact.size = 1;
        request.analysis.max_strings_bytes = MAX_WORKER_STRINGS_BYTES + 1;
        assert_eq!(
            request.validate().unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
        request.analysis.max_strings_bytes = 1024;
        request.analysis.flag_patterns = vec!["(".to_owned()];
        assert_eq!(
            request.validate().unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
    }

    #[test]
    fn validates_every_resource_limit_boundary() {
        for limits in [
            WorkerLimits {
                timeout_ms: 1,
                memory_bytes: 16 * 1024 * 1024,
                max_output_bytes: 1,
                max_findings: 1,
                network: NetworkPolicy::None,
            },
            WorkerLimits {
                timeout_ms: 300_000,
                memory_bytes: 4 * 1024 * 1024 * 1024,
                max_output_bytes: MAX_WORKER_OUTPUT_BYTES,
                max_findings: MAX_WORKER_FINDINGS,
                network: NetworkPolicy::None,
            },
        ] {
            limits.validate().unwrap();
        }

        let invalid = [
            WorkerLimits {
                timeout_ms: 0,
                ..WorkerLimits::default()
            },
            WorkerLimits {
                timeout_ms: 300_001,
                ..WorkerLimits::default()
            },
            WorkerLimits {
                memory_bytes: 16 * 1024 * 1024 - 1,
                ..WorkerLimits::default()
            },
            WorkerLimits {
                memory_bytes: 4 * 1024 * 1024 * 1024 + 1,
                ..WorkerLimits::default()
            },
            WorkerLimits {
                max_output_bytes: 0,
                ..WorkerLimits::default()
            },
            WorkerLimits {
                max_output_bytes: MAX_WORKER_OUTPUT_BYTES + 1,
                ..WorkerLimits::default()
            },
            WorkerLimits {
                max_findings: 0,
                ..WorkerLimits::default()
            },
            WorkerLimits {
                max_findings: MAX_WORKER_FINDINGS + 1,
                ..WorkerLimits::default()
            },
        ];
        for limits in invalid {
            assert_eq!(
                limits.validate().unwrap_err().kind(),
                ErrorKind::PolicyDenied
            );
        }
    }

    #[test]
    fn rejects_empty_malformed_multiline_and_oversized_messages() {
        assert_eq!(
            parse_request_line(b"").unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
        assert_eq!(
            parse_request_line(b"not-json").unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
        assert_eq!(
            parse_request_line(b"{}\n{}").unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
        let oversized = vec![b' '; MAX_WORKER_REQUEST_BYTES + 1];
        assert_eq!(
            parse_request_line(&oversized).unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
    }

    #[test]
    fn response_must_match_request_and_finding_limit() {
        let mut request = request();
        request.limits.max_findings = 1;
        let mut response = response(&request, result(vec![]));
        response.request_id = Uuid::new_v4();
        assert_eq!(
            response.validate(&request).unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
        response.request_id = request.request_id;
        response.result.as_mut().unwrap().analysis.strings =
            vec!["one".to_owned(), "two".to_owned()];
        assert_eq!(
            response.validate(&request).unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
    }

    #[test]
    fn response_rejects_malformed_results_and_outcomes() {
        let request = request();
        let mut response = response(&request, result(vec![]));
        response.result.as_mut().unwrap().syscall_policy = "missing".to_owned();
        assert_eq!(
            response.validate(&request).unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
        response.result = Some(result(vec![]));
        response.outcome = WorkerOutcome::Succeeded;
        response.problem = Some("unexpected".to_owned());
        assert_eq!(
            response.validate(&request).unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
        response.outcome = WorkerOutcome::Denied;
        response.result = None;
        response.problem = None;
        assert_eq!(
            response.validate(&request).unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
        response.problem = Some("bad\ncontrol".to_owned());
        assert_eq!(
            response.validate(&request).unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
    }

    #[test]
    fn response_rejects_oversized_or_control_bearing_values() {
        let request = request();
        for value in ["x".repeat(4097), "bad\0value".to_owned()] {
            let response = response(&request, result(vec![value]));
            assert_eq!(
                response.validate(&request).unwrap_err().kind(),
                ErrorKind::PolicyDenied
            );
        }
    }

    #[test]
    fn response_parser_enforces_output_limit_and_single_line() {
        let mut request = request();
        request.limits.max_output_bytes = 8;
        assert_eq!(
            parse_response_line(br#"{"too":"long"}"#, &request)
                .unwrap_err()
                .kind(),
            ErrorKind::PolicyDenied
        );
        request.limits.max_output_bytes = 1024;
        assert_eq!(
            parse_response_line(b"{}\n{}", &request).unwrap_err().kind(),
            ErrorKind::PolicyDenied
        );
    }

    #[test]
    fn valid_worker_response_round_trips() {
        let request = request();
        let response = response(&request, result(vec!["printable".to_owned()]));
        let bytes = serde_json::to_vec(&response).unwrap();
        assert_eq!(parse_response_line(&bytes, &request).unwrap(), response);
    }
}
