//! Fail-closed capability discovery and verification for untrusted static workers.

use crate::error::{Error, ErrorKind, Result};
use crate::worker_protocol::{WorkerRequest, WorkerResponse};
use serde::Serialize;
use std::path::Path;

#[cfg(target_os = "linux")]
mod linux;

pub const SANDBOX_STATUS_SCHEMA_VERSION: &str = "ctf-resolver.sandbox-status/2";

/// Runs the fixed internal adversarial probe used by the Linux backend.
///
/// # Errors
///
/// Returns a policy denial outside a broker-created containment context or on
/// unsupported operating systems. This is not a general command runner.
pub fn run_embedded_probe(mode: &str, nonce: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::run_embedded_probe(mode, nonce)
            .map_err(|message| Error::new(ErrorKind::PolicyDenied, message))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (mode, nonce);
        Err(Error::new(
            ErrorKind::PolicyDenied,
            "sandbox verification probes are supported only on Linux",
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxProfile {
    SafeStatic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxCapability {
    ProcessTreeContainment,
    ReadOnlyInput,
    IsolatedWritableStorage,
    NetworkDenial,
    WallClockLimit,
    MemoryLimit,
    OutputLimit,
}

impl SandboxCapability {
    pub const ALL: [Self; 7] = [
        Self::ProcessTreeContainment,
        Self::ReadOnlyInput,
        Self::IsolatedWritableStorage,
        Self::NetworkDenial,
        Self::WallClockLimit,
        Self::MemoryLimit,
        Self::OutputLimit,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProcessTreeContainment => "process_tree_containment",
            Self::ReadOnlyInput => "read_only_input",
            Self::IsolatedWritableStorage => "isolated_writable_storage",
            Self::NetworkDenial => "network_denial",
            Self::WallClockLimit => "wall_clock_limit",
            Self::MemoryLimit => "memory_limit",
            Self::OutputLimit => "output_limit",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityEnforcement {
    Missing,
    Enforced,
}

impl CapabilityEnforcement {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Enforced => "enforced",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationState {
    NotRun,
    Passed,
    Failed,
}

impl VerificationState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRun => "not_run",
            Self::Passed => "passed",
            Self::Failed => "failed",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapabilityStatus {
    pub capability: SandboxCapability,
    pub enforcement: CapabilityEnforcement,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SandboxStatus {
    pub schema_version: String,
    pub profile: SandboxProfile,
    pub verification: VerificationState,
    pub ready: bool,
    pub backend: String,
    pub capabilities: Vec<CapabilityStatus>,
}

/// Broker whose private backend evidence is the only route to authorization.
pub struct SandboxBroker {
    backend: Backend,
    status: SandboxStatus,
}

enum Backend {
    Unavailable,
    #[cfg(target_os = "linux")]
    LinuxCandidate(linux::LinuxBackend),
    #[cfg(target_os = "linux")]
    LinuxVerified(linux::LinuxBackend),
}

#[derive(Clone, Copy, Debug)]
enum AuthorizedBackend {
    #[cfg(target_os = "linux")]
    LinuxSystemdBubblewrap,
}

/// Proof that a request passed protocol validation and an actively verified broker.
///
/// The private backend field prevents callers from constructing this proof.
#[derive(Debug)]
pub struct AuthorizedWorkerRequest {
    request: WorkerRequest,
    backend: AuthorizedBackend,
}

impl AuthorizedWorkerRequest {
    #[must_use]
    pub const fn request(&self) -> &WorkerRequest {
        &self.request
    }

    #[must_use]
    pub const fn backend(&self) -> &'static str {
        match self.backend {
            #[cfg(target_os = "linux")]
            AuthorizedBackend::LinuxSystemdBubblewrap => "linux-systemd-bubblewrap",
        }
    }
}

impl SandboxBroker {
    /// Passively discovers a candidate backend without starting a process.
    #[must_use]
    pub fn detect() -> Self {
        #[cfg(target_os = "linux")]
        {
            match linux::LinuxBackend::detect() {
                Ok(backend) => Self {
                    backend: Backend::LinuxCandidate(backend),
                    status: status_with_detail(
                        "linux-systemd-bubblewrap",
                        VerificationState::NotRun,
                        "Active containment verification has not run.",
                    ),
                },
                Err(problem) => Self {
                    backend: Backend::Unavailable,
                    status: status_with_detail(
                        "linux-systemd-bubblewrap",
                        VerificationState::NotRun,
                        problem.detail(),
                    ),
                },
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self {
                backend: Backend::Unavailable,
                status: status_with_detail(
                    "unavailable",
                    VerificationState::NotRun,
                    "No safe-static backend is implemented for this operating system.",
                ),
            }
        }
    }

    /// Runs adversarial verification for a passively discovered candidate.
    ///
    /// Verification uses only trusted fixed commands and generated values. It
    /// never accepts an artifact path, executable, or argument from a model,
    /// plugin, manifest, or caller.
    #[must_use]
    pub fn verify(self) -> Self {
        match self.backend {
            #[cfg(target_os = "linux")]
            Backend::LinuxCandidate(backend) => {
                let report = backend.verify();
                let ready = report
                    .capabilities
                    .iter()
                    .all(|item| item.enforcement == CapabilityEnforcement::Enforced);
                Self {
                    backend: if ready {
                        Backend::LinuxVerified(backend)
                    } else {
                        Backend::LinuxCandidate(backend)
                    },
                    status: SandboxStatus {
                        schema_version: SANDBOX_STATUS_SCHEMA_VERSION.to_owned(),
                        profile: SandboxProfile::SafeStatic,
                        verification: if ready {
                            VerificationState::Passed
                        } else {
                            VerificationState::Failed
                        },
                        ready,
                        backend: "linux-systemd-bubblewrap".to_owned(),
                        capabilities: report.capabilities,
                    },
                }
            }
            other => {
                let mut status = self.status;
                status.verification = VerificationState::Failed;
                Self {
                    backend: other,
                    status,
                }
            }
        }
    }

    /// Returns a non-sensitive, machine-readable capability matrix.
    #[must_use]
    pub const fn status(&self) -> &SandboxStatus {
        &self.status
    }

    /// Applies protocol and verified-containment gates before worker launch.
    ///
    /// # Errors
    ///
    /// Returns a policy denial unless every safe-static capability was actively
    /// verified in this broker instance. This method never starts a process.
    pub fn authorize(&self, request: &WorkerRequest) -> Result<AuthorizedWorkerRequest> {
        request.validate()?;
        match &self.backend {
            #[cfg(target_os = "linux")]
            Backend::LinuxVerified(backend) if backend.is_usable_proof() =>
            {
                Ok(AuthorizedWorkerRequest {
                    request: request.clone(),
                    backend: AuthorizedBackend::LinuxSystemdBubblewrap,
                })
            }
            _ => Err(Error::new(
                ErrorKind::PolicyDenied,
                "safe-static worker launch denied: active verification has not proved every required containment capability",
            )),
        }
    }

    /// Executes only the dedicated static worker for an authorized request.
    ///
    /// The executable, sandbox arguments, environment, and in-sandbox paths are
    /// fixed inside the verified backend. The caller supplies only the proof and
    /// the preserved content-addressed artifact selected by the trusted core.
    ///
    /// # Errors
    ///
    /// Returns a policy denial unless this broker is actively verified and the
    /// artifact passes content-addressed path, size, and permission validation.
    pub fn execute(
        &self,
        authorized: &AuthorizedWorkerRequest,
        artifact: impl AsRef<Path>,
    ) -> Result<WorkerResponse> {
        #[cfg(not(target_os = "linux"))]
        let _ = artifact.as_ref();
        authorized.request.validate()?;
        match (&self.backend, authorized.backend) {
            #[cfg(target_os = "linux")]
            (Backend::LinuxVerified(backend), AuthorizedBackend::LinuxSystemdBubblewrap)
                if backend.is_usable_proof() =>
            {
                backend.execute_worker(&authorized.request, artifact.as_ref())
            }
            _ => Err(Error::new(
                ErrorKind::PolicyDenied,
                "safe-static worker execution denied: authorization does not match an actively verified backend",
            )),
        }
    }
}

fn status_with_detail(
    backend: &str,
    verification: VerificationState,
    detail: &str,
) -> SandboxStatus {
    SandboxStatus {
        schema_version: SANDBOX_STATUS_SCHEMA_VERSION.to_owned(),
        profile: SandboxProfile::SafeStatic,
        verification,
        ready: false,
        backend: backend.to_owned(),
        capabilities: SandboxCapability::ALL
            .into_iter()
            .map(|capability| CapabilityStatus {
                capability,
                enforcement: CapabilityEnforcement::Missing,
                detail: detail.to_owned(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker_protocol::{ArtifactId, StaticAnalysisConfig, WorkerLimits};
    use std::collections::BTreeSet;

    fn request() -> WorkerRequest {
        WorkerRequest::new(
            ArtifactId::parse(format!("sha256:{}", "0".repeat(64))).unwrap(),
            0,
            StaticAnalysisConfig {
                min_string_length: 4,
                max_strings_bytes: 1024,
                flag_patterns: vec!["flag".to_owned()],
            },
            WorkerLimits::default(),
        )
        .unwrap()
    }

    #[test]
    fn passive_discovery_never_claims_enforcement() {
        let status = SandboxBroker::detect().status().clone();
        assert!(!status.ready);
        assert_eq!(status.verification, VerificationState::NotRun);
        assert_eq!(status.capabilities.len(), 7);
        assert!(status
            .capabilities
            .iter()
            .all(|item| item.enforcement == CapabilityEnforcement::Missing));
        let unique: BTreeSet<_> = status
            .capabilities
            .iter()
            .map(|item| item.capability.as_str())
            .collect();
        assert_eq!(unique.len(), status.capabilities.len());
    }

    #[test]
    fn valid_request_is_denied_without_active_verification() {
        let error = SandboxBroker::detect().authorize(&request()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PolicyDenied);
        assert!(error.to_string().contains("launch denied"));
    }

    #[test]
    fn invalid_request_is_rejected_before_backend_decision() {
        let mut request = request();
        request.limits.timeout_ms = 0;
        let error = SandboxBroker::detect().authorize(&request).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PolicyDenied);
        assert!(error.to_string().contains("timeout"));
    }
}
