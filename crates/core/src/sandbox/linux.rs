use super::{CapabilityEnforcement, CapabilityStatus, SandboxCapability};
use crate::error::{Error, ErrorKind, Result};
use crate::worker_protocol::{parse_response_line, WorkerRequest, WorkerResponse};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

const PROBE_PROTOCOL: &str = "ctf-resolver-sandbox-probe/1";
const PROBE_ENVIRONMENT: &str = "CTF_RESOLVER_SANDBOX_NONCE";
const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);
const CONTROL_OUTPUT_LIMIT: usize = 4 * 1024;
const MAX_TASKS: u64 = 32;

pub(super) struct LinuxBackend {
    tools: ControlTools,
    probe: PathBuf,
    uid: u32,
}

struct ControlTools {
    systemd_run: PathBuf,
    systemctl: PathBuf,
    bubblewrap: PathBuf,
}

pub(super) struct VerificationReport {
    pub(super) capabilities: Vec<CapabilityStatus>,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum DetectionProblem {
    MissingControlTool,
    UntrustedControlTool,
    MissingCgroupController,
    UnavailableUserManager,
    UnsupportedArchitecture,
    UnsafeTemporaryRoot,
    UnusableProbe,
}

impl DetectionProblem {
    pub(super) const fn detail(self) -> &'static str {
        match self {
            Self::MissingControlTool => {
                "Linux requires systemd-run, systemctl, and bubblewrap in fixed system locations."
            }
            Self::UntrustedControlTool => {
                "A Linux sandbox control executable failed ownership or permission validation."
            }
            Self::MissingCgroupController => {
                "The cgroup-v2 memory and process controllers are not both available."
            }
            Self::UnavailableUserManager => {
                "The systemd user-manager control socket is unavailable."
            }
            Self::UnsupportedArchitecture => {
                "The safe-static worker syscall policy currently supports only Linux x86_64."
            }
            Self::UnsafeTemporaryRoot => {
                "The fixed Linux verification temporary root failed safety validation."
            }
            Self::UnusableProbe => {
                "The current executable cannot be used as the trusted verification probe."
            }
        }
    }
}

impl LinuxBackend {
    pub(super) fn is_usable_proof(&self) -> bool {
        self.probe.is_absolute()
            && self.tools.systemd_run.is_absolute()
            && self.tools.systemctl.is_absolute()
            && self.tools.bubblewrap.is_absolute()
    }

    pub(super) fn detect() -> std::result::Result<Self, DetectionProblem> {
        if !cfg!(target_arch = "x86_64") {
            return Err(DetectionProblem::UnsupportedArchitecture);
        }
        let systemd_run = trusted_control_tool(&["/usr/bin/systemd-run", "/bin/systemd-run"])?;
        let systemctl = trusted_control_tool(&["/usr/bin/systemctl", "/bin/systemctl"])?;
        let bubblewrap = trusted_control_tool(&["/usr/bin/bwrap", "/bin/bwrap"])?;
        validate_cgroup_v2()?;
        validate_temporary_root()?;
        let uid = current_uid().ok_or(DetectionProblem::UnavailableUserManager)?;
        validate_user_manager(uid)?;
        let probe = std::env::current_exe()
            .and_then(fs::canonicalize)
            .map_err(|_| DetectionProblem::UnusableProbe)?;
        let metadata = fs::metadata(&probe).map_err(|_| DetectionProblem::UnusableProbe)?;
        if !metadata.is_file() || metadata.mode() & 0o111 == 0 || metadata.mode() & 0o022 != 0 {
            return Err(DetectionProblem::UnusableProbe);
        }
        Ok(Self {
            tools: ControlTools {
                systemd_run,
                systemctl,
                bubblewrap,
            },
            probe,
            uid,
        })
    }

    pub(super) fn verify(&self) -> VerificationReport {
        let mut capabilities = missing_capabilities("Verification was not completed.");
        let Ok(fixture) = VerificationFixture::create() else {
            set_all_missing(
                &mut capabilities,
                "Verification storage could not be created safely.",
            );
            return VerificationReport { capabilities };
        };
        if !self.verify_baseline(&fixture, &mut capabilities) {
            return VerificationReport { capabilities };
        }
        self.verify_process_tree(&fixture, &mut capabilities);
        self.verify_memory(&fixture, &mut capabilities);
        self.verify_output(&fixture, &mut capabilities);
        VerificationReport { capabilities }
    }

    pub(super) fn execute_worker(
        &self,
        request: &WorkerRequest,
        artifact: &Path,
    ) -> Result<WorkerResponse> {
        request.validate()?;
        let worker = self.trusted_worker()?;
        let artifact = validate_artifact_path(artifact, request)?;
        let request_bytes = serde_json::to_vec(request).map_err(|source| {
            Error::with_source(
                ErrorKind::Internal,
                "could not serialize the authorized worker request",
                source,
            )
        })?;
        let output_bytes = usize::try_from(request.limits.max_output_bytes).map_err(|_| {
            Error::new(
                ErrorKind::PolicyDenied,
                "worker output limit is unsupported on this platform",
            )
        })?;
        let runtime = Duration::from_millis(request.limits.timeout_ms);
        let spec = RunSpec {
            mode: "worker",
            runtime,
            watchdog: runtime.saturating_add(Duration::from_secs(3)),
            memory_bytes: request.limits.memory_bytes,
            output_bytes,
            workspace_bytes: 64 * 1024,
        };
        let result = self
            .execute_bwrap(
                bubblewrap_worker_arguments(&worker, &artifact, spec),
                Some(request_bytes),
                spec,
            )
            .map_err(|()| {
                Error::new(
                    ErrorKind::ToolFailure,
                    "sandboxed static worker could not be started",
                )
            })?;
        match result.termination {
            Termination::OutputLimit => {
                return Err(Error::new(
                    ErrorKind::ToolFailure,
                    "sandboxed static worker exceeded its output limit",
                ));
            }
            Termination::Watchdog => {
                return Err(Error::new(
                    ErrorKind::ToolFailure,
                    "sandboxed static worker exceeded its wall-clock limit",
                ));
            }
            Termination::Exited => {}
        }
        if !result.success || result.unit_result != "success" || !result.stderr.is_empty() {
            return Err(Error::new(
                ErrorKind::ToolFailure,
                "sandboxed static worker terminated without a valid response",
            ));
        }
        parse_response_line(&result.stdout, request).map_err(|_| {
            Error::new(
                ErrorKind::PolicyDenied,
                "sandboxed static worker returned a response that failed validation",
            )
        })
    }

    fn trusted_worker(&self) -> Result<PathBuf> {
        let parent = self.probe.parent().ok_or_else(|| {
            Error::new(
                ErrorKind::PolicyDenied,
                "trusted controller executable has no fixed worker directory",
            )
        })?;
        let candidate = parent.join("ctf-resolver-worker");
        let link_metadata = fs::symlink_metadata(&candidate).map_err(|_| {
            Error::new(
                ErrorKind::MissingDependency,
                "dedicated ctf-resolver-worker executable is missing beside the controller",
            )
        })?;
        if link_metadata.file_type().is_symlink() {
            return Err(Error::new(
                ErrorKind::PolicyDenied,
                "dedicated worker executable must not be a symbolic link",
            ));
        }
        let canonical = fs::canonicalize(&candidate).map_err(|_| {
            Error::new(
                ErrorKind::PolicyDenied,
                "dedicated worker executable could not be resolved",
            )
        })?;
        if canonical.parent() != Some(parent) {
            return Err(Error::new(
                ErrorKind::PolicyDenied,
                "dedicated worker executable escaped its fixed directory",
            ));
        }
        let metadata = fs::metadata(&canonical).map_err(|_| {
            Error::new(
                ErrorKind::PolicyDenied,
                "dedicated worker executable could not be inspected",
            )
        })?;
        let owner = metadata.uid();
        if !metadata.is_file()
            || (owner != 0 && owner != self.uid)
            || metadata.mode() & 0o111 == 0
            || metadata.mode() & 0o022 != 0
        {
            return Err(Error::new(
                ErrorKind::PolicyDenied,
                "dedicated worker executable failed ownership or permission validation",
            ));
        }
        Ok(canonical)
    }

    fn verify_baseline(
        &self,
        fixture: &VerificationFixture,
        capabilities: &mut [CapabilityStatus],
    ) -> bool {
        let Ok(baseline) = self.execute(
            fixture,
            RunSpec {
                mode: "baseline",
                runtime: Duration::from_secs(3),
                watchdog: Duration::from_secs(6),
                memory_bytes: 128 * 1024 * 1024,
                output_bytes: 16 * 1024,
                workspace_bytes: 1024 * 1024,
            },
        ) else {
            set_all_missing(
                capabilities,
                "The baseline containment probe could not be executed.",
            );
            return false;
        };
        let baseline_evidence = baseline_evidence(&baseline, fixture.nonce());
        if !baseline.success || baseline.termination != Termination::Exited {
            set_all_missing(capabilities, baseline_failure_detail(&baseline.stderr));
            return false;
        }
        let Some(probe_network_namespace) = baseline_evidence else {
            set_all_missing(
                capabilities,
                "The baseline containment probe returned invalid evidence.",
            );
            return false;
        };
        let host_network_namespace = fs::read_link("/proc/self/ns/net")
            .ok()
            .map(|path| path.to_string_lossy().into_owned());
        if host_network_namespace.as_deref() == Some(probe_network_namespace.as_str()) {
            set_all_missing(
                capabilities,
                "The baseline probe did not enter a distinct network namespace.",
            );
            return false;
        }
        enforce(
            capabilities,
            SandboxCapability::ReadOnlyInput,
            "A read succeeded and mutation of the bind-mounted artifact was denied.",
        );
        enforce(
            capabilities,
            SandboxCapability::IsolatedWritableStorage,
            "The isolated writable tmpfs accepted writes and enforced its size quota.",
        );
        enforce(
            capabilities,
            SandboxCapability::NetworkDenial,
            "A distinct network namespace was observed and an external connection was denied.",
        );
        true
    }

    fn verify_process_tree(
        &self,
        fixture: &VerificationFixture,
        capabilities: &mut [CapabilityStatus],
    ) {
        let result = self.execute(
            fixture,
            RunSpec {
                mode: "timeout-tree",
                runtime: Duration::from_millis(300),
                watchdog: Duration::from_secs(4),
                memory_bytes: 128 * 1024 * 1024,
                output_bytes: 16 * 1024,
                workspace_bytes: 64 * 1024,
            },
        );
        let Ok(result) = result else {
            set_tree_missing(
                capabilities,
                "The process-tree probe could not be executed.",
            );
            return;
        };
        if result.termination != Termination::Exited {
            set_tree_missing(
                capabilities,
                "The broker watchdog fired before the systemd hard runtime.",
            );
            return;
        }
        if !contains_marker(&result.stdout, "TREE_READY", fixture.nonce()) {
            let detail = if result
                .stderr
                .windows(b"descendant process creation was denied".len())
                .any(|window| window == b"descendant process creation was denied")
            {
                "The sandbox denied creation of the descendant process used by the containment probe."
            } else if result
                .stderr
                .windows(b"descendant executable was not found".len())
                .any(|window| window == b"descendant executable was not found")
            {
                "The read-only worker executable was unavailable to the descendant probe."
            } else {
                "The descendant process probe did not reach its ready state."
            };
            set_tree_missing(capabilities, detail);
            return;
        }
        if result.success || result.unit_result != "timeout" {
            let detail = format!(
                "The hard-runtime probe exited with service result '{}' instead of 'timeout'.",
                result.unit_result
            );
            set_tree_missing(capabilities, &detail);
            return;
        }
        if !wait_for_probe_processes_to_exit(fixture.nonce()) {
            set_tree_missing(
                capabilities,
                "A descendant process survived service-cgroup termination.",
            );
            return;
        }
        enforce(
            capabilities,
            SandboxCapability::ProcessTreeContainment,
            "A descendant process was terminated with its complete service cgroup.",
        );
        enforce(
            capabilities,
            SandboxCapability::WallClockLimit,
            "The systemd hard runtime terminated the probe before the broker watchdog.",
        );
    }

    fn verify_memory(&self, fixture: &VerificationFixture, capabilities: &mut [CapabilityStatus]) {
        match self.execute(
            fixture,
            RunSpec {
                mode: "memory",
                runtime: Duration::from_secs(4),
                watchdog: Duration::from_secs(7),
                memory_bytes: 64 * 1024 * 1024,
                output_bytes: 16 * 1024,
                workspace_bytes: 64 * 1024,
            },
        ) {
            Ok(result)
                if result.termination == Termination::Exited
                    && !result.success
                    && result.unit_result == "oom-kill"
                    && contains_marker(&result.stdout, "MEMORY_READY", fixture.nonce()) =>
            {
                enforce(
                    capabilities,
                    SandboxCapability::MemoryLimit,
                    "The service cgroup killed a probe that exceeded its aggregate memory limit.",
                );
            }
            _ => missing(
                capabilities,
                SandboxCapability::MemoryLimit,
                "The cgroup memory-enforcement probe failed.",
            ),
        }
    }

    fn verify_output(&self, fixture: &VerificationFixture, capabilities: &mut [CapabilityStatus]) {
        match self.execute(
            fixture,
            RunSpec {
                mode: "output",
                runtime: Duration::from_secs(4),
                watchdog: Duration::from_secs(7),
                memory_bytes: 128 * 1024 * 1024,
                output_bytes: 8 * 1024,
                workspace_bytes: 64 * 1024,
            },
        ) {
            Ok(result)
                if result.termination == Termination::OutputLimit
                    && result.stdout.len() + result.stderr.len() <= 8 * 1024 =>
            {
                enforce(
                    capabilities,
                    SandboxCapability::OutputLimit,
                    "The broker bounded combined output and killed the complete service cgroup.",
                );
            }
            _ => missing(
                capabilities,
                SandboxCapability::OutputLimit,
                "The brokered output-enforcement probe failed.",
            ),
        }
    }

    fn execute(
        &self,
        fixture: &VerificationFixture,
        spec: RunSpec,
    ) -> std::result::Result<ExecutionResult, ()> {
        self.execute_bwrap(
            bubblewrap_arguments(&self.probe, fixture.artifact(), fixture.nonce(), spec),
            None,
            spec,
        )
    }

    fn execute_bwrap(
        &self,
        arguments: Vec<OsString>,
        input: Option<Vec<u8>>,
        spec: RunSpec,
    ) -> std::result::Result<ExecutionResult, ()> {
        let unit = format!("ctf-resolver-{}.service", Uuid::new_v4().simple());
        let mut command = self.control_command(&self.tools.systemd_run);
        command
            .arg("--user")
            .arg("--quiet")
            .arg("--wait")
            .arg("--pipe")
            .arg(format!("--unit={unit}"));
        for property in systemd_properties(spec) {
            command.arg(format!("--property={property}"));
        }
        command
            .arg("--")
            .arg(&self.tools.bubblewrap)
            .args(arguments)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut guard = UnitGuard::new(self, unit);
        let mut child = command.spawn().map_err(|_| ())?;
        let input_writer = if let Some(bytes) = input {
            let mut stdin = child.stdin.take().ok_or(())?;
            Some(thread::spawn(move || stdin.write_all(&bytes)))
        } else {
            None
        };
        let stdout = child.stdout.take().ok_or(())?;
        let stderr = child.stderr.take().ok_or(())?;
        let total = Arc::new(AtomicUsize::new(0));
        let exceeded = Arc::new(AtomicBool::new(false));
        let stdout_reader = read_bounded_stream(
            stdout,
            spec.output_bytes,
            Arc::clone(&total),
            Arc::clone(&exceeded),
        );
        let stderr_reader = read_bounded_stream(
            stderr,
            spec.output_bytes,
            Arc::clone(&total),
            Arc::clone(&exceeded),
        );
        let started = Instant::now();
        let termination = loop {
            if exceeded.load(Ordering::Acquire) {
                guard.kill();
                stop_wrapper(&mut child);
                break Termination::OutputLimit;
            }
            if let Some(_status) = child.try_wait().map_err(|_| ())? {
                break Termination::Exited;
            }
            if started.elapsed() >= spec.watchdog {
                guard.kill();
                stop_wrapper(&mut child);
                break Termination::Watchdog;
            }
            thread::sleep(Duration::from_millis(5));
        };
        let status = wait_for_wrapper(&mut child)?;
        if let Some(writer) = input_writer {
            writer.join().map_err(|_| ())?.map_err(|_| ())?;
        }
        let stdout = join_reader(stdout_reader)?;
        let stderr = join_reader(stderr_reader)?;
        let unit_result = guard.result();
        guard.cleanup();
        Ok(ExecutionResult {
            success: status.success(),
            stdout,
            stderr,
            termination,
            unit_result,
        })
    }

    fn control_command(&self, executable: &Path) -> Command {
        let mut command = Command::new(executable);
        command
            .env_clear()
            .env("LANG", "C")
            .env("SYSTEMD_COLORS", "0")
            .env("XDG_RUNTIME_DIR", format!("/run/user/{}", self.uid))
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path=/run/user/{}/bus", self.uid),
            );
        command
    }

    fn systemctl_null(&self, arguments: &[&str]) {
        let mut command = self.control_command(&self.tools.systemctl);
        command
            .arg("--user")
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = run_control_command(&mut command, CONTROL_TIMEOUT);
    }

    fn systemctl_capture(&self, arguments: &[&str]) -> Option<Vec<u8>> {
        let mut command = self.control_command(&self.tools.systemctl);
        command
            .arg("--user")
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        run_control_capture(&mut command, CONTROL_TIMEOUT, CONTROL_OUTPUT_LIMIT).ok()
    }
}

#[derive(Clone, Copy)]
struct RunSpec {
    mode: &'static str,
    runtime: Duration,
    watchdog: Duration,
    memory_bytes: u64,
    output_bytes: usize,
    workspace_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Termination {
    Exited,
    OutputLimit,
    Watchdog,
}

struct ExecutionResult {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    termination: Termination,
    unit_result: String,
}

struct UnitGuard<'a> {
    backend: &'a LinuxBackend,
    unit: String,
    armed: bool,
}

impl<'a> UnitGuard<'a> {
    fn new(backend: &'a LinuxBackend, unit: String) -> Self {
        Self {
            backend,
            unit,
            armed: true,
        }
    }

    fn kill(&self) {
        self.backend
            .systemctl_null(&["kill", "--kill-whom=all", "--signal=SIGKILL", &self.unit]);
        self.backend
            .systemctl_null(&["stop", "--no-block", &self.unit]);
    }

    fn result(&self) -> String {
        self.backend
            .systemctl_capture(&[
                "show",
                "--property=Result",
                "--value",
                "--no-pager",
                &self.unit,
            ])
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .map(|value| value.trim().to_owned())
            .filter(|value| value.len() <= 64 && value.bytes().all(valid_result_byte))
            .unwrap_or_else(|| "unknown".to_owned())
    }

    fn cleanup(&mut self) {
        if self.armed {
            self.kill();
            self.backend.systemctl_null(&["reset-failed", &self.unit]);
            self.armed = false;
        }
    }
}

impl Drop for UnitGuard<'_> {
    fn drop(&mut self) {
        self.cleanup();
    }
}

struct VerificationFixture {
    directory: PathBuf,
    artifact: PathBuf,
    nonce: String,
}

impl VerificationFixture {
    fn create() -> std::result::Result<Self, ()> {
        validate_temporary_root().map_err(|_| ())?;
        let nonce = Uuid::new_v4().simple().to_string();
        let directory = PathBuf::from("/tmp").join(format!("ctf-resolver-verify-{nonce}"));
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        builder.create(&directory).map_err(|_| ())?;
        let artifact = directory.join("artifact");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o400)
            .open(&artifact)
            .map_err(|_| ())?;
        file.write_all(nonce.as_bytes()).map_err(|_| ())?;
        file.sync_all().map_err(|_| ())?;
        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o400)).map_err(|_| ())?;
        Ok(Self {
            directory,
            artifact,
            nonce,
        })
    }

    fn artifact(&self) -> &Path {
        &self.artifact
    }

    fn nonce(&self) -> &str {
        &self.nonce
    }
}

impl Drop for VerificationFixture {
    fn drop(&mut self) {
        if self
            .directory
            .parent()
            .is_some_and(|parent| parent == Path::new("/tmp"))
            && self
                .directory
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| name.starts_with("ctf-resolver-verify-"))
        {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}

fn trusted_control_tool(candidates: &[&str]) -> std::result::Result<PathBuf, DetectionProblem> {
    let candidate = candidates
        .iter()
        .map(Path::new)
        .find(|path| path.is_file())
        .ok_or(DetectionProblem::MissingControlTool)?;
    let canonical =
        fs::canonicalize(candidate).map_err(|_| DetectionProblem::UntrustedControlTool)?;
    let metadata = fs::metadata(&canonical).map_err(|_| DetectionProblem::UntrustedControlTool)?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o111 == 0
        || metadata.mode() & 0o6022 != 0
    {
        return Err(DetectionProblem::UntrustedControlTool);
    }
    Ok(canonical)
}

fn validate_artifact_path(artifact: &Path, request: &WorkerRequest) -> Result<PathBuf> {
    let link_metadata = fs::symlink_metadata(artifact).map_err(|_| {
        Error::new(
            ErrorKind::InvalidArtifact,
            "preserved worker artifact could not be inspected",
        )
    })?;
    if link_metadata.file_type().is_symlink() || !link_metadata.is_file() {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "worker input must be a regular, non-symlink preserved artifact",
        ));
    }
    let canonical = fs::canonicalize(artifact).map_err(|_| {
        Error::new(
            ErrorKind::InvalidArtifact,
            "preserved worker artifact could not be resolved",
        )
    })?;
    let expected_digest = request
        .artifact
        .id
        .as_str()
        .strip_prefix("sha256:")
        .ok_or_else(|| Error::new(ErrorKind::PolicyDenied, "worker artifact id is invalid"))?;
    let expected_layout = canonical
        .file_name()
        .is_some_and(|name| name == expected_digest)
        && canonical
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "sha256")
        && canonical
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .is_some_and(|name| name == "artifacts");
    let metadata = fs::metadata(&canonical).map_err(|_| {
        Error::new(
            ErrorKind::InvalidArtifact,
            "preserved worker artifact could not be inspected",
        )
    })?;
    if !expected_layout || metadata.len() != request.artifact.size || metadata.mode() & 0o222 != 0 {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "worker input failed content-addressed path, size, or read-only validation",
        ));
    }
    Ok(canonical)
}

fn validate_cgroup_v2() -> std::result::Result<(), DetectionProblem> {
    let controllers = read_bounded(Path::new("/sys/fs/cgroup/cgroup.controllers"), 4096)
        .map_err(|_| DetectionProblem::MissingCgroupController)?;
    let controllers =
        String::from_utf8(controllers).map_err(|_| DetectionProblem::MissingCgroupController)?;
    let available: BTreeSet<_> = controllers.split_ascii_whitespace().collect();
    if available.contains("memory") && available.contains("pids") {
        Ok(())
    } else {
        Err(DetectionProblem::MissingCgroupController)
    }
}

fn validate_temporary_root() -> std::result::Result<(), DetectionProblem> {
    let metadata =
        fs::symlink_metadata("/tmp").map_err(|_| DetectionProblem::UnsafeTemporaryRoot)?;
    let mode = metadata.mode();
    if metadata.is_dir()
        && !metadata.file_type().is_symlink()
        && metadata.uid() == 0
        && mode & 0o1000 != 0
        && mode & 0o002 != 0
    {
        Ok(())
    } else {
        Err(DetectionProblem::UnsafeTemporaryRoot)
    }
}

fn validate_user_manager(uid: u32) -> std::result::Result<(), DetectionProblem> {
    let runtime = PathBuf::from(format!("/run/user/{uid}"));
    let runtime_metadata =
        fs::symlink_metadata(&runtime).map_err(|_| DetectionProblem::UnavailableUserManager)?;
    let bus_metadata = fs::symlink_metadata(runtime.join("bus"))
        .map_err(|_| DetectionProblem::UnavailableUserManager)?;
    if runtime_metadata.is_dir()
        && !runtime_metadata.file_type().is_symlink()
        && runtime_metadata.uid() == uid
        && bus_metadata.file_type().is_socket()
    {
        Ok(())
    } else {
        Err(DetectionProblem::UnavailableUserManager)
    }
}

fn current_uid() -> Option<u32> {
    let status = read_bounded(Path::new("/proc/self/status"), 64 * 1024).ok()?;
    let status = String::from_utf8(status).ok()?;
    let line = status.lines().find(|line| line.starts_with("Uid:"))?;
    line.split_ascii_whitespace().nth(1)?.parse().ok()
}

fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file is oversized",
        ));
    }
    Ok(bytes)
}

fn systemd_properties(spec: RunSpec) -> Vec<String> {
    vec![
        "Type=exec".to_owned(),
        "KillMode=control-group".to_owned(),
        "SendSIGKILL=yes".to_owned(),
        format!("RuntimeMaxSec={}ms", spec.runtime.as_millis()),
        "TimeoutStopSec=250ms".to_owned(),
        "MemoryAccounting=yes".to_owned(),
        format!("MemoryMax={}", spec.memory_bytes),
        "MemorySwapMax=0".to_owned(),
        "TasksAccounting=yes".to_owned(),
        format!("TasksMax={MAX_TASKS}"),
        "LimitCORE=0".to_owned(),
        "NoNewPrivileges=yes".to_owned(),
        "PrivateNetwork=yes".to_owned(),
        "PrivateDevices=yes".to_owned(),
        "ProtectSystem=strict".to_owned(),
        "ProtectHome=yes".to_owned(),
        "ProtectControlGroups=yes".to_owned(),
        "ProtectKernelModules=yes".to_owned(),
        "RestrictSUIDSGID=yes".to_owned(),
        "RestrictRealtime=yes".to_owned(),
        "LockPersonality=yes".to_owned(),
        "SystemCallArchitectures=native".to_owned(),
        "UMask=0077".to_owned(),
    ]
}

fn bubblewrap_arguments(
    probe: &Path,
    artifact: &Path,
    nonce: &str,
    spec: RunSpec,
) -> Vec<OsString> {
    [
        OsString::from("--unshare-all"),
        OsString::from("--unshare-user"),
        OsString::from("--new-session"),
        OsString::from("--die-with-parent"),
        OsString::from("--clearenv"),
        OsString::from("--setenv"),
        OsString::from(PROBE_ENVIRONMENT),
        OsString::from(nonce),
        OsString::from("--hostname"),
        OsString::from("ctf-resolver"),
        OsString::from("--cap-drop"),
        OsString::from("ALL"),
        OsString::from("--disable-userns"),
        OsString::from("--assert-userns-disabled"),
        OsString::from("--dir"),
        OsString::from("/input"),
        OsString::from("--ro-bind"),
        probe.as_os_str().to_owned(),
        OsString::from("/worker"),
        OsString::from("--ro-bind"),
        artifact.as_os_str().to_owned(),
        OsString::from("/input/artifact"),
        OsString::from("--proc"),
        OsString::from("/proc"),
        OsString::from("--remount-ro"),
        OsString::from("/proc"),
        OsString::from("--size"),
        OsString::from(spec.workspace_bytes.to_string()),
        OsString::from("--tmpfs"),
        OsString::from("/work"),
        OsString::from("--remount-ro"),
        OsString::from("/"),
        OsString::from("--chdir"),
        OsString::from("/work"),
        OsString::from("--"),
        OsString::from("/worker"),
        OsString::from("__sandbox-probe"),
        OsString::from(spec.mode),
        OsString::from(nonce),
    ]
    .into_iter()
    .collect()
}

fn bubblewrap_worker_arguments(worker: &Path, artifact: &Path, spec: RunSpec) -> Vec<OsString> {
    [
        OsString::from("--unshare-all"),
        OsString::from("--unshare-user"),
        OsString::from("--new-session"),
        OsString::from("--die-with-parent"),
        OsString::from("--clearenv"),
        OsString::from("--setenv"),
        OsString::from("PWD"),
        OsString::from("/work"),
        OsString::from("--hostname"),
        OsString::from("ctf-resolver"),
        OsString::from("--cap-drop"),
        OsString::from("ALL"),
        OsString::from("--disable-userns"),
        OsString::from("--assert-userns-disabled"),
        OsString::from("--dir"),
        OsString::from("/input"),
        OsString::from("--ro-bind"),
        worker.as_os_str().to_owned(),
        OsString::from("/worker"),
        OsString::from("--ro-bind"),
        artifact.as_os_str().to_owned(),
        OsString::from("/input/artifact"),
        OsString::from("--size"),
        OsString::from(spec.workspace_bytes.to_string()),
        OsString::from("--tmpfs"),
        OsString::from("/work"),
        OsString::from("--remount-ro"),
        OsString::from("/"),
        OsString::from("--chdir"),
        OsString::from("/work"),
        OsString::from("--"),
        OsString::from("/worker"),
    ]
    .into_iter()
    .collect()
}

fn read_bounded_stream(
    mut reader: impl Read + Send + 'static,
    limit: usize,
    total: Arc<AtomicUsize>,
    exceeded: Arc<AtomicBool>,
) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || {
        let mut stored = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let count = reader.read(&mut chunk)?;
            if count == 0 {
                return Ok(stored);
            }
            let previous = total.fetch_add(count, Ordering::AcqRel);
            let permitted = limit.saturating_sub(previous).min(count);
            stored.extend_from_slice(&chunk[..permitted]);
            if previous.saturating_add(count) > limit {
                exceeded.store(true, Ordering::Release);
            }
        }
    })
}

fn join_reader(
    handle: thread::JoinHandle<io::Result<Vec<u8>>>,
) -> std::result::Result<Vec<u8>, ()> {
    handle.join().map_err(|_| ())?.map_err(|_| ())
}

fn stop_wrapper(child: &mut Child) {
    let started = Instant::now();
    while started.elapsed() < CONTROL_TIMEOUT {
        if child.try_wait().ok().flatten().is_some() {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let _ = child.kill();
}

fn wait_for_wrapper(child: &mut Child) -> std::result::Result<ExitStatus, ()> {
    child.wait().map_err(|_| ())
}

fn run_control_command(command: &mut Command, timeout: Duration) -> io::Result<ExitStatus> {
    let mut child = command.spawn()?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            return child.wait();
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn run_control_capture(
    command: &mut Command,
    timeout: Duration,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut child = command.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("stdout unavailable"))?;
    let total = Arc::new(AtomicUsize::new(0));
    let exceeded = Arc::new(AtomicBool::new(false));
    let reader = read_bounded_stream(stdout, limit, total, Arc::clone(&exceeded));
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let bytes = reader
                .join()
                .map_err(|_| io::Error::other("reader panicked"))??;
            if !status.success() || exceeded.load(Ordering::Acquire) {
                return Err(io::Error::other("control command failed"));
            }
            return Ok(bytes);
        }
        if started.elapsed() >= timeout || exceeded.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "control command timed out",
            ));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn baseline_evidence(result: &ExecutionResult, nonce: &str) -> Option<String> {
    let output = std::str::from_utf8(&result.stdout).ok()?;
    let mut fields = output.lines().find_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        (fields.next() == Some(PROBE_PROTOCOL)
            && fields.next() == Some("BASELINE_OK")
            && fields.next() == Some(nonce))
        .then_some(fields)
    })?;
    let namespace = fields.next()?;
    (fields.next().is_none()
        && namespace.len() <= 64
        && namespace
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'[' | b']' | b':')))
    .then(|| namespace.to_owned())
}

fn baseline_failure_detail(stderr: &[u8]) -> &'static str {
    const FAILURES: [(&[u8], &str); 8] = [
        (
            b"probe nonce mismatch",
            "The probe nonce did not match the broker context.",
        ),
        (
            b"unexpected probe environment",
            "The worker environment was not fully cleared.",
        ),
        (
            b"unexpected probe working directory",
            "The worker did not start in isolated storage.",
        ),
        (
            b"unexpected probe executable",
            "The read-only worker mount identity check failed.",
        ),
        (
            b"probe artifact mismatch",
            "The read-only artifact mount identity check failed.",
        ),
        (
            b"host filesystem is visible",
            "The empty-root filesystem isolation check failed.",
        ),
        (
            b"sandbox root cannot be inspected",
            "The sandbox root could not be inspected.",
        ),
        (
            b"sandbox root exposes unexpected entries",
            "The sandbox root exposed unexpected entries.",
        ),
    ];
    FAILURES
        .into_iter()
        .find_map(|(needle, detail)| {
            stderr
                .windows(needle.len())
                .any(|window| window == needle)
                .then_some(detail)
        })
        .unwrap_or("The baseline containment probe did not complete successfully.")
}

fn contains_marker(output: &[u8], marker: &str, nonce: &str) -> bool {
    std::str::from_utf8(output).is_ok_and(|output| {
        output.lines().any(|line| {
            let mut fields = line.split_ascii_whitespace();
            fields.next() == Some(PROBE_PROTOCOL)
                && fields.next() == Some(marker)
                && fields.next() == Some(nonce)
                && fields.next().is_none()
        })
    })
}

fn valid_result_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
}

fn wait_for_probe_processes_to_exit(nonce: &str) -> bool {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(1) {
        if !probe_process_exists(nonce) {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    false
}

fn probe_process_exists(nonce: &str) -> bool {
    fs::read_dir("/proc").is_ok_and(|entries| {
        entries.filter_map(std::result::Result::ok).any(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
                && read_bounded(&entry.path().join("cmdline"), 64 * 1024).is_ok_and(|bytes| {
                    bytes
                        .windows(nonce.len())
                        .any(|window| window == nonce.as_bytes())
                })
        })
    })
}

fn missing_capabilities(detail: &str) -> Vec<CapabilityStatus> {
    SandboxCapability::ALL
        .into_iter()
        .map(|capability| CapabilityStatus {
            capability,
            enforcement: CapabilityEnforcement::Missing,
            detail: detail.to_owned(),
        })
        .collect()
}

fn set_all_missing(capabilities: &mut [CapabilityStatus], detail: &str) {
    for item in capabilities {
        item.enforcement = CapabilityEnforcement::Missing;
        detail.clone_into(&mut item.detail);
    }
}

fn enforce(capabilities: &mut [CapabilityStatus], capability: SandboxCapability, detail: &str) {
    set_capability(
        capabilities,
        capability,
        CapabilityEnforcement::Enforced,
        detail,
    );
}

fn missing(capabilities: &mut [CapabilityStatus], capability: SandboxCapability, detail: &str) {
    set_capability(
        capabilities,
        capability,
        CapabilityEnforcement::Missing,
        detail,
    );
}

fn set_tree_missing(capabilities: &mut [CapabilityStatus], detail: &str) {
    missing(
        capabilities,
        SandboxCapability::ProcessTreeContainment,
        detail,
    );
    missing(capabilities, SandboxCapability::WallClockLimit, detail);
}

fn set_capability(
    capabilities: &mut [CapabilityStatus],
    capability: SandboxCapability,
    enforcement: CapabilityEnforcement,
    detail: &str,
) {
    if let Some(item) = capabilities
        .iter_mut()
        .find(|item| item.capability == capability)
    {
        item.enforcement = enforcement;
        detail.clone_into(&mut item.detail);
    }
}

pub(super) fn run_embedded_probe(mode: &str, nonce: &str) -> std::result::Result<(), &'static str> {
    validate_probe_context(nonce)?;
    match mode {
        "baseline" => baseline_probe(nonce),
        "timeout-tree" => timeout_tree_probe(nonce),
        "child" => child_probe(),
        "memory" => memory_probe(nonce),
        "output" => output_probe(),
        _ => Err("unsupported sandbox probe mode"),
    }
}

fn validate_probe_context(nonce: &str) -> std::result::Result<(), &'static str> {
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err("sandbox probe nonce is invalid");
    }
    if !std::env::var(PROBE_ENVIRONMENT).is_ok_and(|value| value == nonce) {
        return Err("probe nonce mismatch");
    }
    let environment_is_minimal = std::env::vars_os().all(|(key, value)| {
        (key == PROBE_ENVIRONMENT && value == nonce)
            || (key == "PWD" && value == OsStr::new("/work"))
    });
    if !environment_is_minimal {
        return Err("unexpected probe environment");
    }
    if !std::env::current_dir().is_ok_and(|path| path == Path::new("/work")) {
        return Err("unexpected probe working directory");
    }
    if !std::env::current_exe().is_ok_and(|path| path == Path::new("/worker")) {
        return Err("unexpected probe executable");
    }
    if !fs::read_to_string("/input/artifact").is_ok_and(|value| value == nonce) {
        return Err("probe artifact mismatch");
    }
    if Path::new("/etc/passwd").exists() {
        return Err("host filesystem is visible");
    }
    let root_entries: BTreeSet<_> = fs::read_dir("/")
        .map_err(|_| "sandbox root cannot be inspected")?
        .filter_map(std::result::Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    let expected = BTreeSet::from([
        "input".to_owned(),
        "proc".to_owned(),
        "work".to_owned(),
        "worker".to_owned(),
    ]);
    if root_entries != expected {
        return Err("sandbox root exposes unexpected entries");
    }
    Ok(())
}

fn baseline_probe(nonce: &str) -> std::result::Result<(), &'static str> {
    if OpenOptions::new()
        .append(true)
        .open("/input/artifact")
        .is_ok()
        || fs::write("/escape", b"forbidden").is_ok()
    {
        return Err("read-only filesystem policy failed");
    }
    fs::write("/work/allowed", b"allowed").map_err(|_| "writable workspace is unavailable")?;
    fs::remove_file("/work/allowed").map_err(|_| "writable workspace cleanup failed")?;
    let mut quota = File::create("/work/quota").map_err(|_| "quota probe could not start")?;
    let block = vec![0x5a_u8; 64 * 1024].into_boxed_slice();
    let mut quota_enforced = false;
    for _ in 0..32 {
        if quota.write_all(&block).is_err() {
            quota_enforced = true;
            break;
        }
    }
    if !quota_enforced {
        return Err("workspace quota was not enforced");
    }
    let address = SocketAddr::from(([203, 0, 113, 1], 9));
    if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
        return Err("network connection unexpectedly succeeded");
    }
    let network_namespace = fs::read_link("/proc/self/ns/net")
        .map_err(|_| "network namespace evidence is unavailable")?;
    println!(
        "{PROBE_PROTOCOL} BASELINE_OK {nonce} {}",
        network_namespace.to_string_lossy()
    );
    Ok(())
}

fn timeout_tree_probe(nonce: &str) -> std::result::Result<(), &'static str> {
    let child = Command::new("/worker")
        .args(["__sandbox-probe", "child", nonce])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|error| match error.kind() {
            io::ErrorKind::PermissionDenied => "descendant process creation was denied",
            io::ErrorKind::NotFound => "descendant executable was not found",
            _ => "descendant probe could not start",
        })?;
    std::mem::forget(child);
    println!("{PROBE_PROTOCOL} TREE_READY {nonce}");
    io::stdout()
        .flush()
        .map_err(|_| "tree marker could not be flushed")?;
    loop {
        thread::sleep(Duration::from_secs(1));
    }
}

fn child_probe() -> std::result::Result<(), &'static str> {
    loop {
        thread::sleep(Duration::from_secs(1));
    }
}

fn memory_probe(nonce: &str) -> std::result::Result<(), &'static str> {
    println!("{PROBE_PROTOCOL} MEMORY_READY {nonce}");
    io::stdout()
        .flush()
        .map_err(|_| "memory marker could not be flushed")?;
    let mut allocations = Vec::new();
    loop {
        let mut block = vec![0_u8; 1024 * 1024];
        for byte in block.iter_mut().step_by(4096) {
            *byte = 1;
        }
        allocations.push(block);
        std::hint::black_box(&allocations);
    }
}

fn output_probe() -> std::result::Result<(), &'static str> {
    let block = [b'X'; 4096];
    let mut stdout = io::stdout().lock();
    loop {
        stdout
            .write_all(&block)
            .map_err(|_| "output channel closed")?;
        stdout.flush().map_err(|_| "output channel flush failed")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker_protocol::{ArtifactId, StaticAnalysisConfig, WorkerLimits, WorkerRequest};

    fn worker_request(size: u64) -> WorkerRequest {
        WorkerRequest::new(
            ArtifactId::parse(format!("sha256:{}", "a".repeat(64))).unwrap(),
            size,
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
    fn command_policy_uses_fixed_boundaries_and_separate_path_arguments() {
        let spec = RunSpec {
            mode: "baseline",
            runtime: Duration::from_secs(1),
            watchdog: Duration::from_secs(2),
            memory_bytes: 64 * 1024 * 1024,
            output_bytes: 1024,
            workspace_bytes: 4096,
        };
        let arguments = bubblewrap_arguments(
            Path::new("/tmp/-worker"),
            Path::new("/tmp/../../artifact;touch-host"),
            "0123456789abcdef0123456789abcdef",
            spec,
        );
        assert!(arguments.iter().any(|argument| argument == "--unshare-all"));
        assert!(arguments.iter().any(|argument| argument == "--clearenv"));
        assert!(arguments
            .iter()
            .any(|argument| argument == "--disable-userns"));
        assert!(arguments.iter().any(|argument| argument == "--remount-ro"));
        assert!(arguments
            .iter()
            .any(|argument| argument == "/tmp/../../artifact;touch-host"));
        assert!(!arguments.iter().any(|argument| argument == "sh"));
        assert!(!arguments.iter().any(|argument| argument == "-c"));
    }

    #[test]
    fn worker_command_has_fixed_program_and_no_shell_or_proc_mount() {
        let spec = RunSpec {
            mode: "worker",
            runtime: Duration::from_secs(1),
            watchdog: Duration::from_secs(2),
            memory_bytes: 64 * 1024 * 1024,
            output_bytes: 1024,
            workspace_bytes: 4096,
        };
        let arguments = bubblewrap_worker_arguments(
            Path::new("/trusted/ctf-resolver-worker"),
            Path::new("/run/artifacts/sha256/-artifact;touch-host"),
            spec,
        );
        assert!(arguments.iter().any(|argument| argument == "--clearenv"));
        assert!(arguments.iter().any(|argument| argument == "--remount-ro"));
        assert!(arguments
            .iter()
            .any(|argument| argument == "/run/artifacts/sha256/-artifact;touch-host"));
        assert_eq!(arguments.last(), Some(&OsString::from("/worker")));
        for forbidden in ["sh", "-c", "--proc", "__sandbox-probe"] {
            assert!(!arguments.iter().any(|argument| argument == forbidden));
        }
    }

    #[test]
    fn artifact_launch_path_requires_content_addressed_read_only_layout() {
        let directory = tempfile::tempdir().unwrap();
        let sha_directory = directory.path().join("artifacts").join("sha256");
        fs::create_dir_all(&sha_directory).unwrap();
        let artifact = sha_directory.join("a".repeat(64));
        fs::write(&artifact, b"bytes").unwrap();
        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o400)).unwrap();
        let request = worker_request(5);
        assert_eq!(
            validate_artifact_path(&artifact, &request).unwrap(),
            artifact
        );

        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            validate_artifact_path(&artifact, &request)
                .unwrap_err()
                .kind(),
            ErrorKind::PolicyDenied
        );
        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o400)).unwrap();
        let wrong_size = worker_request(4);
        assert_eq!(
            validate_artifact_path(&artifact, &wrong_size)
                .unwrap_err()
                .kind(),
            ErrorKind::PolicyDenied
        );
        let link = sha_directory.join("b".repeat(64));
        std::os::unix::fs::symlink(&artifact, &link).unwrap();
        let linked_request = WorkerRequest::new(
            ArtifactId::parse(format!("sha256:{}", "b".repeat(64))).unwrap(),
            5,
            request.analysis.clone(),
            WorkerLimits::default(),
        )
        .unwrap();
        assert_eq!(
            validate_artifact_path(&link, &linked_request)
                .unwrap_err()
                .kind(),
            ErrorKind::PolicyDenied
        );
    }

    #[test]
    fn systemd_policy_has_independent_cgroup_limits() {
        let properties = systemd_properties(RunSpec {
            mode: "baseline",
            runtime: Duration::from_millis(250),
            watchdog: Duration::from_secs(2),
            memory_bytes: 64 * 1024 * 1024,
            output_bytes: 1024,
            workspace_bytes: 4096,
        });
        for required in [
            "KillMode=control-group",
            "RuntimeMaxSec=250ms",
            "MemoryMax=67108864",
            "MemorySwapMax=0",
            "TasksMax=32",
            "NoNewPrivileges=yes",
            "PrivateNetwork=yes",
        ] {
            assert!(properties.iter().any(|property| property == required));
        }
    }

    #[test]
    fn bounded_stream_caps_combined_output() {
        let total = Arc::new(AtomicUsize::new(0));
        let exceeded = Arc::new(AtomicBool::new(false));
        let first = read_bounded_stream(
            io::Cursor::new(vec![b'A'; 800]),
            1024,
            Arc::clone(&total),
            Arc::clone(&exceeded),
        );
        let second = read_bounded_stream(
            io::Cursor::new(vec![b'B'; 800]),
            1024,
            Arc::clone(&total),
            Arc::clone(&exceeded),
        );
        let stored = first.join().unwrap().unwrap().len() + second.join().unwrap().unwrap().len();
        assert_eq!(stored, 1024);
        assert!(exceeded.load(Ordering::Acquire));
    }

    #[test]
    fn probe_rejects_direct_uncontained_invocation() {
        assert_eq!(
            run_embedded_probe("baseline", "0123456789abcdef0123456789abcdef"),
            Err("probe nonce mismatch")
        );
    }

    #[test]
    fn writable_control_tool_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bwrap");
        fs::write(&path, b"not executable code").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            trusted_control_tool(&[path.to_str().unwrap()]),
            Err(DetectionProblem::UntrustedControlTool)
        ));
    }

    #[test]
    fn verification_fixture_is_removed_on_drop() {
        let fixture = VerificationFixture::create().unwrap();
        let directory = fixture.directory.clone();
        assert!(fixture.artifact.is_file());
        drop(fixture);
        assert!(!directory.exists());
    }
}
