use crate::error::{Error, ErrorKind, Result};
use crate::redaction::redact;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, System};

pub const TOOL_SCHEMA_VERSION: &str = "ctf-resolver.tools/1";
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolManifest {
    pub schema_version: String,
    pub tools: Vec<ToolDefinition>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolDefinition {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub trust: Option<String>,
    #[serde(default)]
    pub risk: Option<String>,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
    pub executables: Vec<String>,
    pub version_command: Vec<String>,
    pub supported_platforms: Vec<String>,
    pub requires_network: bool,
    pub accepts_secrets: bool,
    #[serde(default)]
    pub installers: BTreeMap<String, Installer>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Installer {
    pub source: String,
    pub package: String,
    pub command: Vec<String>,
    pub requires_privilege: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct ProbeLimits {
    pub timeout: Duration,
    pub max_memory_bytes: usize,
    pub max_output_bytes: usize,
}

impl Default for ProbeLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(3),
            max_memory_bytes: 256 * 1024 * 1024,
            max_output_bytes: 16 * 1024,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ToolStatus {
    pub id: String,
    pub supported: bool,
    pub found: bool,
    pub version: Option<String>,
    pub problem: Option<String>,
    pub installer: Option<Installer>,
}

impl ToolManifest {
    /// Loads and validates a bounded YAML tool registry.
    ///
    /// # Errors
    ///
    /// Returns an error for missing, oversized, malformed, unsupported, or
    /// policy-invalid manifests.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let metadata = fs::symlink_metadata(path).map_err(|source| {
            Error::with_source(
                ErrorKind::MissingDependency,
                format!("tool manifest not found at {}", path.display()),
                source,
            )
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(Error::new(
                ErrorKind::PolicyDenied,
                "tool manifest must be a regular, non-symlink file",
            ));
        }
        let file = File::open(path).map_err(|source| {
            Error::with_source(ErrorKind::Internal, "could not open tool manifest", source)
        })?;
        let mut bytes = Vec::new();
        file.take(MAX_MANIFEST_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|source| {
                Error::with_source(ErrorKind::Internal, "could not read tool manifest", source)
            })?;
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(Error::new(
                ErrorKind::PolicyDenied,
                "tool manifest exceeds the 1 MiB limit",
            ));
        }
        let manifest: Self = serde_yaml::from_slice(&bytes).map_err(|source| {
            Error::with_source(
                ErrorKind::PolicyDenied,
                "tool manifest is malformed",
                source,
            )
        })?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Applies the pure manifest policy checks used before discovery.
    ///
    /// # Errors
    ///
    /// Returns a policy error for invalid identifiers, duplicate tools,
    /// undeclared executables, unsafe command tokens, or unsupported kinds.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != TOOL_SCHEMA_VERSION {
            return Err(Error::new(
                ErrorKind::PolicyDenied,
                format!(
                    "unsupported tool manifest schema {}; expected {TOOL_SCHEMA_VERSION}",
                    self.schema_version
                ),
            ));
        }
        if self.tools.len() > 4096 {
            return Err(Error::new(
                ErrorKind::PolicyDenied,
                "tool manifest contains more than 4096 tools",
            ));
        }
        let mut ids = BTreeSet::new();
        for tool in &self.tools {
            validate_identifier(&tool.id, "tool id")?;
            if !ids.insert(tool.id.as_str()) {
                return Err(Error::new(
                    ErrorKind::PolicyDenied,
                    format!("duplicate tool id {}", tool.id),
                ));
            }
            if tool.kind != "local-executable" {
                return Err(Error::new(
                    ErrorKind::PolicyDenied,
                    format!("unsupported tool kind for {}", tool.id),
                ));
            }
            validate_tool_shape(tool)?;
            for executable in &tool.executables {
                validate_executable(executable)?;
            }
            if !tool
                .executables
                .iter()
                .any(|executable| executable == &tool.version_command[0])
            {
                return Err(Error::new(
                    ErrorKind::PolicyDenied,
                    format!(
                        "version command for {} must start with a declared executable",
                        tool.id
                    ),
                ));
            }
            validate_executable(&tool.version_command[0])?;
            for argument in &tool.version_command[1..] {
                validate_version_argument(argument)?;
            }
            for (platform, installer) in &tool.installers {
                if !matches!(platform.as_str(), "windows" | "linux" | "macos") {
                    return Err(Error::new(
                        ErrorKind::PolicyDenied,
                        format!(
                            "tool {} declares an unsupported installer platform",
                            tool.id
                        ),
                    ));
                }
                validate_text(&installer.source, "installer source")?;
                validate_text(&installer.package, "installer package")?;
                if installer.command.is_empty() || installer.command.len() > 64 {
                    return Err(Error::new(
                        ErrorKind::PolicyDenied,
                        format!("installer command for {} is empty", tool.id),
                    ));
                }
                for token in &installer.command {
                    validate_command_token(token)?;
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn discover(&self, limits: ProbeLimits) -> Vec<ToolStatus> {
        let platform = current_platform();
        self.tools
            .iter()
            .map(|tool| {
                let supported = tool
                    .supported_platforms
                    .iter()
                    .any(|candidate| candidate == platform);
                let installer = tool.installers.get(platform).cloned();
                if !supported {
                    return ToolStatus {
                        id: tool.id.clone(),
                        supported,
                        found: false,
                        version: None,
                        problem: Some("not supported on this platform".to_owned()),
                        installer,
                    };
                }
                let resolved = tool
                    .executables
                    .iter()
                    .find_map(|name| which::which(name).ok());
                let Some(executable_path) = resolved else {
                    return ToolStatus {
                        id: tool.id.clone(),
                        supported,
                        found: false,
                        version: None,
                        problem: Some("executable was not found on PATH".to_owned()),
                        installer,
                    };
                };
                match probe_version(tool, executable_path, limits) {
                    Ok(version) => ToolStatus {
                        id: tool.id.clone(),
                        supported,
                        found: true,
                        version: Some(version),
                        problem: None,
                        installer,
                    },
                    Err(problem) => ToolStatus {
                        id: tool.id.clone(),
                        supported,
                        found: true,
                        version: None,
                        problem: Some(problem.to_string()),
                        installer,
                    },
                }
            })
            .collect()
    }
}

fn probe_version(
    tool: &ToolDefinition,
    executable_path: PathBuf,
    limits: ProbeLimits,
) -> Result<String> {
    if limits.timeout.is_zero()
        || limits.max_memory_bytes < 16 * 1024 * 1024
        || limits.max_memory_bytes > 1024 * 1024 * 1024
        || limits.max_output_bytes == 0
        || limits.max_output_bytes > 1024 * 1024
    {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "tool probe limits are outside permitted bounds",
        ));
    }
    let mut command = Command::new(executable_path);
    command
        .args(&tool.version_command[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|source| {
        Error::with_source(
            ErrorKind::ToolFailure,
            format!("could not start version probe for {}", tool.id),
            source,
        )
    })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::new(ErrorKind::Internal, "version probe stdout was unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| Error::new(ErrorKind::Internal, "version probe stderr was unavailable"))?;
    let stdout_thread = read_bounded(stdout, limits.max_output_bytes);
    let stderr_thread = read_bounded(stderr, limits.max_output_bytes);
    let monitor_result = monitor_child(&mut child, limits);
    let stdout = join_reader(stdout_thread)?;
    let stderr = join_reader(stderr_thread)?;
    let status = monitor_result?;
    if stdout.1 || stderr.1 {
        return Err(Error::new(
            ErrorKind::ToolFailure,
            format!("version probe for {} exceeded its output limit", tool.id),
        ));
    }
    let combined = if stdout.0.trim().is_empty() {
        stderr.0
    } else {
        stdout.0
    };
    let version = sanitize_untrusted_output(&combined);
    if !status.success() {
        return Err(Error::new(
            ErrorKind::ToolFailure,
            format!("version probe for {} failed: {version}", tool.id),
        ));
    }
    if version.is_empty() {
        Ok("(version not reported)".to_owned())
    } else {
        Ok(version)
    }
}

fn monitor_child(
    child: &mut std::process::Child,
    limits: ProbeLimits,
) -> Result<std::process::ExitStatus> {
    let started = Instant::now();
    let pid = Pid::from_u32(child.id());
    let mut system = System::new();
    loop {
        if let Some(status) = child.try_wait().map_err(|source| {
            Error::with_source(ErrorKind::ToolFailure, "version probe wait failed", source)
        })? {
            return Ok(status);
        }
        system.refresh_process_specifics(pid, ProcessRefreshKind::new().with_memory());
        if system
            .process(pid)
            .is_some_and(|process| process.memory() > limits.max_memory_bytes as u64)
        {
            terminate_child(child);
            return Err(Error::new(
                ErrorKind::ToolFailure,
                "version probe exceeded its memory limit",
            ));
        }
        if started.elapsed() >= limits.timeout {
            terminate_child(child);
            return Err(Error::new(
                ErrorKind::ToolFailure,
                "version probe exceeded its time limit",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn terminate_child(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn read_bounded(
    reader: impl Read + Send + 'static,
    limit: usize,
) -> thread::JoinHandle<std::io::Result<(Vec<u8>, bool)>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        reader.take((limit + 1) as u64).read_to_end(&mut bytes)?;
        let truncated = bytes.len() > limit;
        bytes.truncate(limit);
        Ok((bytes, truncated))
    })
}

fn join_reader(
    handle: thread::JoinHandle<std::io::Result<(Vec<u8>, bool)>>,
) -> Result<(String, bool)> {
    let (bytes, truncated) = handle
        .join()
        .map_err(|_| Error::new(ErrorKind::ToolFailure, "version probe reader panicked"))?
        .map_err(|source| {
            Error::with_source(
                ErrorKind::ToolFailure,
                "could not capture version probe output",
                source,
            )
        })?;
    Ok((String::from_utf8_lossy(&bytes).into_owned(), truncated))
}

fn sanitize_untrusted_output(input: &str) -> String {
    let normalized: String = input
        .chars()
        .filter(|character| *character == '\n' || *character == '\t' || !character.is_control())
        .take(1024)
        .collect();
    redact(normalized.trim())
}

fn validate_identifier(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            format!("{label} contains unsupported characters"),
        ));
    }
    Ok(())
}

fn validate_tool_shape(tool: &ToolDefinition) -> Result<()> {
    if tool.categories.len() > 64
        || tool.executables.is_empty()
        || tool.executables.len() > 16
        || !(2..=8).contains(&tool.version_command.len())
        || tool.supported_platforms.is_empty()
        || tool.supported_platforms.len() > 3
        || tool.installers.len() > 3
    {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            format!("tool {} exceeds a manifest collection bound", tool.id),
        ));
    }
    validate_unique(&tool.categories, "tool categories")?;
    validate_unique(&tool.executables, "tool executables")?;
    validate_unique(&tool.supported_platforms, "supported platforms")?;
    for category in &tool.categories {
        validate_identifier(category, "tool category")?;
    }
    for value in [&tool.trust, &tool.risk].into_iter().flatten() {
        validate_identifier(value, "tool classification")?;
    }
    for value in [&tool.homepage, &tool.license].into_iter().flatten() {
        validate_text(value, "tool metadata")?;
    }
    if tool
        .supported_platforms
        .iter()
        .any(|platform| !matches!(platform.as_str(), "windows" | "linux" | "macos"))
    {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            format!("tool {} declares an unsupported platform", tool.id),
        ));
    }
    Ok(())
}

fn validate_executable(value: &str) -> Result<()> {
    validate_identifier(value.trim_end_matches(".exe"), "executable name")?;
    if value.contains('/') || value.contains('\\') {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "executable names must be PATH basenames",
        ));
    }
    Ok(())
}

fn validate_command_token(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 256
        || value.bytes().any(|byte| {
            byte.is_ascii_control()
                || byte.is_ascii_whitespace()
                || matches!(byte, b';' | b'&' | b'|' | b'`' | b'<' | b'>' | b'$')
        })
    {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "command token contains shell syntax, whitespace, controls, or is too long",
        ));
    }
    Ok(())
}

fn validate_version_argument(value: &str) -> Result<()> {
    if !value.starts_with('-')
        || value.len() > 64
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'=' | b'+')
        })
    {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "version arguments must be simple option switches; values and interpreter code are forbidden",
        ));
    }
    Ok(())
}

fn validate_text(value: &str, label: &str) -> Result<()> {
    if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            format!("{label} is empty, too long, or contains controls"),
        ));
    }
    Ok(())
}

fn validate_unique(values: &[String], label: &str) -> Result<()> {
    let unique: BTreeSet<&str> = values.iter().map(String::as_str).collect();
    if unique.len() != values.len() {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            format!("{label} contains duplicates"),
        ));
    }
    Ok(())
}

#[must_use]
pub const fn current_platform() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

#[cfg(test)]
mod tests {
    use super::{monitor_child, read_bounded, ProbeLimits, ToolManifest};
    use crate::ErrorKind;
    use std::fs;
    use std::io::Cursor;
    use std::process::{Command, Stdio};
    use std::time::Duration;
    use tempfile::tempdir;

    fn load_yaml(yaml: &str) -> crate::Result<ToolManifest> {
        let directory = tempdir().unwrap();
        let path = directory.path().join("tools.yaml");
        fs::write(&path, yaml).unwrap();
        ToolManifest::load(path)
    }

    #[test]
    fn rejects_malformed_and_unknown_manifest_fields() {
        let error = load_yaml("schema_version: ctf-resolver.tools/1\ntools: []\nunknown: true\n")
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PolicyDenied);
    }

    #[test]
    fn rejects_command_argument_injection() {
        let error = load_yaml(
            r#"
schema_version: ctf-resolver.tools/1
tools:
  - id: hostile
    kind: local-executable
    executables: [safe]
    version_command: [safe, "--version;remove-everything"]
    supported_platforms: [windows]
    requires_network: false
    accepts_secrets: false
"#,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PolicyDenied);
    }

    #[test]
    fn rejects_version_executable_outside_allowlist() {
        let error = load_yaml(
            r"
schema_version: ctf-resolver.tools/1
tools:
  - id: hostile
    kind: local-executable
    executables: [safe]
    version_command: [other, --version]
    supported_platforms: [windows]
    requires_network: false
    accepts_secrets: false
",
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PolicyDenied);
    }

    #[test]
    fn rejects_interpreter_payload_even_without_shell_metacharacters() {
        let error = load_yaml(
            r"
schema_version: ctf-resolver.tools/1
tools:
  - id: hostile
    kind: local-executable
    executables: [powershell]
    version_command: [powershell, -Command, Get-ChildItem]
    supported_platforms: [windows]
    requires_network: false
    accepts_secrets: false
",
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PolicyDenied);
    }

    #[test]
    fn bounded_reader_caps_output() {
        let result = read_bounded(Cursor::new(b"0123456789".to_vec()), 4)
            .join()
            .unwrap()
            .unwrap();
        assert_eq!(result.0, b"0123");
        assert!(result.1);
    }

    #[test]
    fn monitor_terminates_probe_on_timeout() {
        let executable = std::env::current_exe().unwrap();
        let mut child = Command::new(executable)
            .args([
                "--exact",
                "tools::tests::probe_limit_fixture",
                "--nocapture",
            ])
            .env("CTF_RESOLVER_TEST_PROBE_MODE", "sleep")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let error = monitor_child(
            &mut child,
            ProbeLimits {
                timeout: Duration::from_millis(25),
                ..ProbeLimits::default()
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ToolFailure);
    }

    #[test]
    fn monitor_terminates_probe_on_memory_limit() {
        let executable = std::env::current_exe().unwrap();
        let mut child = Command::new(executable)
            .args([
                "--exact",
                "tools::tests::probe_limit_fixture",
                "--nocapture",
            ])
            .env("CTF_RESOLVER_TEST_PROBE_MODE", "memory")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let error = monitor_child(
            &mut child,
            ProbeLimits {
                timeout: Duration::from_secs(5),
                max_memory_bytes: 32 * 1024 * 1024,
                ..ProbeLimits::default()
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ToolFailure);
    }

    #[test]
    fn probe_limit_fixture() {
        match std::env::var("CTF_RESOLVER_TEST_PROBE_MODE").as_deref() {
            Ok("sleep") => std::thread::sleep(Duration::from_secs(2)),
            Ok("memory") => {
                let mut allocation = vec![0_u8; 128 * 1024 * 1024];
                for byte in allocation.iter_mut().step_by(4096) {
                    *byte = 1;
                }
                std::thread::sleep(Duration::from_secs(2));
                std::hint::black_box(allocation);
            }
            _ => {}
        }
    }
}
