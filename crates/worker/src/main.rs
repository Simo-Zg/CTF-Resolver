use ctf_resolver_core::analysis::{analyze_file, compile_flag_patterns, AnalysisResult};
use ctf_resolver_core::worker_protocol::{
    parse_request_line, WorkerOutcome, WorkerRequest, WorkerResponse, WorkerStaticResult,
    MAX_WORKER_REQUEST_BYTES, WORKER_PROTOCOL_VERSION, WORKER_SYSCALL_POLICY_VERSION,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

const ARTIFACT_PATH: &str = "/input/artifact";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::from(70),
    }
}

fn run() -> Result<(), ()> {
    let request = read_request()?;
    let outcome = analyze_request(&request);
    let response = match outcome {
        Ok(result) => bounded_success_response(&request, result)?,
        Err((outcome, problem)) => WorkerResponse {
            protocol: WORKER_PROTOCOL_VERSION.to_owned(),
            request_id: request.request_id,
            outcome,
            result: None,
            problem: Some(problem.to_owned()),
        },
    };
    response.validate(&request).map_err(|_| ())?;
    let encoded = serde_json::to_vec(&response).map_err(|_| ())?;
    if encoded.len() > usize::try_from(request.limits.max_output_bytes).map_err(|_| ())? {
        return Err(());
    }
    io::stdout().lock().write_all(&encoded).map_err(|_| ())
}

fn read_request() -> Result<WorkerRequest, ()> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take((MAX_WORKER_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    parse_request_line(&bytes).map_err(|_| ())
}

fn analyze_request(
    request: &WorkerRequest,
) -> Result<AnalysisResult, (WorkerOutcome, &'static str)> {
    validate_sandbox_context().map_err(|problem| (WorkerOutcome::Denied, problem))?;
    apply_syscall_policy().map_err(|problem| (WorkerOutcome::Denied, problem))?;
    verify_artifact(request).map_err(|problem| (WorkerOutcome::Denied, problem))?;
    let patterns = compile_flag_patterns(&request.analysis.flag_patterns)
        .map_err(|_| (WorkerOutcome::Denied, "analysis configuration was rejected"))?;
    let analysis = analyze_file(ARTIFACT_PATH, &request.analysis.limits(), &patterns)
        .map_err(|_| (WorkerOutcome::Failed, "static artifact analysis failed"))?;
    verify_artifact(request).map_err(|problem| (WorkerOutcome::Denied, problem))?;
    Ok(analysis)
}

fn validate_sandbox_context() -> Result<(), &'static str> {
    if std::env::args_os().next().as_deref() != Some(std::ffi::OsStr::new("/worker"))
        || !std::env::current_dir().is_ok_and(|path| path == Path::new("/work"))
        || Path::new("/etc/passwd").exists()
    {
        return Err("worker sandbox context was not established");
    }
    let mut environment = std::env::vars_os();
    if !matches!(
        environment.next(),
        Some((key, value)) if key == "PWD" && value == std::ffi::OsStr::new("/work")
    ) || environment.next().is_some()
    {
        return Err("worker environment was not cleared");
    }
    let root_entries = std::fs::read_dir("/")
        .map_err(|_| "worker sandbox root could not be inspected")?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect::<BTreeSet<_>>();
    let expected = BTreeSet::from(["input".to_owned(), "work".to_owned(), "worker".to_owned()]);
    if root_entries != expected {
        return Err("worker sandbox root exposed unexpected entries");
    }
    Ok(())
}

fn verify_artifact(request: &WorkerRequest) -> Result<(), &'static str> {
    if std::fs::OpenOptions::new()
        .append(true)
        .open(ARTIFACT_PATH)
        .is_ok()
    {
        return Err("worker artifact mount was not read-only");
    }
    let mut file = File::open(ARTIFACT_PATH).map_err(|_| "worker artifact is unavailable")?;
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|_| "worker artifact could not be hashed")?;
        if read == 0 {
            break;
        }
        size = size
            .checked_add(read as u64)
            .ok_or("worker artifact size overflow")?;
        if size > request.artifact.size {
            return Err("worker artifact size does not match its reference");
        }
        hasher.update(&buffer[..read]);
    }
    let digest = format!("sha256:{:x}", hasher.finalize());
    if size != request.artifact.size || digest != request.artifact.id.as_str() {
        return Err("worker artifact identity does not match its reference");
    }
    Ok(())
}

fn bounded_success_response(
    request: &WorkerRequest,
    mut analysis: AnalysisResult,
) -> Result<WorkerResponse, ()> {
    let mut findings_truncated = false;
    if analysis.flag_candidates.len() > request.limits.max_findings {
        analysis
            .flag_candidates
            .truncate(request.limits.max_findings);
        analysis.strings.clear();
        analysis.strings_truncated = true;
        findings_truncated = true;
    } else {
        let remaining = request
            .limits
            .max_findings
            .saturating_sub(analysis.flag_candidates.len());
        if analysis.strings.len() > remaining {
            analysis.strings.truncate(remaining);
            analysis.strings_truncated = true;
            findings_truncated = true;
        }
    }

    loop {
        let response = WorkerResponse {
            protocol: WORKER_PROTOCOL_VERSION.to_owned(),
            request_id: request.request_id,
            outcome: WorkerOutcome::Succeeded,
            result: Some(WorkerStaticResult {
                analysis: analysis.clone(),
                findings_truncated,
                syscall_policy: WORKER_SYSCALL_POLICY_VERSION.to_owned(),
            }),
            problem: None,
        };
        let encoded = serde_json::to_vec(&response).map_err(|_| ())?;
        if encoded.len() <= usize::try_from(request.limits.max_output_bytes).map_err(|_| ())? {
            return Ok(response);
        }
        findings_truncated = true;
        if analysis.strings.pop().is_some() {
            analysis.strings_truncated = true;
        } else if analysis.flag_candidates.pop().is_none() {
            return Err(());
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn apply_syscall_policy() -> Result<(), &'static str> {
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
    use std::collections::BTreeMap;
    use std::convert::TryInto;

    let denied = [
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_add_key,
        libc::SYS_bind,
        libc::SYS_bpf,
        libc::SYS_chroot,
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_connect,
        libc::SYS_delete_module,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_finit_module,
        libc::SYS_fork,
        libc::SYS_init_module,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_io_uring_setup,
        libc::SYS_kexec_load,
        libc::SYS_keyctl,
        libc::SYS_listen,
        libc::SYS_mount,
        libc::SYS_name_to_handle_at,
        libc::SYS_open_by_handle_at,
        libc::SYS_perf_event_open,
        libc::SYS_pivot_root,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_ptrace,
        libc::SYS_reboot,
        libc::SYS_recvmmsg,
        libc::SYS_recvfrom,
        libc::SYS_recvmsg,
        libc::SYS_request_key,
        libc::SYS_sendmmsg,
        libc::SYS_sendmsg,
        libc::SYS_sendto,
        libc::SYS_setns,
        libc::SYS_shutdown,
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_swapoff,
        libc::SYS_swapon,
        libc::SYS_umount2,
        libc::SYS_unshare,
        libc::SYS_userfaultfd,
        libc::SYS_vfork,
    ];
    let rules = denied
        .into_iter()
        .map(|syscall| (syscall, vec![]))
        .collect::<BTreeMap<_, _>>();
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        std::env::consts::ARCH
            .try_into()
            .map_err(|_| "worker architecture has no seccomp policy")?,
    )
    .map_err(|_| "worker syscall policy could not be compiled")?;
    let program: BpfProgram = filter
        .try_into()
        .map_err(|_| "worker syscall policy could not be compiled")?;
    seccompiler::apply_filter(&program)
        .map_err(|_| "worker syscall policy could not be installed")?;

    let socket_denied = std::net::UdpSocket::bind("127.0.0.1:0")
        .is_err_and(|error| error.raw_os_error() == Some(libc::EPERM));
    let process_denied = std::process::Command::new("/worker")
        .spawn()
        .is_err_and(|error| error.raw_os_error() == Some(libc::EPERM));
    if !socket_denied || !process_denied {
        return Err("worker syscall policy self-check failed");
    }
    Ok(())
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn apply_syscall_policy() -> Result<(), &'static str> {
    Err("worker syscall policy is unavailable on this platform")
}

#[cfg(test)]
mod tests {
    use super::{bounded_success_response, validate_sandbox_context};
    use ctf_resolver_core::analysis::AnalysisResult;
    use ctf_resolver_core::worker_protocol::{
        ArtifactId, StaticAnalysisConfig, WorkerLimits, WorkerRequest,
    };

    fn request(max_findings: usize, max_output_bytes: u64) -> WorkerRequest {
        WorkerRequest::new(
            ArtifactId::parse(format!("sha256:{}", "a".repeat(64))).unwrap(),
            0,
            StaticAnalysisConfig {
                min_string_length: 4,
                max_strings_bytes: 1024,
                flag_patterns: vec!["flag".to_owned()],
            },
            WorkerLimits {
                max_findings,
                max_output_bytes,
                ..WorkerLimits::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn finding_limit_preserves_flags_before_strings() {
        let request = request(2, 4096);
        let response = bounded_success_response(
            &request,
            AnalysisResult {
                file_type: "text/plain".to_owned(),
                strings: vec!["one".to_owned(), "two".to_owned()],
                strings_truncated: false,
                flag_candidates: vec!["flag{one}".to_owned()],
            },
        )
        .unwrap();
        let result = response.result.unwrap();
        assert_eq!(result.analysis.flag_candidates, ["flag{one}"]);
        assert_eq!(result.analysis.strings, ["one"]);
        assert!(result.findings_truncated);
        assert!(result.analysis.strings_truncated);
    }

    #[test]
    fn dedicated_worker_refuses_direct_host_context() {
        assert!(validate_sandbox_context().is_err());
    }

    #[test]
    fn output_limit_truncates_deterministically() {
        let request = request(10, 400);
        let response = bounded_success_response(
            &request,
            AnalysisResult {
                file_type: "text/plain".to_owned(),
                strings: vec!["a".repeat(100), "b".repeat(100)],
                strings_truncated: false,
                flag_candidates: vec![],
            },
        )
        .unwrap();
        assert!(serde_json::to_vec(&response).unwrap().len() <= 400);
        assert!(response.result.unwrap().findings_truncated);
    }
}
