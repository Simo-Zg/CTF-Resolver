use crate::analysis::{analyze_file, compile_flag_patterns, default_flag_patterns, AnalysisLimits};
use crate::artifact::{ingest, prepare_run_directory, IngestLimits};
use crate::error::{Error, ErrorKind, Result};
use crate::journal::{Event, EventKind, Journal};
use crate::redaction::redact;
use crate::report::{atomic_create, generate_reports, Report};
use crate::sandbox::SandboxBroker;
use crate::worker_protocol::{
    ArtifactId, NetworkPolicy, StaticAnalysisConfig, WorkerLimits, WorkerOutcome, WorkerRequest,
    MAX_WORKER_FINDINGS, MAX_WORKER_OUTPUT_BYTES,
};
use serde::Serialize;
use serde_json::{json, to_value};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct AnalyzeOptions {
    pub runs_root: PathBuf,
    pub max_artifact_bytes: u64,
    pub max_strings_bytes: usize,
    pub flag_patterns: Vec<String>,
    pub sandbox_worker: bool,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            runs_root: PathBuf::from(".ctf-resolver").join("runs"),
            max_artifact_bytes: IngestLimits::default().max_artifact_bytes,
            max_strings_bytes: AnalysisLimits::default().max_strings_bytes,
            flag_patterns: default_flag_patterns(),
            sandbox_worker: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RunOutcome {
    pub run_id: Uuid,
    pub run_dir: PathBuf,
    pub report: Report,
}

/// Creates a run and performs the deterministic, offline analysis pipeline.
///
/// # Errors
///
/// Returns policy, artifact, interruption, or filesystem errors without
/// executing the input or making network requests.
pub fn analyze(path: impl AsRef<Path>, options: &AnalyzeOptions) -> Result<RunOutcome> {
    compile_flag_patterns(&options.flag_patterns)?;
    if options.sandbox_worker {
        StaticAnalysisConfig {
            min_string_length: AnalysisLimits::default().min_string_length,
            max_strings_bytes: options.max_strings_bytes,
            flag_patterns: options.flag_patterns.clone(),
        }
        .validate()?;
    }
    let (run_id, run_dir) = prepare_run_directory(&options.runs_root)?;
    let journal_path = run_dir.join("events.jsonl");
    let mut journal = Journal::create(&journal_path)?;
    journal.append(&Event::new(
        run_id,
        EventKind::RunStarted,
        json!({
            "mode": if options.sandbox_worker { "sandboxed-static-worker" } else { "trusted-static" },
            "network": "none",
            "max_artifact_bytes": options.max_artifact_bytes,
            "max_strings_bytes": options.max_strings_bytes
        }),
    ))?;

    let result = analyze_inner(path.as_ref(), options, run_id, &run_dir, &mut journal);
    match result {
        Ok(report) => Ok(RunOutcome {
            run_id,
            run_dir,
            report,
        }),
        Err(error) => {
            let _ = journal.append(&Event::new(
                run_id,
                EventKind::ActionFailed,
                json!({
                    "error_kind": format!("{:?}", error.kind()),
                    "message": error.to_string()
                }),
            ));
            Err(error)
        }
    }
}

fn analyze_inner(
    path: &Path,
    options: &AnalyzeOptions,
    run_id: Uuid,
    run_dir: &Path,
    journal: &mut Journal,
) -> Result<Report> {
    let artifact = ingest(
        path,
        run_dir,
        IngestLimits {
            max_artifact_bytes: options.max_artifact_bytes,
        },
    )?;
    let artifact_id = format!("sha256:{}", artifact.sha256);
    journal.append(&Event::new(
        run_id,
        EventKind::ArtifactIngested,
        json!({
            "id": artifact_id.clone(),
            "sha256": artifact.sha256.clone(),
            "size": artifact.size
        }),
    ))?;

    let (analysis, analysis_execution) = if options.sandbox_worker {
        (
            analyze_with_sandbox_worker(options, run_id, &artifact_id, &artifact, journal)?,
            "safe-static-worker",
        )
    } else {
        let patterns = compile_flag_patterns(&options.flag_patterns)?;
        (
            analyze_file(
                &artifact.stored_path,
                &AnalysisLimits {
                    max_strings_bytes: options.max_strings_bytes,
                    ..AnalysisLimits::default()
                },
                &patterns,
            )?,
            "trusted-process",
        )
    };
    journal.append(&Event::new(
        run_id,
        EventKind::AnalysisCompleted,
        to_value(&analysis).map_err(|source| {
            Error::with_source(
                ErrorKind::Internal,
                "could not serialize deterministic analysis",
                source,
            )
        })?,
    ))?;
    for candidate in &analysis.flag_candidates {
        journal.append(&Event::new(
            run_id,
            EventKind::FindingCreated,
            json!({
                "kind": "flag_candidate",
                "state": "candidate",
                "value": candidate,
                "method": "configured_regex"
            }),
        ))?;
    }
    journal.append(&Event::new(
        run_id,
        EventKind::RunCompleted,
        json!({
            "confirmed_flag_found": false,
            "flag_candidate_count": analysis.flag_candidates.len()
        }),
    ))?;
    write_run_manifest(run_dir, run_id, &artifact_id, analysis_execution)?;
    let report = generate_reports(journal.path(), run_dir)?;
    Ok(report)
}

fn analyze_with_sandbox_worker(
    options: &AnalyzeOptions,
    run_id: Uuid,
    artifact_id: &str,
    artifact: &crate::artifact::IngestedArtifact,
    journal: &mut Journal,
) -> Result<crate::analysis::AnalysisResult> {
    let request = build_worker_request(options, artifact_id, artifact.size)?;

    let broker = SandboxBroker::detect().verify();
    journal.append(&Event::new(
        run_id,
        EventKind::SandboxVerified,
        to_value(broker.status()).map_err(|source| {
            Error::with_source(
                ErrorKind::Internal,
                "could not serialize sandbox verification status",
                source,
            )
        })?,
    ))?;
    if !broker.status().ready {
        journal.append(&Event::new(
            run_id,
            EventKind::PolicyDenied,
            json!({
                "policy": "safe-static",
                "reason": "active containment verification did not prove every required capability"
            }),
        ))?;
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "sandboxed analysis denied: safe-static containment verification failed",
        ));
    }
    let authorized = broker.authorize(&request)?;
    journal.append(&Event::new(
        run_id,
        EventKind::WorkerStarted,
        json!({
            "request_id": request.request_id,
            "protocol": request.protocol,
            "backend": authorized.backend(),
            "artifact_id": artifact_id,
            "limits": request.limits
        }),
    ))?;
    let response = broker.execute(&authorized, &artifact.stored_path)?;
    analysis_from_worker_response(response, &request, authorized.backend(), run_id, journal)
}

fn build_worker_request(
    options: &AnalyzeOptions,
    artifact_id: &str,
    artifact_size: u64,
) -> Result<WorkerRequest> {
    let requested_output = u64::try_from(options.max_strings_bytes)
        .unwrap_or(u64::MAX)
        .saturating_mul(3)
        .saturating_add(1024 * 1024);
    WorkerRequest::new(
        ArtifactId::parse(artifact_id.to_owned())?,
        artifact_size,
        StaticAnalysisConfig {
            min_string_length: AnalysisLimits::default().min_string_length,
            max_strings_bytes: options.max_strings_bytes,
            flag_patterns: options.flag_patterns.clone(),
        },
        WorkerLimits {
            timeout_ms: 30_000,
            memory_bytes: 256 * 1024 * 1024,
            max_output_bytes: requested_output.clamp(1024 * 1024, MAX_WORKER_OUTPUT_BYTES),
            max_findings: MAX_WORKER_FINDINGS,
            network: NetworkPolicy::None,
        },
    )
}

fn analysis_from_worker_response(
    response: crate::worker_protocol::WorkerResponse,
    request: &WorkerRequest,
    backend: &str,
    run_id: Uuid,
    journal: &mut Journal,
) -> Result<crate::analysis::AnalysisResult> {
    if response.outcome != WorkerOutcome::Succeeded {
        journal.append(&Event::new(
            run_id,
            EventKind::WorkerCompleted,
            json!({
                "request_id": request.request_id,
                "protocol": request.protocol,
                "backend": backend,
                "outcome": match response.outcome {
                    WorkerOutcome::Failed => "failed",
                    WorkerOutcome::Denied => "denied",
                    WorkerOutcome::Succeeded => "succeeded"
                },
                "problem": redact(response.problem.as_deref().unwrap_or("worker failed"))
            }),
        ))?;
    }
    let result = match response.outcome {
        WorkerOutcome::Succeeded => response.result.ok_or_else(|| {
            Error::new(
                ErrorKind::PolicyDenied,
                "validated worker response omitted its static result",
            )
        })?,
        WorkerOutcome::Failed => {
            return Err(Error::new(
                ErrorKind::ToolFailure,
                redact(
                    response
                        .problem
                        .as_deref()
                        .unwrap_or("static worker failed"),
                ),
            ));
        }
        WorkerOutcome::Denied => {
            return Err(Error::new(
                ErrorKind::PolicyDenied,
                redact(
                    response
                        .problem
                        .as_deref()
                        .unwrap_or("static worker denied the request"),
                ),
            ));
        }
    };
    let mut analysis = result.analysis;
    analysis.file_type = redact(&analysis.file_type);
    analysis.strings = analysis.strings.iter().map(|value| redact(value)).collect();
    analysis.flag_candidates = analysis
        .flag_candidates
        .iter()
        .map(|value| redact(value))
        .collect();
    journal.append(&Event::new(
        run_id,
        EventKind::WorkerCompleted,
        json!({
            "request_id": request.request_id,
            "protocol": request.protocol,
            "backend": backend,
            "outcome": "succeeded",
            "syscall_policy": result.syscall_policy,
            "findings_truncated": result.findings_truncated,
            "string_count": analysis.strings.len(),
            "flag_candidate_count": analysis.flag_candidates.len()
        }),
    ))?;
    Ok(analysis)
}

#[derive(Serialize)]
struct RunManifest<'a> {
    schema_version: &'static str,
    run_id: Uuid,
    artifact_id: &'a str,
    journal: &'static str,
    policies: RunPolicies,
    analysis_execution: &'a str,
}

#[derive(Serialize)]
struct RunPolicies {
    ai: &'static str,
    network: &'static str,
    artifact_execution: &'static str,
    archive_extraction: &'static str,
}

fn write_run_manifest(
    run_dir: &Path,
    run_id: Uuid,
    artifact_id: &str,
    analysis_execution: &str,
) -> Result<()> {
    let manifest = RunManifest {
        schema_version: "ctf-resolver.run-manifest/2",
        run_id,
        artifact_id,
        journal: "events.jsonl",
        policies: RunPolicies {
            ai: "disabled",
            network: "disabled",
            artifact_execution: "denied",
            archive_extraction: "denied",
        },
        analysis_execution,
    };
    let bytes = serde_json::to_vec_pretty(&manifest).map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            "could not serialize run manifest",
            source,
        )
    })?;
    atomic_create(run_dir.join("manifest.json"), &bytes)
}
