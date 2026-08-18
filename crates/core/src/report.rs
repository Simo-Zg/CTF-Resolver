use crate::analysis::AnalysisResult;
use crate::error::{Error, ErrorKind, Result};
use crate::journal::{read_events, Event, EventKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Report {
    pub schema_version: String,
    pub run_id: Uuid,
    pub status: String,
    pub artifact: ArtifactSummary,
    pub analysis: AnalysisResult,
    pub security: SecuritySummary,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ArtifactSummary {
    pub id: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct SecuritySummary {
    pub ai_used: bool,
    pub network_used: bool,
    pub artifact_executed: bool,
    pub archive_extracted: bool,
    pub sandboxed_worker_used: bool,
}

/// Regenerates JSON and Markdown projections from a validated event journal.
///
/// # Errors
///
/// Returns an error for malformed journal state, serialization failure, or
/// failed atomic output.
pub fn generate_reports(
    journal_path: impl AsRef<Path>,
    run_dir: impl AsRef<Path>,
) -> Result<Report> {
    let events = read_events(journal_path)?;
    let report = project_report(&events)?;
    let json = serde_json::to_vec_pretty(&report).map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            "could not serialize JSON report",
            source,
        )
    })?;
    atomic_create(run_dir.as_ref().join("report.json"), &json)?;
    atomic_create(
        run_dir.as_ref().join("report.md"),
        render_markdown(&report).as_bytes(),
    )?;
    Ok(report)
}

/// Projects report state exclusively from journaled events.
///
/// # Errors
///
/// Returns an interrupted error when required events are missing, duplicated,
/// malformed, or belong to different runs.
pub fn project_report(events: &[Event]) -> Result<Report> {
    let run_id = events
        .first()
        .map(|event| event.run_id)
        .ok_or_else(|| Error::new(ErrorKind::Interrupted, "event journal is empty"))?;
    if events.iter().any(|event| event.run_id != run_id) {
        return Err(Error::new(
            ErrorKind::Interrupted,
            "event journal contains more than one run identifier",
        ));
    }
    let artifact_data = one_event_data(events, EventKind::ArtifactIngested)?;
    let analysis_data = one_event_data(events, EventKind::AnalysisCompleted)?;
    let artifact: ArtifactSummary =
        serde_json::from_value(artifact_data.clone()).map_err(|source| {
            Error::with_source(
                ErrorKind::Interrupted,
                "artifact event does not match the report schema",
                source,
            )
        })?;
    let analysis: AnalysisResult =
        serde_json::from_value(analysis_data.clone()).map_err(|source| {
            Error::with_source(
                ErrorKind::Interrupted,
                "analysis event does not match the report schema",
                source,
            )
        })?;
    let completed = events
        .iter()
        .any(|event| event.kind == EventKind::RunCompleted);
    let worker_event = validated_worker_event(events)?;
    let findings_truncated = worker_event
        .and_then(|event| event.data.get("findings_truncated"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut limitations = vec![
        "Built-in signature detection is intentionally small and is not a full libmagic replacement."
            .to_owned(),
        "Archives are identified but never extracted in this milestone.".to_owned(),
        "Flag candidates are deterministic pattern matches and are not independently confirmed."
            .to_owned(),
    ];
    if findings_truncated {
        limitations.push(
            "Sandbox worker findings were deterministically truncated at an enforced response limit."
                .to_owned(),
        );
    }
    Ok(Report {
        schema_version: "ctf-resolver.report/2".to_owned(),
        run_id,
        status: if completed {
            "completed".to_owned()
        } else {
            "interrupted".to_owned()
        },
        artifact,
        analysis,
        security: SecuritySummary {
            ai_used: false,
            network_used: false,
            artifact_executed: false,
            archive_extracted: false,
            sandboxed_worker_used: worker_event.is_some(),
        },
        limitations,
    })
}

fn validated_worker_event(events: &[Event]) -> Result<Option<&Event>> {
    let started: Vec<_> = events
        .iter()
        .filter(|event| event.kind == EventKind::WorkerStarted)
        .collect();
    let completed: Vec<_> = events
        .iter()
        .filter(|event| event.kind == EventKind::WorkerCompleted)
        .collect();
    let verified_count = events
        .iter()
        .filter(|event| event.kind == EventKind::SandboxVerified)
        .count();
    if started.is_empty() && completed.is_empty() && verified_count == 0 {
        return Ok(None);
    }
    if started.len() != 1 || completed.len() != 1 || verified_count != 1 {
        return Err(Error::new(
            ErrorKind::Interrupted,
            "sandbox worker journal state is incomplete or duplicated",
        ));
    }
    let started_id = started[0].data.get("request_id").and_then(Value::as_str);
    let completed_id = completed[0].data.get("request_id").and_then(Value::as_str);
    let valid = started_id.is_some()
        && started_id == completed_id
        && completed[0].data.get("outcome").and_then(Value::as_str) == Some("succeeded")
        && completed[0]
            .data
            .get("syscall_policy")
            .and_then(Value::as_str)
            == Some(crate::worker_protocol::WORKER_SYSCALL_POLICY_VERSION)
        && completed[0]
            .data
            .get("findings_truncated")
            .and_then(Value::as_bool)
            .is_some();
    if !valid {
        return Err(Error::new(
            ErrorKind::Interrupted,
            "sandbox worker journal evidence is malformed or mismatched",
        ));
    }
    Ok(completed.first().copied())
}

fn one_event_data(events: &[Event], kind: EventKind) -> Result<&Value> {
    let mut matches = events.iter().filter(|event| event.kind == kind);
    let event = matches.next().ok_or_else(|| {
        Error::new(
            ErrorKind::Interrupted,
            format!("required {kind:?} event is missing"),
        )
    })?;
    if matches.next().is_some() {
        return Err(Error::new(
            ErrorKind::Interrupted,
            format!("journal contains duplicate {kind:?} events"),
        ));
    }
    Ok(&event.data)
}

fn render_markdown(report: &Report) -> String {
    let mut output = format!(
        "# CTF Resolver report\n\n\
         - Run: `{}`\n\
         - Status: {}\n\
         - Artifact: `sha256:{}`\n\
         - Size: {} bytes\n\
         - Detected type: `{}`\n\n\
         ## Security posture\n\n\
         No AI, network access, artifact execution, host application opening, or archive extraction occurred.\n\
         Static analysis execution: {}.\n\n\
         ## Flag candidates\n\n",
        report.run_id,
        report.status,
        report.artifact.sha256,
        report.artifact.size,
        markdown_escape(&report.analysis.file_type),
        if report.security.sandboxed_worker_used {
            "dedicated safe-static worker"
        } else {
            "trusted process"
        },
    );
    if report.analysis.flag_candidates.is_empty() {
        output.push_str("No flag candidate matched the configured patterns.\n");
    } else {
        for candidate in &report.analysis.flag_candidates {
            let _ = writeln!(output, "- `{}`", markdown_escape(candidate));
        }
    }
    output.push_str("\n## Printable strings\n\n");
    if report.analysis.strings.is_empty() {
        output.push_str("No printable strings met the configured minimum length.\n");
    } else {
        for string in &report.analysis.strings {
            let _ = writeln!(output, "- `{}`", markdown_escape(string));
        }
    }
    if report.analysis.strings_truncated {
        output.push_str("\nString output was truncated at the configured output limit.\n");
    }
    output.push_str("\n## Limitations\n\n");
    for limitation in &report.limitations {
        let _ = writeln!(output, "- {}", markdown_escape(limitation));
    }
    output
}

fn markdown_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('`', "\\`")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

/// Atomically creates or replaces a file using a synchronized sibling.
///
/// # Errors
///
/// Returns an error if the path has no explicit parent/name or if creating,
/// writing, syncing, or committing the sibling file fails.
pub fn atomic_create(path: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
    atomic_create_with(path.as_ref(), |file| {
        file.write_all(bytes).map_err(|source| {
            Error::with_source(ErrorKind::Internal, "could not write report output", source)
        })
    })
}

fn atomic_create_with(path: &Path, writer: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        Error::new(
            ErrorKind::PolicyDenied,
            "atomic output path must have an explicit parent directory",
        )
    })?;
    let file_name = path.file_name().ok_or_else(|| {
        Error::new(
            ErrorKind::PolicyDenied,
            "atomic output path must include a file name",
        )
    })?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        file_name.to_string_lossy(),
        Uuid::new_v4()
    ));
    let mut cleanup = TemporaryOutput {
        path: temporary.clone(),
        committed: false,
    };
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(|source| {
            Error::with_source(
                ErrorKind::Internal,
                "could not create atomic report output",
                source,
            )
        })?;
    writer(&mut file)?;
    file.sync_all().map_err(|source| {
        Error::with_source(ErrorKind::Internal, "could not sync report output", source)
    })?;
    drop(file);
    fs::rename(&temporary, path).map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            format!("could not atomically commit {}", path.display()),
            source,
        )
    })?;
    cleanup.committed = true;
    Ok(())
}

struct TemporaryOutput {
    path: PathBuf,
    committed: bool,
}

impl Drop for TemporaryOutput {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{atomic_create, atomic_create_with, project_report};
    use crate::analysis::AnalysisResult;
    use crate::journal::{Event, EventKind};
    use crate::{Error, ErrorKind};
    use serde_json::{json, to_value};
    use std::fs;
    use std::io::Write;
    use tempfile::tempdir;
    use uuid::Uuid;

    #[test]
    fn report_is_derived_from_events() {
        let run_id = Uuid::new_v4();
        let events = vec![
            Event::new(run_id, EventKind::RunStarted, json!({})),
            Event::new(
                run_id,
                EventKind::ArtifactIngested,
                json!({"id": "sha256:abc", "sha256": "abc", "size": 3}),
            ),
            Event::new(
                run_id,
                EventKind::AnalysisCompleted,
                to_value(AnalysisResult {
                    file_type: "text/plain".to_owned(),
                    strings: vec!["hello".to_owned()],
                    strings_truncated: false,
                    flag_candidates: vec![],
                })
                .unwrap(),
            ),
            Event::new(run_id, EventKind::RunCompleted, json!({})),
        ];
        let report = project_report(&events).unwrap();
        assert_eq!(report.status, "completed");
        assert_eq!(report.analysis.strings, vec!["hello"]);
    }

    #[test]
    fn worker_report_requires_matched_verified_journal_evidence() {
        let run_id = Uuid::new_v4();
        let request_id = Uuid::new_v4();
        let mut events = vec![
            Event::new(run_id, EventKind::RunStarted, json!({})),
            Event::new(
                run_id,
                EventKind::ArtifactIngested,
                json!({"id": "sha256:abc", "sha256": "abc", "size": 3}),
            ),
            Event::new(run_id, EventKind::SandboxVerified, json!({})),
            Event::new(
                run_id,
                EventKind::WorkerStarted,
                json!({"request_id": request_id}),
            ),
            Event::new(
                run_id,
                EventKind::WorkerCompleted,
                json!({
                    "request_id": request_id,
                    "outcome": "succeeded",
                    "syscall_policy": crate::worker_protocol::WORKER_SYSCALL_POLICY_VERSION,
                    "findings_truncated": true
                }),
            ),
            Event::new(
                run_id,
                EventKind::AnalysisCompleted,
                to_value(AnalysisResult {
                    file_type: "text/plain".to_owned(),
                    strings: vec![],
                    strings_truncated: true,
                    flag_candidates: vec![],
                })
                .unwrap(),
            ),
            Event::new(run_id, EventKind::RunCompleted, json!({})),
        ];
        let report = project_report(&events).unwrap();
        assert!(report.security.sandboxed_worker_used);
        assert!(report
            .limitations
            .iter()
            .any(|value| value.contains("deterministically truncated")));

        events.retain(|event| event.kind != EventKind::WorkerStarted);
        assert_eq!(
            project_report(&events).unwrap_err().kind(),
            ErrorKind::Interrupted
        );
    }

    #[test]
    fn atomic_create_replaces_existing_output_without_leaving_temporary_files() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("report.json");
        fs::write(&path, b"original").unwrap();
        atomic_create(path.clone(), b"replacement").unwrap();
        assert_eq!(fs::read(path).unwrap(), b"replacement");
        assert!(fs::read_dir(directory.path()).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));
    }

    #[test]
    fn interrupted_atomic_write_preserves_previous_output() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("report.json");
        fs::write(&path, b"original").unwrap();
        let result = atomic_create_with(&path, |file| {
            file.write_all(b"partial")?;
            Err(Error::new(
                ErrorKind::Interrupted,
                "simulated interrupted report write",
            ))
        });
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Interrupted);
        assert_eq!(fs::read(&path).unwrap(), b"original");
        assert!(fs::read_dir(directory.path()).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));
    }
}
