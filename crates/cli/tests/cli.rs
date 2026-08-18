use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use std::fs;
use tempfile::tempdir;

#[test]
fn help_exposes_milestone_commands() {
    Command::cargo_bin("ctf-resolver")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("setup"))
        .stdout(predicate::str::contains("doctor"))
        .stdout(predicate::str::contains("tools"))
        .stdout(predicate::str::contains("sandbox"))
        .stdout(predicate::str::contains("analyze"))
        .stdout(predicate::str::contains("__sandbox-probe").not());
}

#[test]
fn sandbox_status_is_machine_readable_and_fails_closed() {
    let output = Command::cargo_bin("ctf-resolver")
        .unwrap()
        .args(["sandbox", "status", "--output", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let status: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(status["schema_version"], "ctf-resolver.sandbox-status/2");
    assert_eq!(status["profile"], "safe-static");
    assert_eq!(status["verification"], "not_run");
    assert_eq!(status["ready"], false);
    assert!(status["backend"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));
    let capabilities = status["capabilities"].as_array().unwrap();
    assert_eq!(capabilities.len(), 7);
    assert!(capabilities
        .iter()
        .all(|capability| capability["enforcement"] == "missing"));
    let rendered = String::from_utf8(output).unwrap();
    assert!(!rendered.contains(&std::env::current_dir().unwrap().display().to_string()));
}

#[test]
fn sandbox_text_status_states_launch_is_denied() {
    Command::cargo_bin("ctf-resolver")
        .unwrap()
        .args(["sandbox", "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("safe-static: unavailable"))
        .stdout(predicate::str::contains(
            "Worker authorization remains policy-denied.",
        ));
}

#[test]
fn sandbox_verify_reports_consistent_active_result() {
    let output = Command::cargo_bin("ctf-resolver")
        .unwrap()
        .args(["sandbox", "verify", "--output", "json"])
        .output()
        .unwrap();
    assert!(matches!(output.status.code(), Some(0 | 4)));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Actively verifying"));
    let status: Value = serde_json::from_slice(&output.stdout).unwrap();
    let ready = status["ready"].as_bool().unwrap();
    assert_eq!(ready, output.status.code() == Some(0));
    assert_eq!(
        status["verification"],
        if ready { "passed" } else { "failed" }
    );
    assert_eq!(
        status["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .all(|capability| capability["enforcement"] == "enforced"),
        ready
    );
}

#[test]
fn embedded_probe_refuses_direct_host_invocation() {
    let expected = if cfg!(target_os = "linux") {
        "probe nonce mismatch"
    } else {
        "supported only on Linux"
    };
    Command::cargo_bin("ctf-resolver")
        .unwrap()
        .args([
            "__sandbox-probe",
            "baseline",
            "0123456789abcdef0123456789abcdef",
        ])
        .assert()
        .code(4)
        .stderr(predicate::str::contains(expected));
}

#[test]
fn analyze_requires_no_ai_and_does_not_create_a_run() {
    let directory = tempdir().unwrap();
    let artifact = directory.path().join("artifact.txt");
    let runs = directory.path().join("runs");
    fs::write(&artifact, b"flag{sample}").unwrap();
    Command::cargo_bin("ctf-resolver")
        .unwrap()
        .arg("analyze")
        .arg(&artifact)
        .arg("--runs-dir")
        .arg(&runs)
        .assert()
        .code(4)
        .stderr(predicate::str::contains("--no-ai"));
    assert!(!runs.exists());
}

#[test]
fn analyze_writes_journal_content_addressed_artifact_and_reports() {
    let directory = tempdir().unwrap();
    let artifact = directory.path().join("..hostile-name.bin");
    let runs = directory.path().join("runs");
    let artifact_bytes =
        b"\x89PNG\r\n\x1a\nhello printable\0token=do-not-log\0<script>alert\0flag{deterministic}\0";
    fs::write(&artifact, artifact_bytes).unwrap();
    let output = Command::cargo_bin("ctf-resolver")
        .unwrap()
        .arg("analyze")
        .arg(&artifact)
        .arg("--no-ai")
        .arg("--runs-dir")
        .arg(&runs)
        .arg("--output")
        .arg("json")
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let command_result: Value = serde_json::from_slice(&output).unwrap();
    let run_id = command_result["run_id"].as_str().unwrap();
    let run_dir = runs.join(run_id);
    for name in ["events.jsonl", "report.json", "report.md", "manifest.json"] {
        assert!(run_dir.join(name).is_file(), "{name} should exist");
    }
    let report: Value =
        serde_json::from_slice(&fs::read(run_dir.join("report.json")).unwrap()).unwrap();
    assert_eq!(report["analysis"]["file_type"], "image/png");
    assert_eq!(
        report["analysis"]["flag_candidates"][0],
        "flag{deterministic}"
    );
    assert_eq!(report["security"]["network_used"], false);
    assert_eq!(report["security"]["sandboxed_worker_used"], false);
    let markdown = fs::read_to_string(run_dir.join("report.md")).unwrap();
    assert!(markdown.contains("&lt;script&gt;alert"));
    assert!(!markdown.contains("do-not-log"));
    let journal = fs::read_to_string(run_dir.join("events.jsonl")).unwrap();
    assert!(!journal.contains("hostile-name"));
    assert!(!journal.contains("do-not-log"));
    let events: Vec<Value> = journal
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.first().unwrap()["kind"], "run_started");
    assert_eq!(events.last().unwrap()["kind"], "run_completed");
    assert!(events
        .iter()
        .all(|event| event["schema_version"] == "ctf-resolver.event/2"));
    let manifest: Value =
        serde_json::from_slice(&fs::read(run_dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["schema_version"], "ctf-resolver.run-manifest/2");
    assert_eq!(manifest["analysis_execution"], "trusted-process");
    let artifact_entries: Vec<_> = fs::read_dir(run_dir.join("artifacts").join("sha256"))
        .unwrap()
        .collect();
    assert_eq!(artifact_entries.len(), 1);
    assert!(!artifact_entries[0]
        .as_ref()
        .unwrap()
        .file_name()
        .to_string_lossy()
        .contains("hostile"));
    let stored_artifact = artifact_entries[0].as_ref().unwrap().path();
    assert_eq!(fs::read(&stored_artifact).unwrap(), artifact_bytes);
    assert!(fs::metadata(stored_artifact)
        .unwrap()
        .permissions()
        .readonly());
}

#[test]
fn oversized_artifact_returns_stable_exit_and_no_preserved_partial() {
    let directory = tempdir().unwrap();
    let artifact = directory.path().join("large.bin");
    let runs = directory.path().join("runs");
    fs::write(&artifact, b"12345").unwrap();
    Command::cargo_bin("ctf-resolver")
        .unwrap()
        .arg("analyze")
        .arg(&artifact)
        .arg("--no-ai")
        .arg("--runs-dir")
        .arg(&runs)
        .arg("--max-artifact-bytes")
        .arg("4")
        .assert()
        .code(7)
        .stderr(predicate::str::contains("configured 4 byte limit"));
    let run_dir = fs::read_dir(&runs).unwrap().next().unwrap().unwrap().path();
    let artifact_root = run_dir.join("artifacts");
    let preserved = fs::read_dir(artifact_root)
        .unwrap()
        .flat_map(|entry| fs::read_dir(entry.unwrap().path()).unwrap())
        .count();
    assert_eq!(preserved, 0);
}

#[test]
fn sandboxed_analysis_rejects_oversized_configuration_before_ingestion() {
    let directory = tempdir().unwrap();
    let artifact = directory.path().join("artifact.bin");
    let runs = directory.path().join("runs");
    fs::write(&artifact, b"flag{not_ingested}").unwrap();
    Command::cargo_bin("ctf-resolver")
        .unwrap()
        .arg("analyze")
        .arg(&artifact)
        .arg("--no-ai")
        .arg("--sandbox-worker")
        .arg("--runs-dir")
        .arg(&runs)
        .arg("--max-strings-bytes")
        .arg((4 * 1024 * 1024 + 1).to_string())
        .assert()
        .code(4)
        .stderr(predicate::str::contains("string limits"));
    assert!(!runs.exists());
}

#[test]
fn setup_requires_explicit_confirmation_and_never_executes_plan() {
    let directory = tempdir().unwrap();
    let manifest = directory.path().join("tools.yaml");
    let marker = directory.path().join("must-not-exist");
    let platform = ctf_resolver_core::tools::current_platform();
    fs::write(
        &manifest,
        format!(
            r"
schema_version: ctf-resolver.tools/1
tools:
  - id: missing-tool
    kind: local-executable
    executables: [definitely-missing-ctf-tool]
    version_command: [definitely-missing-ctf-tool, --version]
    supported_platforms: [{platform}]
    requires_network: false
    accepts_secrets: false
    installers:
      {platform}:
        source: Official test source
        package: test-package
        command: [mkdir, {}]
        requires_privilege: false
",
            marker.display()
        ),
    )
    .unwrap();

    Command::cargo_bin("ctf-resolver")
        .unwrap()
        .arg("setup")
        .arg("--manifest")
        .arg(&manifest)
        .assert()
        .code(4)
        .stderr(predicate::str::contains("explicit --yes"));

    Command::cargo_bin("ctf-resolver")
        .unwrap()
        .arg("setup")
        .arg("--manifest")
        .arg(&manifest)
        .arg("--yes")
        .arg("--output")
        .arg("json")
        .assert()
        .code(3)
        .stderr(predicate::str::contains("no command was executed"))
        .stdout(predicate::str::contains("\"installs_executed\": false"))
        .stdout(predicate::str::contains("Official test source"));
    assert!(!marker.exists());
}

#[test]
fn shipped_manifest_supports_machine_readable_tools_and_doctor() {
    let workspace = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let manifest = workspace.join("tools.yaml");
    Command::cargo_bin("ctf-resolver")
        .unwrap()
        .arg("tools")
        .arg("list")
        .arg("--manifest")
        .arg(&manifest)
        .arg("--output")
        .arg("json")
        .assert()
        .success()
        .stdout(predicate::str::starts_with("["))
        .stdout(predicate::str::contains("\"id\": \"exiftool\""));

    let doctor = Command::cargo_bin("ctf-resolver")
        .unwrap()
        .arg("doctor")
        .arg("--manifest")
        .arg(&manifest)
        .arg("--output")
        .arg("json")
        .output()
        .unwrap();
    assert!(matches!(doctor.status.code(), Some(0 | 3 | 6)));
    serde_json::from_slice::<Value>(&doctor.stdout).unwrap();
}

#[test]
#[ignore = "creates a retained run for manual report inspection"]
fn create_retained_verification_run() {
    let runs = std::path::PathBuf::from(
        std::env::var_os("CTF_RESOLVER_VERIFY_DIR").expect("CTF_RESOLVER_VERIFY_DIR is required"),
    );
    let workspace = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let output = Command::cargo_bin("ctf-resolver")
        .unwrap()
        .arg("analyze")
        .arg(workspace.join("README.md"))
        .arg("--no-ai")
        .arg("--runs-dir")
        .arg(&runs)
        .arg("--output")
        .arg("json")
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let result: Value = serde_json::from_slice(&output).unwrap();
    println!("{}", result["run_directory"].as_str().unwrap());
}
