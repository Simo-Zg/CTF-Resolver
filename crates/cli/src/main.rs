use clap::{Args, Parser, Subcommand, ValueEnum};
use ctf_resolver_core::error::{Error, ErrorKind};
use ctf_resolver_core::run::{analyze, AnalyzeOptions};
use ctf_resolver_core::sandbox::{
    run_embedded_probe, CapabilityEnforcement, SandboxBroker, VerificationState,
};
use ctf_resolver_core::tools::{ProbeLimits, ToolManifest, ToolStatus};
use ctf_resolver_core::Result;
use serde_json::json;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "ctf-resolver",
    version,
    about = "Secure deterministic triage for authorized CTF artifacts"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Display a missing-tool plan; this milestone never installs tools.
    Setup(ManifestArgs),
    /// Validate the tool registry and report local capabilities.
    Doctor(ManifestPath),
    /// Inspect declared analysis tools.
    Tools(ToolsArgs),
    /// Inspect fail-closed worker containment capabilities.
    Sandbox(SandboxArgs),
    #[command(name = "__sandbox-probe", hide = true)]
    SandboxProbe(SandboxProbeArgs),
    /// Perform bounded, offline, deterministic analysis.
    Analyze(AnalyzeArgs),
}

#[derive(Debug, Args)]
struct ManifestArgs {
    #[arg(long, default_value = "tools.yaml")]
    manifest: PathBuf,
    /// Explicitly acknowledge the displayed plan without installing it.
    #[arg(long)]
    yes: bool,
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    output: OutputFormat,
}

#[derive(Debug, Args)]
struct ManifestPath {
    #[arg(long, default_value = "tools.yaml")]
    manifest: PathBuf,
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    output: OutputFormat,
}

#[derive(Debug, Args)]
struct ToolsArgs {
    #[command(subcommand)]
    command: ToolsCommand,
}

#[derive(Debug, Subcommand)]
enum ToolsCommand {
    /// List manifest tools and read-only discovery results.
    List(ManifestPath),
}

#[derive(Debug, Args)]
struct SandboxArgs {
    #[command(subcommand)]
    command: SandboxCommand,
}

#[derive(Debug, Subcommand)]
enum SandboxCommand {
    /// Report passively discovered safe-static prerequisites without launching a process.
    Status(OutputArgs),
    /// Actively verify every safe-static containment boundary.
    Verify(OutputArgs),
}

#[derive(Debug, Args)]
struct SandboxProbeArgs {
    mode: String,
    nonce: String,
}

#[derive(Debug, Args)]
struct OutputArgs {
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    output: OutputFormat,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Args)]
struct AnalyzeArgs {
    path: PathBuf,
    /// Required security mode for this milestone.
    #[arg(long)]
    no_ai: bool,
    /// Run deterministic analysis in the verified dedicated Linux worker.
    #[arg(long)]
    sandbox_worker: bool,
    #[arg(long, default_value = ".ctf-resolver/runs")]
    runs_dir: PathBuf,
    #[arg(long, default_value_t = 256 * 1024 * 1024)]
    max_artifact_bytes: u64,
    #[arg(long, default_value_t = 1024 * 1024)]
    max_strings_bytes: usize,
    /// Replace the default flag pattern. May be supplied up to 16 times.
    #[arg(long = "flag-pattern")]
    flag_patterns: Vec<String>,
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    output: OutputFormat,
}

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
enum StableExit {
    ConfirmedFlag = 0,
    CompletedNoConfirmedFlag = 1,
    MissingDependency = 3,
    PolicyDenied = 4,
    ToolFailure = 6,
    InvalidArtifact = 7,
    Interrupted = 8,
    Internal = 10,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(exit_for_error(error.kind()) as u8)
        }
    }
}

fn dispatch(cli: Cli) -> Result<StableExit> {
    match cli.command {
        Command::Setup(args) => setup(&args),
        Command::Doctor(args) => doctor(&args),
        Command::Tools(ToolsArgs {
            command: ToolsCommand::List(args),
        }) => tools_list(&args),
        Command::Sandbox(SandboxArgs {
            command: SandboxCommand::Status(args),
        }) => sandbox_status(args.output, false),
        Command::Sandbox(SandboxArgs {
            command: SandboxCommand::Verify(args),
        }) => sandbox_status(args.output, true),
        Command::SandboxProbe(args) => {
            run_embedded_probe(&args.mode, &args.nonce)?;
            Ok(StableExit::ConfirmedFlag)
        }
        Command::Analyze(args) => analyze_command(args),
    }
}

fn sandbox_status(output: OutputFormat, verify: bool) -> Result<StableExit> {
    let broker = SandboxBroker::detect();
    let broker = if verify {
        eprintln!(
            "Actively verifying safe-static containment; no challenge artifact will be used."
        );
        broker.verify()
    } else {
        broker
    };
    let status = broker.status();
    match output {
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&status).map_err(|source| {
                Error::with_source(
                    ErrorKind::Internal,
                    "could not serialize sandbox status",
                    source,
                )
            })?
        ),
        OutputFormat::Text => {
            println!(
                "safe-static: {}",
                if status.ready { "ready" } else { "unavailable" }
            );
            println!("backend: {}", status.backend);
            println!("verification: {}", status.verification.as_str());
            for capability in &status.capabilities {
                let marker = if capability.enforcement == CapabilityEnforcement::Enforced {
                    "✓"
                } else {
                    "✗"
                };
                println!(
                    "{marker} {}: {}",
                    capability.capability.as_str(),
                    capability.detail
                );
            }
            if status.ready {
                println!(
                    "Worker authorization is available; no general-purpose launch command is exposed."
                );
            } else {
                println!("Worker authorization remains policy-denied.");
            }
        }
    }
    if verify && status.verification != VerificationState::Passed {
        Ok(StableExit::PolicyDenied)
    } else {
        Ok(StableExit::ConfirmedFlag)
    }
}

fn load_statuses(manifest: &PathBuf) -> Result<Vec<ToolStatus>> {
    Ok(ToolManifest::load(manifest)?.discover(ProbeLimits::default()))
}

fn setup(args: &ManifestArgs) -> Result<StableExit> {
    let statuses = load_statuses(&args.manifest)?;
    let missing: Vec<&ToolStatus> = statuses
        .iter()
        .filter(|status| status.supported && !status.found)
        .collect();
    if args.output == OutputFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": "ctf-resolver.setup-plan/1",
                "installs_executed": false,
                "tools": statuses
            }))
            .map_err(|source| Error::with_source(
                ErrorKind::Internal,
                "could not serialize setup plan",
                source
            ))?
        );
    } else {
        print_statuses(&statuses);
        if !missing.is_empty() {
            println!("\nProposed installation sources (display only):");
            for status in &missing {
                if let Some(installer) = &status.installer {
                    println!(
                        "  {}: {} / {} / command: {}{}",
                        status.id,
                        installer.source,
                        installer.package,
                        installer.command.join(" "),
                        if installer.requires_privilege {
                            " / privilege required"
                        } else {
                            ""
                        }
                    );
                } else {
                    println!(
                        "  {}: no official installer is declared for this platform",
                        status.id
                    );
                }
            }
        }
    }

    if missing.is_empty() {
        eprintln!("Setup check complete; all supported manifest tools were detected.");
        return Ok(StableExit::ConfirmedFlag);
    }
    let confirmed = if args.yes {
        true
    } else {
        request_confirmation()?
    };
    if !confirmed {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "setup plan declined; no installation command was executed",
        ));
    }
    eprintln!(
        "Plan acknowledged. Installation is not implemented in this milestone; no command was executed."
    );
    Ok(StableExit::MissingDependency)
}

fn request_confirmation() -> Result<bool> {
    if !io::stdin().is_terminal() {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "confirmation requires an interactive terminal or the explicit --yes option",
        ));
    }
    eprint!("Acknowledge this non-installing setup plan? [y/N] ");
    io::stderr().flush().map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            "could not display setup prompt",
            source,
        )
    })?;
    let mut response = String::new();
    io::stdin().read_line(&mut response).map_err(|source| {
        Error::with_source(
            ErrorKind::Internal,
            "could not read setup confirmation",
            source,
        )
    })?;
    Ok(matches!(
        response.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn doctor(args: &ManifestPath) -> Result<StableExit> {
    let statuses = load_statuses(&args.manifest)?;
    output_statuses(&statuses, args.output)?;
    let missing = statuses
        .iter()
        .any(|status| status.supported && !status.found);
    let failed = statuses
        .iter()
        .any(|status| status.supported && status.found && status.version.is_none());
    if failed {
        Ok(StableExit::ToolFailure)
    } else if missing {
        Ok(StableExit::MissingDependency)
    } else {
        Ok(StableExit::ConfirmedFlag)
    }
}

fn tools_list(args: &ManifestPath) -> Result<StableExit> {
    let statuses = load_statuses(&args.manifest)?;
    output_statuses(&statuses, args.output)?;
    Ok(StableExit::ConfirmedFlag)
}

fn output_statuses(statuses: &[ToolStatus], output: OutputFormat) -> Result<()> {
    match output {
        OutputFormat::Text => print_statuses(statuses),
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(statuses).map_err(|source| {
                Error::with_source(
                    ErrorKind::Internal,
                    "could not serialize tool discovery",
                    source,
                )
            })?
        ),
    }
    Ok(())
}

fn print_statuses(statuses: &[ToolStatus]) {
    for status in statuses {
        if !status.supported {
            println!("– {:<16} unsupported on this platform", status.id);
        } else if !status.found {
            println!("✗ {:<16} missing", status.id);
        } else if let Some(version) = &status.version {
            println!(
                "✓ {:<16} {}",
                status.id,
                version.lines().next().unwrap_or(version)
            );
        } else {
            println!(
                "! {:<16} {}",
                status.id,
                status.problem.as_deref().unwrap_or("version probe failed")
            );
        }
    }
}

fn analyze_command(args: AnalyzeArgs) -> Result<StableExit> {
    if !args.no_ai {
        return Err(Error::new(
            ErrorKind::PolicyDenied,
            "AI is not implemented; rerun deterministic analysis with --no-ai",
        ));
    }
    let flag_patterns = if args.flag_patterns.is_empty() {
        ctf_resolver_core::analysis::default_flag_patterns()
    } else {
        args.flag_patterns
    };
    if args.sandbox_worker {
        eprintln!(
            "Starting verified sandboxed deterministic analysis; the artifact will not be executed."
        );
    } else {
        eprintln!("Starting offline deterministic analysis; the artifact will not be executed.");
    }
    let outcome = analyze(
        args.path,
        &AnalyzeOptions {
            runs_root: args.runs_dir,
            max_artifact_bytes: args.max_artifact_bytes,
            max_strings_bytes: args.max_strings_bytes,
            flag_patterns,
            sandbox_worker: args.sandbox_worker,
        },
    )?;
    match args.output {
        OutputFormat::Text => {
            println!("Run: {}", outcome.run_id);
            println!("Report: {}", outcome.run_dir.join("report.md").display());
            println!(
                "Flag candidates: {} (none are independently confirmed)",
                outcome.report.analysis.flag_candidates.len()
            );
        }
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": "ctf-resolver.cli-result/1",
                "run_id": outcome.run_id,
                "run_directory": outcome.run_dir,
                "confirmed_flag_found": false,
                "flag_candidates": outcome.report.analysis.flag_candidates
            }))
            .map_err(|source| Error::with_source(
                ErrorKind::Internal,
                "could not serialize command result",
                source
            ))?
        ),
    }
    Ok(StableExit::CompletedNoConfirmedFlag)
}

const fn exit_for_error(kind: ErrorKind) -> StableExit {
    match kind {
        ErrorKind::MissingDependency => StableExit::MissingDependency,
        ErrorKind::PolicyDenied => StableExit::PolicyDenied,
        ErrorKind::ToolFailure => StableExit::ToolFailure,
        ErrorKind::InvalidArtifact => StableExit::InvalidArtifact,
        ErrorKind::Interrupted => StableExit::Interrupted,
        ErrorKind::Internal => StableExit::Internal,
    }
}
