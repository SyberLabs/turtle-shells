//! Turtle owner CLI. P0 inspects policy; it does not enforce a sandbox.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use turtle_policy::plan::enforcement_plan;
use turtle_policy::{
    diff_authority, parse_manifest, policy_digest, PolicyError, TurtlePolicy, CLAIM_CEILING,
};

#[derive(Parser)]
#[command(
    name = "turtle",
    version,
    about = "Turtle P0 policy tools. No containment claim."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// Parse and validate a manifest.
    Check { manifest: PathBuf },
    /// Explain correlated grant clauses. Runtime mechanisms are not deployed in P0.
    Explain { manifest: PathBuf },
    /// Report semantic authority changes.
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[arg(long, value_enum, default_value_t = DiffFormat::Text)]
        format: DiffFormat,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum DiffFormat {
    Text,
    Json,
}

fn main() -> ExitCode {
    let Commands::Policy { command } = Cli::parse().command;
    let result = match command {
        PolicyCommands::Check { manifest } => check(&manifest),
        PolicyCommands::Explain { manifest } => explain(&manifest),
        PolicyCommands::Diff { old, new, format } => diff(&old, &new, format),
    };
    result.unwrap_or_else(|err| {
        let body = serde_json::json!({
            "code": err.reason_code().to_string(),
            "explanation": err.to_string(),
            "retryable": false
        });
        eprintln!("{body}");
        ExitCode::from(1)
    })
}

fn load(path: &Path) -> Result<TurtlePolicy, PolicyError> {
    let bytes = std::fs::read(path).map_err(|e| PolicyError::schema(e.to_string()))?;
    parse_manifest(&bytes)
}

fn check(path: &Path) -> Result<ExitCode, PolicyError> {
    let policy = load(path)?;
    println!("digest={}", policy_digest(&policy)?);
    println!(
        "valid TurtlePolicy `{}` with {} correlated grant clauses",
        policy.name(),
        policy.clauses().len()
    );
    println!("{CLAIM_CEILING}");
    Ok(ExitCode::SUCCESS)
}

fn strings<T: std::fmt::Display>(items: impl IntoIterator<Item = T>) -> Vec<String> {
    items.into_iter().map(|item| item.to_string()).collect()
}

fn explain(path: &Path) -> Result<ExitCode, PolicyError> {
    let policy = load(path)?;
    println!("Turtle P0 policy explanation");
    println!("claim_ceiling: {CLAIM_CEILING}");
    println!("name: {}", policy.name());
    println!("lifetime.maxSeconds: {}", policy.lifetime().max_seconds);
    println!(
        "budgets.domain.providerAttempts: {} (simulated only)",
        policy.limits().domain.provider_attempts
    );
    println!("clauses:");
    for clause in policy.clauses() {
        println!(
            "  - id={} effect={:?} actions={:?} resources={:?} credential={:?} recipients={:?} approval={:?}",
            clause.id,
            clause.effect,
            strings(&clause.actions),
            strings(&clause.resources),
            clause.credential.as_ref().map(ToString::to_string),
            strings(&clause.recipients),
            clause.obligations.approval
        );
    }
    println!("enforcement plan (not deployed in P0):");
    for req in enforcement_plan(&policy).requirements {
        println!(
            "  - {} plane={} mechanism={} status={:?} limitation={}",
            req.constraint_id, req.plane, req.mechanism, req.status, req.limitation
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn diff(old: &Path, new: &Path, format: DiffFormat) -> Result<ExitCode, PolicyError> {
    let diff = diff_authority(&load(old)?, &load(new)?);
    match format {
        DiffFormat::Json => match serde_json::to_string_pretty(&diff) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("{err}");
                return Ok(ExitCode::from(1));
            }
        },
        DiffFormat::Text => {
            for (title, entries) in [("widening", &diff.widening), ("narrowing", &diff.narrowing)] {
                println!("{title}:");
                for item in entries {
                    println!("  - {}: {}", item.dimension, item.detail);
                }
            }
            println!("potentially_widening: {}", diff.potentially_widening);
        }
    }
    // potentially_widening is set exactly when `widening` is non-empty.
    Ok(if diff.potentially_widening {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}
