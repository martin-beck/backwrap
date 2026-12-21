// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about = "Configure rollback-aware execution")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Explore the change inventory in a backwrap result image.
    View {
        /// Filesystem image containing a backwrap changes inventory.
        image: PathBuf,
    },
    /// Inspect local prerequisites without claiming isolation is enforced.
    Doctor {
        /// Emit a versioned machine-readable report.
        #[arg(long)]
        json: bool,
    },
    /// Preview socket isolation selection without applying any restrictions.
    SocketPlan {
        /// Configuration file to check; defaults to the built-in configuration.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Plan for a live provider rather than an offline workload.
        #[arg(long)]
        live: bool,
    },
    /// Preview transaction retention, rollback and export settings; changes nothing.
    LifecyclePlan {
        /// Configuration file to check; defaults to retention.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Preview an explicit rollback request for this class.
        #[arg(long, value_enum)]
        rollback: Option<RollbackSelection>,
        /// Preview an independently retained filesystem result destination.
        #[arg(long)]
        export_result: Option<PathBuf>,
        /// Select which filesystem changes a future result image will include.
        #[arg(long, value_enum)]
        export_selection: Option<ExportSelection>,
    },
    /// Persist a rollback request without deleting transaction data.
    RollbackRequest {
        /// Existing trusted transaction record.
        record: PathBuf,
        /// New request file in a trusted directory; never overwritten.
        #[arg(long)]
        request_file: PathBuf,
        /// Transaction-owned class to request.
        #[arg(long, value_enum, default_value = "all")]
        class: RollbackSelection,
    },
    /// Print or validate an execution configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum RollbackSelection {
    All,
    Filesystem,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ExportSelection {
    All,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Print a default configuration to standard output.
    Template,
    /// Check the syntax and supported settings in a configuration file.
    Check {
        /// Configuration file to check.
        path: PathBuf,
    },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("backwrap: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().command {
        Command::View { image } => {
            #[cfg(target_os = "linux")]
            backwrap::result_viewer::open(&image)?;
            #[cfg(not(target_os = "linux"))]
            return Err(format!(
                "result image viewing is only supported on Linux: {}",
                image.display()
            )
            .into());
        }
        Command::Doctor { json } => {
            let report = backwrap::doctor::inspect();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Platform: {}", report.platform);
                println!("Bubblewrap: {}", report.bubblewrap.detail);
                println!("Landlock: {}", report.landlock.detail);
                println!("Execution: not implemented; no rollback guarantee is provided");
            }
        }
        Command::SocketPlan { config, live } => socket_plan(config, live)?,
        Command::LifecyclePlan {
            config,
            rollback,
            export_result,
            export_selection,
        } => lifecycle_plan(config, rollback, export_result, export_selection)?,
        Command::RollbackRequest {
            record,
            request_file,
            class,
        } => {
            let mut record = backwrap::durable_rollback::read(&record)?;
            record.request(match class {
                RollbackSelection::All => backwrap::durable_rollback::Class::All,
                RollbackSelection::Filesystem => backwrap::durable_rollback::Class::Filesystem,
            })?;
            backwrap::durable_rollback::write_request(&request_file, &record)?;
            println!(
                "Rollback request recorded; no data was deleted. A trusted supervisor must verify quiescence and artifact ownership before rollback."
            );
        }
        Command::Config { command } => match command {
            ConfigCommand::Template => {
                print!("{}", backwrap::config::template()?);
            }
            ConfigCommand::Check { path } => {
                let content = std::fs::read_to_string(&path).map_err(|error| {
                    std::io::Error::new(
                        error.kind(),
                        format!("cannot read {}: {error}", path.display()),
                    )
                })?;
                backwrap::config::parse(&content)?;
                println!(
                    "Configuration is valid. Execution and isolation are not implemented or verified."
                );
            }
        },
    }
    Ok(())
}

fn lifecycle_plan(
    path: Option<PathBuf>,
    requested: Option<RollbackSelection>,
    export: Option<PathBuf>,
    selection: Option<ExportSelection>,
) -> Result<(), Box<dyn std::error::Error>> {
    use backwrap::config::RollbackClass;
    let config = match path {
        Some(path) => backwrap::config::parse(&std::fs::read_to_string(path)?)?,
        None => backwrap::config::Config::default(),
    };
    let selected = match requested {
        Some(RollbackSelection::All) => RollbackClass::All,
        Some(RollbackSelection::Filesystem) => RollbackClass::Filesystem,
        None => config.lifecycle.rollback,
    };
    let export = export.or(config.lifecycle.export.destination);
    let _selection = selection.unwrap_or(match config.lifecycle.export.selection {
        backwrap::config::ExportSelection::All => ExportSelection::All,
    });
    println!(
        "Automatic rollback: {}",
        if config.lifecycle.auto_rollback {
            "requested"
        } else {
            "disabled (retain)"
        }
    );
    println!(
        "Rollback selection: {}",
        match selected {
            RollbackClass::All => "all supported transaction-owned classes",
            RollbackClass::Filesystem => "transaction-owned filesystem state",
        }
    );
    if let Some(path) = export {
        println!("Result export destination (unverified): {}", path.display());
    } else {
        println!("Result export destination: generate independent destination at execution time");
    }
    println!("Result export selection: all filesystem changes");
    println!(
        "Preview only: execution, export and rollback are not implemented; no state was changed."
    );
    println!("External effects cannot be undone by this plan.");
    Ok(())
}

#[cfg(target_os = "linux")]
fn socket_plan(config: Option<PathBuf>, live: bool) -> Result<(), Box<dyn std::error::Error>> {
    use backwrap::isolation_plan::{NetworkMode, SocketPolicy};

    let config = match config {
        Some(path) => backwrap::config::parse(&std::fs::read_to_string(path)?)?,
        None => backwrap::config::Config::default(),
    };
    let observation = backwrap::landlock_probe::observe();
    let fallback = backwrap::socket_filter::compile();
    let policy = backwrap::isolation_plan::select(
        config.isolation.unix_sockets,
        if live {
            NetworkMode::Live
        } else {
            NetworkMode::Offline
        },
        observation.classification,
        fallback.is_ok(),
    )
    .map_err(|error| {
        plan_error(
            error,
            observation
                .error
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            fallback.as_ref().err().map(String::as_str),
        )
    })?;
    println!(
        "Socket policy: {}",
        match policy {
            SocketPolicy::Landlock => "Landlock pathname and abstract socket isolation",
            SocketPolicy::SeccompOffline =>
                "offline seccomp fallback (outbound connections blocked)",
        }
    );
    println!("Preview only: no policy was applied and execution is not implemented.");
    Ok(())
}

#[cfg(target_os = "linux")]
fn plan_error(
    error: backwrap::isolation_plan::PlanError,
    landlock_detail: Option<&str>,
    fallback_detail: Option<&str>,
) -> std::io::Error {
    use backwrap::isolation_plan::PlanError;
    let detail = match error {
        PlanError::LandlockProbeFailed => landlock_detail,
        PlanError::OfflineFallbackUnavailable => fallback_detail,
        _ => None,
    };
    std::io::Error::other(match detail {
        Some(detail) => format!("{error}: {detail}"),
        None => error.to_string(),
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use backwrap::isolation_plan::PlanError;

    #[test]
    fn plan_errors_only_include_the_relevant_probe_detail() {
        let render =
            |error| plan_error(error, Some("landlock detail"), Some("seccomp detail")).to_string();
        let landlock = render(PlanError::LandlockProbeFailed);
        assert!(landlock.contains("landlock detail"));
        assert!(!landlock.contains("seccomp detail"));
        let seccomp = render(PlanError::OfflineFallbackUnavailable);
        assert!(seccomp.contains("seccomp detail"));
        assert!(!seccomp.contains("landlock detail"));
        for error in [
            PlanError::LandlockAbi9Required,
            PlanError::OfflineFallbackRequiresOfflineMode,
        ] {
            let message = render(error);
            assert!(!message.contains("landlock detail"));
            assert!(!message.contains("seccomp detail"));
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn socket_plan(_: Option<PathBuf>, _: bool) -> Result<(), Box<dyn std::error::Error>> {
    Err(std::io::Error::other("socket isolation planning currently requires Linux").into())
}
