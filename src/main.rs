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
    /// Inspect local prerequisites without claiming isolation is enforced.
    Doctor {
        /// Emit a versioned machine-readable report.
        #[arg(long)]
        json: bool,
    },
    /// Print or validate an execution configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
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
