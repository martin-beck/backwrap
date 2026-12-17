use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about = "Inspect support for rollback-aware execution")]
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
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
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
    }
    Ok(())
}
