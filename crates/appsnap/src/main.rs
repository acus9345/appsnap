//! `appsnap` CLI binary entrypoint.

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = appsnap::Cli::parse();
    match appsnap::execute(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
