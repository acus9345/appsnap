//! `appsnap` CLI library: argument definitions, hybrid target router, and command handlers.

pub mod cli;
pub mod commands;
pub mod router;

pub use cli::{Cli, Command};
pub use commands::{CliError, execute, execute_with_writer};
pub use router::AppSnapBackend;
