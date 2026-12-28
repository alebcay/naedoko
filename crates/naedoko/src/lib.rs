//! The naedoko binary crate.
//!
//! The crate exposes the CLI entry and the version constant. The pipeline
//! entry will be re-exported here in a later task.

#![deny(missing_docs)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

pub mod cleanup;
pub mod cli;
/// Pipeline entry and disk assembly.
pub mod pipeline;

/// The semantic version of the tool.
pub const VERSION: &str = "0.1.0-dev";

/// Runs the command line and returns the process exit code (0/1/2).
pub fn run(
    prog: &str,
    args: &[String],
    stdout: &mut impl std::io::Write,
    stderr: &mut impl std::io::Write,
) -> i32 {
    cli::run(prog, args, stdout, stderr)
}
