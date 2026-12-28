//! The naedoko binary.
//!
//! A thin wrapper around the library entry `naedoko::run`. Argument
//! parsing and dispatch live in the library; this module only adapts
//! the process environment to the library's `run` signature.
//!
//! Divergence from the Go tool: Go passes the raw byte string
//! `os.Args` on to the CLI. Here, arguments that are not valid UTF-8
//! are decoded with `to_string_lossy`, which substitutes U+FFFD for
//! each invalid sequence.

use std::path::Path;

fn main() {
    let mut argv = std::env::args_os();
    let prog = argv
        .next()
        .map(|a| {
            Path::new(&a)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| a.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "naedoko".to_string());
    let args: Vec<String> = argv.map(|a| a.to_string_lossy().into_owned()).collect();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let code = naedoko::run(&prog, &args, &mut stdout.lock(), &mut stderr.lock());
    std::process::exit(code);
}
