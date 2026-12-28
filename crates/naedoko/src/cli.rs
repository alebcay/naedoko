//! CLI parsing and dispatch for naedoko.

#![deny(missing_docs)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::path::Path;

use clap::{Arg, ArgAction, Command, error::ContextKind, error::ErrorKind};
use naedoko_seed::Manifest;

/// Exits the process with the given code, for signal handling.
///
/// This wrapper adapts `std::process::exit` (which diverges) to the
/// `fn(i32)` type expected by the cleanup registry.
fn exit_process(code: i32) {
    std::process::exit(code);
}

/// Parsed command-line options.
#[derive(Debug, Clone)]
pub struct CliOptions {
    /// Verbose flag.
    pub verbose: bool,
    /// Help flag.
    pub help: bool,
    /// Version flag.
    pub version: bool,
    /// Disk size in GiB, 0 when absent.
    pub disk_size_gib: i64,
    /// Filesystem name, empty when absent.
    pub filesystem: String,
    /// Seed manifest path, empty when absent.
    pub seed_path: String,
    /// Seed machine name, empty when absent.
    pub seed_node: String,
    /// Positional arguments.
    pub positional: Vec<String>,
}

/// Parses a disk size string into GiB.
///
/// The minimum is 2 and the maximum is 4096. Suffixes `gib` and `g` are
/// accepted case-insensitively and with surrounding whitespace.
pub fn parse_disk_size(s: &str) -> Result<i64, String> {
    let lower = s.trim().to_ascii_lowercase();
    let without_gib = if let Some(stripped) = lower.strip_suffix("gib") {
        stripped
    } else {
        &lower
    };
    let without_g = if let Some(stripped) = without_gib.strip_suffix('g') {
        stripped
    } else {
        without_gib
    };
    let t = without_g;
    let n: i64 = t
        .parse()
        .map_err(|_| format!("invalid disk size {:?} (want a number of GiB, e.g. 10)", t))?;
    if !(2..=4096).contains(&n) {
        return Err(format!("disk size {n} GiB out of range (2..4096)"));
    }
    Ok(n)
}

/// Builds the clap command for the given program name.
fn build_command(_prog: &str) -> Command {
    Command::new("naedoko")
        .disable_version_flag(true)
        .disable_help_flag(true)
        .arg(
            Arg::new("help")
                .short('h')
                .long("help")
                .action(ArgAction::SetTrue)
                .help("Show this help message"),
        )
        .arg(
            Arg::new("verbose")
                .short('v')
                .long("verbose")
                .action(ArgAction::SetTrue)
                .help("Enable verbose output"),
        )
        .arg(
            Arg::new("version")
                .long("ver")
                .alias("version")
                .action(ArgAction::SetTrue)
                .help("Show version information"),
        )
        .arg(
            Arg::new("disk-size")
                .long("disk-size")
                .value_name("N")
                .num_args(1)
                .require_equals(true)
                .help("Size of the disk in GiB"),
        )
        .arg(
            Arg::new("filesystem")
                .long("filesystem")
                .value_name("FS")
                .num_args(1)
                .require_equals(true)
                .help("Root filesystem"),
        )
        .arg(
            Arg::new("seed")
                .long("seed")
                .value_name("PATH")
                .num_args(1)
                .help("Seed manifest path"),
        )
        .arg(
            Arg::new("node")
                .long("node")
                .value_name("NAME")
                .num_args(1)
                .help("Machine name from the manifest"),
        )
        .arg(
            Arg::new("positional")
                .num_args(0..)
                .help("Positional arguments"),
        )
}

/// Parses the command line arguments.
pub fn parse_args(args: &[String]) -> Result<CliOptions, String> {
    let cmd = build_command("prog");
    let full: Vec<String> = std::iter::once("prog".to_string())
        .chain(args.iter().cloned())
        .collect();
    let m = match cmd.try_get_matches_from(full) {
        Ok(m) => m,
        Err(e) => {
            let kind = e.kind();
            match kind {
                ErrorKind::UnknownArgument => {
                    let arg = e
                        .get(ContextKind::InvalidArg)
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "unknown".to_string());
                    return Err(format!("unknown option: {arg}"));
                }
                ErrorKind::NoEquals => {
                    let raw = e
                        .get(ContextKind::InvalidArg)
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    let flag = raw.split('=').next().unwrap_or(&raw);
                    return Err(format!("unknown option: {flag}"));
                }
                ErrorKind::InvalidValue => {
                    let raw = e
                        .get(ContextKind::InvalidArg)
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    let flag = raw
                        .split(' ')
                        .next()
                        .unwrap_or(&raw)
                        .split('=')
                        .next()
                        .unwrap_or(&raw);
                    return Err(format!("{flag} needs a value, for example {flag}=<value>"));
                }
                _ => {
                    // Fallback: use the clap message without colors.
                    // Clap's display includes ANSI codes when colors are on;
                    // we strip them by using the debug string without styling.
                    // For simplicity return the error's string.
                    return Err(e.to_string());
                }
            }
        }
    };

    let verbose = m.get_flag("verbose");
    let help = m.get_flag("help");
    let version = m.get_flag("version");

    let disk_opt = m.get_one::<String>("disk-size").cloned();
    let filesystem_opt = m.get_one::<String>("filesystem").cloned();
    let seed_opt = m.get_one::<String>("seed").cloned();
    let node_opt = m.get_one::<String>("node").cloned();
    let positional: Vec<String> = m
        .get_many::<String>("positional")
        .map(|v| v.cloned().collect())
        .unwrap_or_default();

    // Filesystem validation: allowed values are ext4, xfs, btrfs.
    if let Some(fs) = &filesystem_opt
        && !["ext4", "xfs", "btrfs"].contains(&fs.as_str())
    {
        return Err(format!(
            "unknown filesystem {:?} (want ext4, xfs or btrfs)",
            fs
        ));
    }

    // Seed and node empty checks: the `=` form with empty value.
    if let Some(s) = &seed_opt
        && s.is_empty()
    {
        return Err("--seed needs a path to a seed manifest".to_string());
    }
    if let Some(n) = &node_opt
        && n.is_empty()
    {
        return Err("--node needs a machine name from the manifest".to_string());
    }

    // Disk size parsing.
    let disk_size_gib = if let Some(ref s) = disk_opt {
        parse_disk_size(s)?
    } else {
        0
    };

    // --node requires --seed.
    if node_opt.is_some() && seed_opt.is_none() {
        return Err("--node needs --seed; name the manifest file".to_string());
    }

    let filesystem = filesystem_opt.unwrap_or_default();
    let seed_path = seed_opt.unwrap_or_default();
    let seed_node = node_opt.unwrap_or_default();

    Ok(CliOptions {
        verbose,
        help,
        version,
        disk_size_gib,
        filesystem,
        seed_path,
        seed_node,
        positional,
    })
}

/// Prints usage information.
pub fn print_usage(w: &mut impl std::io::Write, prog: &str) {
    let _ = writeln!(
        w,
        "Usage: {prog} [OPTIONS] <image-reference> <output-qcow2>"
    );
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "Convert a bootc container image to a bootable QCOW2 disk image with no"
    );
    let _ = writeln!(
        w,
        "root privileges, loop devices, mounts or network access to the image."
    );
    let _ = writeln!(
        w,
        "The OSTree repository is read straight from the image layers, the"
    );
    let _ = writeln!(
        w,
        "deployment tree is assembled entirely in memory, and the ESP is"
    );
    let _ = writeln!(
        w,
        "assembled from the shim and GRUB2 binaries found inside the image."
    );
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "There is a single mode (offline bootable image construction). The"
    );
    let _ = writeln!(
        w,
        "command line is just the image reference and the output path."
    );
    let _ = writeln!(w);
    let _ = writeln!(w, "Arguments:");
    let _ = writeln!(w, "  image-reference    Image to convert:");
    let _ = writeln!(
        w,
        "                     - oci://<path>        OCI layout directory"
    );
    let _ = writeln!(
        w,
        "                     - docker-archive:<f>  docker-save archive file"
    );
    let _ = writeln!(
        w,
        "                     - <dir>               extracted docker-save or OCI layout directory"
    );
    let _ = writeln!(
        w,
        "                     - <file.tar>          docker-save archive file"
    );
    let _ = writeln!(
        w,
        "                     - docker://<ref>      registry reference (needs podman or docker)"
    );
    let _ = writeln!(
        w,
        "                     - <ref>               bare registry reference (needs podman or docker)"
    );
    let _ = writeln!(w, "  output-qcow2       Path for the output QCOW2 file");
    let _ = writeln!(w);
    let _ = writeln!(w, "Options:");
    let _ = writeln!(w, "  -h, --help         Show this help message");
    let _ = writeln!(w, "  --ver, --version   Show version information");
    let _ = writeln!(w, "  -v, --verbose      Enable verbose output");
    let _ = writeln!(
        w,
        "  --disk-size=N      Size of the disk in GiB (default 10)"
    );
    let _ = writeln!(
        w,
        "  --filesystem=FS    Root filesystem: ext4 (default), xfs (pure Go,"
    );
    let _ = writeln!(
        w,
        "                     boots on Fedora) or btrfs (not yet implemented;"
    );
    let _ = writeln!(w, "                     fails with a clear error)");
    let _ = writeln!(
        w,
        "  --seed=PATH        Seed the machine identity from a manifest (TOML)."
    );
    let _ = writeln!(
        w,
        "                     A stanza path under /var/ lands in the stateroot"
    );
    let _ = writeln!(
        w,
        "                     var; a path under /etc/ lands in the deployment"
    );
    let _ = writeln!(
        w,
        "                     /etc and replaces the image copy. Images with a"
    );
    let _ = writeln!(
        w,
        "                     transient /etc must use /var paths (the build"
    );
    let _ = writeln!(
        w,
        "                     refuses /etc stanzas there). Write mode as an"
    );
    let _ = writeln!(
        w,
        "                     octal literal (0o600): a plain number is decimal,"
    );
    let _ = writeln!(w, "                     so 640 means 0o1200, not 0o640.");
    let _ = writeln!(
        w,
        "  --node=NAME        The machine from the manifest to seed; optional"
    );
    let _ = writeln!(
        w,
        "                     when the manifest holds exactly one machine"
    );
    let _ = writeln!(w);
    let _ = writeln!(w, "Examples:");
    let _ = writeln!(w, "  {prog} dir/extracted-image image.qcow2");
    let _ = writeln!(w, "  {prog} docker-archive:fedora-bootc.tar image.qcow2");
    let _ = writeln!(
        w,
        "  {prog} docker://ghcr.io/fedora/fedora-bootc:45 image.qcow2"
    );
    let _ = writeln!(w, "  {prog} oci://./oci-layout image.qcow2");
    let _ = writeln!(
        w,
        "  {prog} --seed=examples/seed/basic.toml docker://quay.io/fedora/fedora-bootc:45 node.qcow2"
    );
    let _ = writeln!(w);
    let _ = writeln!(w, "Requirements:");
    let _ = writeln!(
        w,
        "  - Fully unprivileged and offline; no external tools are required at"
    );
    let _ = writeln!(w, "    runtime (pure Go).");
    let _ = writeln!(
        w,
        "  - podman or docker only when pulling an image from a registry"
    );
    let _ = writeln!(w);
    let _ = writeln!(w, "Output:");
    let _ = writeln!(
        w,
        "  A bootable UEFI image: GPT disk with an ESP (FAT32) and a root"
    );
    let _ = writeln!(
        w,
        "  filesystem (ext4 by default, or XFS) with the OSTree deployment"
    );
    let _ = writeln!(
        w,
        "  (SELinux contexts and capabilities restored verbatim), a BLS boot"
    );
    let _ = writeln!(
        w,
        "  entry, and the repository trimmed to the commit's closure. Boots with"
    );
    let _ = writeln!(w, "  EDK2/OVMF firmware.");
}

/// Runs the pipeline stub.
///
/// The stub always fails so the exit-1 path is testable. The `btrfs` case
/// returns the not-implemented error that names `ext4` and `xfs`.
fn run_pipeline_stub(
    _image_ref: &str,
    _output_path: &str,
    _disk_gib: i64,
    filesystem: &str,
    _seed_machine: Option<&naedoko_seed::Machine>,
    _verbose: bool,
    _stderr: &mut impl std::io::Write,
) -> Result<(), String> {
    if filesystem == "btrfs" {
        return Err(
            "btrfs is not implemented in this build (see docs/plan-portable-offline.md, Phase 6c); use --filesystem=ext4 or --filesystem=xfs".to_string(),
        );
    }
    Err("pipeline stub: not yet implemented".to_string())
}

/// Runs the command line and returns the process exit code.
pub fn run(
    prog: &str,
    args: &[String],
    stdout: &mut impl std::io::Write,
    stderr: &mut impl std::io::Write,
) -> i32 {
    crate::cleanup::install_signal_handlers(exit_process);
    let opts = match parse_args(args) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(stderr, "Error: {e}\n");
            print_usage(stderr, prog);
            return 2;
        }
    };

    if opts.help {
        print_usage(stdout, prog);
        return 0;
    }
    if opts.version {
        let _ = writeln!(stdout, "naedoko {}", crate::VERSION);
        return 0;
    }

    let disk_gib = if opts.disk_size_gib == 0 {
        10
    } else {
        opts.disk_size_gib
    };
    let filesystem = if opts.filesystem.is_empty() {
        "ext4".to_string()
    } else {
        opts.filesystem.clone()
    };

    if opts.positional.len() != 2 {
        let _ = writeln!(
            stderr,
            "Error: expected exactly 2 arguments, got {}\n",
            opts.positional.len()
        );
        print_usage(stderr, prog);
        return 2;
    }

    let image_ref = opts.positional[0].clone();
    let output_path = opts.positional[1].clone();

    let seed_machine_owned: Option<naedoko_seed::Machine> = if !opts.seed_path.is_empty() {
        let manifest = match Manifest::load(Path::new(&opts.seed_path)) {
            Ok(m) => m,
            Err(e) => {
                let _ = writeln!(stderr, "Error: {e}\n");
                print_usage(stderr, prog);
                return 2;
            }
        };
        let machine = match manifest.select(&opts.seed_node) {
            Ok(m) => m.clone(),
            Err(e) => {
                let _ = writeln!(stderr, "Error: {e}\n");
                print_usage(stderr, prog);
                return 2;
            }
        };
        let _ = writeln!(
            stderr,
            "seeding machine {} from {}",
            machine.name, opts.seed_path
        );
        Some(machine)
    } else {
        None
    };

    let seed_ref = seed_machine_owned.as_ref();

    match run_pipeline_stub(
        &image_ref,
        &output_path,
        disk_gib,
        &filesystem,
        seed_ref,
        opts.verbose,
        stderr,
    ) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(stderr, "Error: {e}");
            1
        }
    }
}
