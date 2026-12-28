#![allow(clippy::unwrap_used, clippy::expect_used)]
#![deny(missing_docs)]

//! CLI tests ported from `internal/cli/cli_test.go`.

use naedoko::cli::{parse_args, parse_disk_size};
use naedoko::{VERSION, run};
use tempfile::tempdir;

#[test]
fn test_parse_args() {
    struct Case {
        name: &'static str,
        args: Vec<&'static str>,
        want_err: bool,
        positional: Vec<&'static str>,
        verbose: bool,
        help: bool,
        version: bool,
        disk_gib: i64,
        filesystem: &'static str,
    }

    let cases = vec![
        Case {
            name: "no args",
            args: vec![],
            want_err: false,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "positional only",
            args: vec!["img", "out.qcow2"],
            want_err: false,
            positional: vec!["img", "out.qcow2"],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "verbose first",
            args: vec!["-v", "img", "out"],
            want_err: false,
            positional: vec!["img", "out"],
            verbose: true,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "verbose last",
            args: vec!["img", "out", "-v"],
            want_err: false,
            positional: vec!["img", "out"],
            verbose: true,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "verbose in middle",
            args: vec!["img", "--verbose", "out"],
            want_err: false,
            positional: vec!["img", "out"],
            verbose: true,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "help",
            args: vec!["--help"],
            want_err: false,
            positional: vec![],
            verbose: false,
            help: true,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "short help",
            args: vec!["-h"],
            want_err: false,
            positional: vec![],
            verbose: false,
            help: true,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "version long",
            args: vec!["--version"],
            want_err: false,
            positional: vec![],
            verbose: false,
            help: false,
            version: true,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "version legacy",
            args: vec!["--ver"],
            want_err: false,
            positional: vec![],
            verbose: false,
            help: false,
            version: true,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "disk-size equals form",
            args: vec!["--disk-size=12", "img", "out"],
            want_err: false,
            positional: vec!["img", "out"],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 12,
            filesystem: "",
        },
        Case {
            name: "disk-size GiB suffix",
            args: vec!["--disk-size=20GiB", "img", "out"],
            want_err: false,
            positional: vec!["img", "out"],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 20,
            filesystem: "",
        },
        Case {
            name: "disk-size G suffix",
            args: vec!["--disk-size=20g", "img", "out"],
            want_err: false,
            positional: vec!["img", "out"],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 20,
            filesystem: "",
        },
        Case {
            name: "disk-size bad value",
            args: vec!["--disk-size=big", "img"],
            want_err: true,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "disk-size zero rejected",
            args: vec!["--disk-size=0", "img"],
            want_err: true,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "disk-size one rejected",
            args: vec!["--disk-size=1", "img"],
            want_err: true,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "disk-size negative rejected",
            args: vec!["--disk-size=-1", "img"],
            want_err: true,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "bootable-offline rejected (no mode flags)",
            args: vec!["--bootable-offline", "img", "out"],
            want_err: true,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "bootable-offline after positional rejected",
            args: vec!["img", "out", "--bootable-offline"],
            want_err: true,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "bootable rejected (mode removed)",
            args: vec!["--bootable", "img", "out"],
            want_err: true,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "filesystem ext4 accepted",
            args: vec!["--filesystem=ext4", "img", "out"],
            want_err: false,
            positional: vec!["img", "out"],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "ext4",
        },
        Case {
            name: "filesystem xfs accepted",
            args: vec!["--filesystem=xfs", "img", "out"],
            want_err: false,
            positional: vec!["img", "out"],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "xfs",
        },
        Case {
            name: "filesystem btrfs accepted at parse time",
            args: vec!["--filesystem=btrfs", "img", "out"],
            want_err: false,
            positional: vec!["img", "out"],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "btrfs",
        },
        Case {
            name: "filesystem bogus rejected",
            args: vec!["--filesystem=ntfs", "img", "out"],
            want_err: true,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "filesystem empty rejected",
            args: vec!["--filesystem=", "img", "out"],
            want_err: true,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "unknown flag rejected",
            args: vec!["--bogus", "img"],
            want_err: true,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "unknown short flag rejected",
            args: vec!["-x"],
            want_err: true,
            positional: vec![],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
        Case {
            name: "double dash is fine",
            args: vec!["--", "img", "out"],
            want_err: false,
            positional: vec!["img", "out"],
            verbose: false,
            help: false,
            version: false,
            disk_gib: 0,
            filesystem: "",
        },
    ];

    for tc in cases {
        let args: Vec<String> = tc.args.iter().map(|s| s.to_string()).collect();
        let res = parse_args(&args);
        match (res.is_err(), tc.want_err) {
            (true, true) => {}
            (true, false) => panic!(
                "{}: parse_args() error = {:?}, wantErr false",
                tc.name,
                res.err()
            ),
            (false, true) => panic!("{}: parse_args() succeeded, wantErr true", tc.name),
            (false, false) => {
                let o = res.unwrap();
                assert_eq!(
                    o.verbose, tc.verbose,
                    "{}: verbose = {}, want {}",
                    tc.name, o.verbose, tc.verbose
                );
                assert_eq!(
                    o.help, tc.help,
                    "{}: help = {}, want {}",
                    tc.name, o.help, tc.help
                );
                assert_eq!(
                    o.version, tc.version,
                    "{}: version = {}, want {}",
                    tc.name, o.version, tc.version
                );
                assert_eq!(
                    o.disk_size_gib, tc.disk_gib,
                    "{}: disk_size_gib = {}, want {}",
                    tc.name, o.disk_size_gib, tc.disk_gib
                );
                assert_eq!(
                    o.filesystem, tc.filesystem,
                    "{}: filesystem = {:?}, want {:?}",
                    tc.name, o.filesystem, tc.filesystem
                );
                let pos_exp = tc.positional.join(",");
                let pos_got = o.positional.join(",");
                assert_eq!(
                    pos_got, pos_exp,
                    "{}: positional = {:?}, want {:?}",
                    tc.name, o.positional, tc.positional
                );
            }
        }
    }
}

#[test]
fn test_parse_args_seed() {
    struct Case {
        name: &'static str,
        args: Vec<&'static str>,
        want_err: bool,
        seed: &'static str,
        node: &'static str,
    }

    let cases = vec![
        Case {
            name: "seed and node",
            args: vec!["--seed=nodes.toml", "--node=hci-01", "img", "out"],
            want_err: false,
            seed: "nodes.toml",
            node: "hci-01",
        },
        Case {
            name: "seed without node",
            args: vec!["--seed=nodes.toml", "img", "out"],
            want_err: false,
            seed: "nodes.toml",
            node: "",
        },
        Case {
            name: "seed and node in any order",
            args: vec!["img", "out", "--node=hci-01", "--seed=nodes.toml"],
            want_err: false,
            seed: "nodes.toml",
            node: "hci-01",
        },
        Case {
            name: "node without seed",
            args: vec!["--node=hci-01", "img", "out"],
            want_err: true,
            seed: "",
            node: "",
        },
        Case {
            name: "seed and node with spaces",
            args: vec!["--seed", "nodes.toml", "--node", "hci-01", "img", "out"],
            want_err: false,
            seed: "nodes.toml",
            node: "hci-01",
        },
        Case {
            name: "seed with space, node with equals",
            args: vec!["--seed", "nodes.toml", "--node=hci-01", "img", "out"],
            want_err: false,
            seed: "nodes.toml",
            node: "hci-01",
        },
        Case {
            name: "seed space form without a value",
            args: vec!["--seed"],
            want_err: true,
            seed: "",
            node: "",
        },
        Case {
            name: "seed space form with option-like value",
            args: vec!["--seed", "--node", "hci-01", "img", "out"],
            want_err: true,
            seed: "",
            node: "",
        },
        Case {
            name: "node space form without a value",
            args: vec!["--seed=nodes.toml", "--node"],
            want_err: true,
            seed: "",
            node: "",
        },
        Case {
            name: "empty seed",
            args: vec!["--seed=", "--node=hci-01", "img", "out"],
            want_err: true,
            seed: "",
            node: "",
        },
        Case {
            name: "empty node",
            args: vec!["--seed=nodes.toml", "--node=", "img", "out"],
            want_err: true,
            seed: "",
            node: "",
        },
    ];

    for tc in cases {
        let args: Vec<String> = tc.args.iter().map(|s| s.to_string()).collect();
        let res = parse_args(&args);
        match (res.is_err(), tc.want_err) {
            (true, true) => {}
            (true, false) => panic!(
                "{}: parse_args() error = {:?}, wantErr false",
                tc.name,
                res.err()
            ),
            (false, true) => panic!(
                "{}: parse_args() succeeded, wantErr true (got seed={:?} node={:?} positional={:?})",
                tc.name,
                res.as_ref().map(|o| o.seed_path.clone()),
                res.as_ref().map(|o| o.seed_node.clone()),
                res.as_ref().map(|o| o.positional.clone())
            ),
            (false, false) => {
                let o = res.unwrap();
                assert_eq!(
                    o.seed_path, tc.seed,
                    "{}: seed_path = {:?}, want {:?}",
                    tc.name, o.seed_path, tc.seed
                );
                assert_eq!(
                    o.seed_node, tc.node,
                    "{}: seed_node = {:?}, want {:?}",
                    tc.name, o.seed_node, tc.node
                );
                assert_eq!(
                    o.positional.join(","),
                    "img,out",
                    "{}: positional = {:?}",
                    tc.name,
                    o.positional
                );
            }
        }
    }
}

#[test]
fn test_parse_disk_size() {
    struct Case {
        name: &'static str,
        input: &'static str,
        want: i64,
        want_err: bool,
    }

    let cases = vec![
        Case {
            name: "plain number",
            input: "10",
            want: 10,
            want_err: false,
        },
        Case {
            name: "GiB suffix",
            input: "10GiB",
            want: 10,
            want_err: false,
        },
        Case {
            name: "G suffix",
            input: "20G",
            want: 20,
            want_err: false,
        },
        Case {
            name: "lowercase",
            input: "8g",
            want: 8,
            want_err: false,
        },
        Case {
            name: "spaces",
            input: " 16 ",
            want: 16,
            want_err: false,
        },
        Case {
            name: "one GiB rejected",
            input: "1",
            want: 0,
            want_err: true,
        },
        Case {
            name: "two GiB accepted",
            input: "2",
            want: 2,
            want_err: false,
        },
        Case {
            name: "empty rejected",
            input: "",
            want: 0,
            want_err: true,
        },
        Case {
            name: "text rejected",
            input: "big",
            want: 0,
            want_err: true,
        },
        Case {
            name: "decimal rejected",
            input: "1.5",
            want: 0,
            want_err: true,
        },
        Case {
            name: "zero rejected",
            input: "0",
            want: 0,
            want_err: true,
        },
        Case {
            name: "negative rejected",
            input: "-3",
            want: 0,
            want_err: true,
        },
        Case {
            name: "overflow range rejected",
            input: "99999",
            want: 0,
            want_err: true,
        },
    ];

    for tc in cases {
        let res = parse_disk_size(tc.input);
        match (res.is_err(), tc.want_err) {
            (true, true) => {}
            (true, false) => panic!(
                "{}: parse_disk_size({:?}) error = {:?}, wantErr false",
                tc.name,
                tc.input,
                res.err()
            ),
            (false, true) => panic!(
                "{}: parse_disk_size({:?}) succeeded with {}, wantErr true",
                tc.name,
                tc.input,
                res.unwrap()
            ),
            (false, false) => {
                let got = res.unwrap();
                assert_eq!(
                    got, tc.want,
                    "{}: parse_disk_size({:?}) = {}, want {}",
                    tc.name, tc.input, got, tc.want
                );
            }
        }
    }
}

#[test]
fn test_run_seed_usage_errors() {
    let dir = tempdir().expect("tempdir");
    let write = |name: &str, content: &str| -> String {
        let p = dir.path().join(name);
        std::fs::write(&p, content).expect("write manifest");
        p.to_string_lossy().into_owned()
    };

    let one = write(
        "one.toml",
        r#"
[[machines]]
name = "hci-01"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "hci-01\n"
"#,
    );

    let two = write(
        "two.toml",
        r#"
[[machines]]
name = "hci-01"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "hci-01\n"

[[machines]]
name = "hci-02"

  [[machines.files]]
  path = "/var/lib/ucore/hostname"
  content = "hci-02\n"
"#,
    );

    struct Case {
        name: &'static str,
        args: Vec<String>,
        want_out: &'static str,
        want_exit: i32,
    }

    let absent_manifest = dir
        .path()
        .join("absent.toml")
        .to_string_lossy()
        .into_owned();
    let absent_tar = dir.path().join("absent.tar").to_string_lossy().into_owned();

    let cases = vec![
        Case {
            name: "unknown node",
            args: vec![
                format!("--seed={one}"),
                "--node=zzz".to_string(),
                "img".to_string(),
                "out".to_string(),
            ],
            want_out: "zzz",
            want_exit: 2,
        },
        Case {
            name: "missing manifest",
            args: vec![
                format!("--seed={absent_manifest}"),
                "--node=hci-01".to_string(),
                "img".to_string(),
                "out".to_string(),
            ],
            want_out: "absent.toml",
            want_exit: 2,
        },
        Case {
            name: "no node, two machines",
            args: vec![
                format!("--seed={two}"),
                "img".to_string(),
                "out".to_string(),
            ],
            want_out: "--node",
            want_exit: 2,
        },
        Case {
            name: "single machine, no node",
            args: vec![
                format!("--seed={one}"),
                format!("docker-archive:{absent_tar}"),
                "out".to_string(),
            ],
            want_out: "",
            want_exit: 1,
        },
    ];

    for tc in cases {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run("prog", &tc.args, &mut stdout, &mut stderr);
        assert_eq!(
            code,
            tc.want_exit,
            "{}: Run() exit = {}, want {} (stderr: {})",
            tc.name,
            code,
            tc.want_exit,
            String::from_utf8_lossy(&stderr)
        );
        if !tc.want_out.is_empty() {
            let stderr_str = String::from_utf8_lossy(&stderr);
            assert!(
                stderr_str.contains(tc.want_out),
                "{}: stderr = {:?}, want it to contain {:?}",
                tc.name,
                stderr_str,
                tc.want_out
            );
        }
    }
}

#[test]
fn test_run_version_goes_to_stdout() {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run(
        "naedoko",
        &["--version".to_string()],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(code, 0, "Run(--version) exit code = {}, want 0", code);
    let out_str = String::from_utf8_lossy(&stdout);
    assert!(
        out_str.contains("naedoko"),
        "stdout = {:?}, want it to contain version banner",
        out_str
    );
    assert!(
        stderr.is_empty(),
        "stderr = {:?}, want empty",
        String::from_utf8_lossy(&stderr)
    );
}

#[test]
fn test_version_constant() {
    assert_eq!(VERSION, "0.1.0-dev");
}

#[test]
fn test_run_help() {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run("naedoko", &["--help".to_string()], &mut stdout, &mut stderr);
    assert_eq!(code, 0);
    let out = String::from_utf8_lossy(&stdout);
    assert!(
        out.to_lowercase().contains("usage"),
        "help stdout should contain usage, got {:?}",
        out
    );
    assert!(stderr.is_empty());
}

#[test]
fn test_run_unknown_option_exit_code() {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run(
        "prog",
        &[
            "--bogus".to_string(),
            "img".to_string(),
            "out.qcow2".to_string(),
        ],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(code, 2);
    assert!(String::from_utf8_lossy(&stderr).contains("Error"));
}

#[test]
fn test_run_positional_count() {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run("prog", &["only_one".to_string()], &mut stdout, &mut stderr);
    assert_eq!(code, 2);
    assert!(String::from_utf8_lossy(&stderr).contains("Error"));

    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let code2 = run(
        "prog",
        &["a".to_string(), "b".to_string(), "c".to_string()],
        &mut stdout2,
        &mut stderr2,
    );
    assert_eq!(code2, 2);
}

#[test]
fn test_run_disk_size_defaults_and_validation() {
    // Valid disk size should not be usage error; will hit pipeline stub exit 1
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run(
        "prog",
        &[
            "--disk-size=12".to_string(),
            "img".to_string(),
            "out.qcow2".to_string(),
        ],
        &mut stdout,
        &mut stderr,
    );
    // pipeline stub always fails => exit 1, not 2
    assert_eq!(
        code,
        1,
        "valid disk size should proceed to pipeline (exit 1), stderr: {}",
        String::from_utf8_lossy(&stderr)
    );

    // Invalid disk size => exit 2
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let code2 = run(
        "prog",
        &[
            "--disk-size=big".to_string(),
            "img".to_string(),
            "out.qcow2".to_string(),
        ],
        &mut stdout2,
        &mut stderr2,
    );
    assert_eq!(code2, 2);
}

#[test]
fn test_run_filesystem_btrfs_pipeline_error() {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run(
        "prog",
        &[
            "--filesystem=btrfs".to_string(),
            "img".to_string(),
            "out.qcow2".to_string(),
        ],
        &mut stdout,
        &mut stderr,
    );
    // parse accepts btrfs, pipeline rejects => exit 1 with message containing ext4/xfs
    assert_eq!(code, 1);
    let err = String::from_utf8_lossy(&stderr);
    assert!(
        err.contains("ext4") && err.contains("xfs"),
        "btrfs error should mention ext4/xfs, got {:?}",
        err
    );
}

#[test]
fn test_lone_dash_is_positional() {
    let args = vec!["-".to_string(), "out.qcow2".to_string()];
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run("prog", &args, &mut stdout, &mut stderr);
    // "-" as positional should not be unknown option; pipeline will fail exit 1
    assert_eq!(
        code,
        1,
        "lone dash should be positional, got exit {}, stderr {}",
        code,
        String::from_utf8_lossy(&stderr)
    );
}

#[test]
fn test_double_dash_terminator() {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run(
        "prog",
        &[
            "--".to_string(),
            "--bogus".to_string(),
            "out.qcow2".to_string(),
        ],
        &mut stdout,
        &mut stderr,
    );
    // after --, --bogus is positional, so should go to pipeline exit 1
    assert_eq!(code, 1, "double dash should make following args positional");
}
