#![allow(clippy::unwrap_used, clippy::expect_used)]
#![deny(missing_docs)]

//! Store assembly tests: config, commit meta, merge commit, repoless semantics.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use naedoko::pipeline::store::{
    config_architecture, config_labels, inject_repoless_fstab, label_repoless_tree,
    repo_backed_merge_commit, repoless_commit_info, repoless_commit_tree, warn_derived_layers,
};
use naedoko_ostree::{
    Object, ObjectId, ObjectKind, ObjectStore, RepoMode,
    synth::{SynthOptions, synthesize_repo},
};
use naedoko_stage::Tree;
use tempfile::tempdir;

fn add_minimal_boot_files(tree: &mut Tree, kver: &str) {
    if !tree.has("/usr/lib/os-release") {
        tree.add_file(
            "/usr/lib/os-release",
            Arc::from(b"PRETTY_NAME=\"Test\"\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    }
    let mod_dir = format!("/usr/lib/modules/{kver}");
    if !tree.has(&mod_dir) {
        tree.add_directory(&mod_dir, 0o755, 0, 0, BTreeMap::new())
            .unwrap();
    }
    let vmlinuz = format!("/usr/lib/modules/{kver}/vmlinuz");
    if !tree.has(&vmlinuz) {
        tree.add_file(
            &vmlinuz,
            Arc::from(b"kernel".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    }
    let initramfs = format!("/usr/lib/modules/{kver}/initramfs.img");
    if !tree.has(&initramfs) {
        tree.add_file(
            &initramfs,
            Arc::from(b"initramfs".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    }
}

// ---------------------------------------------------------------------------
// config helpers
// ---------------------------------------------------------------------------

#[test]
fn config_labels_extracts() {
    let cfg = br#"{"config":{"Labels":{"ostree.commit":"abc","foo":"bar"}}}"#;
    let labels = config_labels(cfg);
    assert_eq!(labels.get("ostree.commit").unwrap(), "abc");
    assert_eq!(labels.get("foo").unwrap(), "bar");
}

#[test]
fn config_labels_empty_on_bad_json() {
    let labels = config_labels(b"not json");
    assert!(labels.is_empty());
    let labels2 = config_labels(b"{}");
    assert!(labels2.is_empty());
}

#[test]
fn config_architecture_extracts() {
    let cfg = br#"{"config":{"architecture":"arm64"}}"#;
    let arch = config_architecture(cfg);
    assert_eq!(arch, "arm64");
}

#[test]
fn config_architecture_empty_when_missing() {
    let arch = config_architecture(br#"{"config":{}}"#);
    assert_eq!(arch, "");
    let arch2 = config_architecture(b"");
    assert_eq!(arch2, "");
}

// ---------------------------------------------------------------------------
// repoless commit meta
// ---------------------------------------------------------------------------

#[test]
fn repoless_commit_meta_fallback_timestamp() {
    let labels = BTreeMap::new();
    let cm = repoless_commit_info(b"{}", b"", &labels);
    assert_eq!(cm.timestamp, 946_684_800);
    assert_eq!(cm.version, "");
}

#[test]
fn repoless_commit_meta_parsed_timestamp() {
    let cfg = br#"{"created":"2026-12-19T00:00:00Z"}"#;
    let labels = BTreeMap::new();
    let cm = repoless_commit_info(cfg, b"", &labels);
    // 2026-12-19 00:00:00 UTC == 1797638400
    assert_eq!(cm.timestamp, 1797638400);
}

#[test]
fn repoless_commit_meta_version_and_digest() {
    let mut labels = BTreeMap::new();
    labels.insert(
        "org.opencontainers.image.version".to_string(),
        "45.test.1".to_string(),
    );
    let manifest = br#"{"schemaVersion":2}"#;
    let cfg = br#"{"created":"2026-12-19T00:00:00Z"}"#;
    let cm = repoless_commit_info(cfg, manifest, &labels);
    assert_eq!(cm.version, "45.test.1");
    assert!(cm.manifest_digest.starts_with("sha256:"));
    assert_eq!(cm.manifest_json, r#"{"schemaVersion":2}"#);
    assert_eq!(cm.image_config, r#"{"created":"2026-12-19T00:00:00Z"}"#);
}

// ---------------------------------------------------------------------------
// warn_derived_layers (port of TestWarnDerivedLayers)
// ---------------------------------------------------------------------------

#[test]
fn warn_derived_layers_cases() {
    fn cfg(final_id: &str, diff_ids: &[&str]) -> Vec<u8> {
        let ids = diff_ids
            .iter()
            .map(|d| format!("\"{d}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!(r#"{{"config":{{"labels":{{"ostree.final-diffid":"{final_id}"}},"rootfs":{{"diff_ids":[{ids}]}}}}}}"#)
            .into_bytes()
    }

    let cases = [
        (
            "derived",
            cfg("sha256:aaa", &["sha256:aaa", "sha256:bbb", "sha256:ccc"]),
            true,
        ),
        ("only commit", cfg("sha256:aaa", &["sha256:aaa"]), false),
        ("no label", cfg("", &["sha256:aaa", "sha256:bbb"]), false),
        (
            "label not in ids",
            cfg("sha256:zzz", &["sha256:aaa"]),
            false,
        ),
        ("unparsable", b"not json".to_vec(), false),
    ];
    for (name, data, want_warn) in cases {
        let mut buf = Vec::new();
        warn_derived_layers(&data, &mut buf);
        let s = String::from_utf8_lossy(&buf);
        if want_warn {
            assert!(
                s.contains("layer(s)"),
                "{name}: warning {s:?} should mention layer(s)"
            );
        } else {
            assert!(s.is_empty(), "{name}: warning {s:?} should be empty");
        }
    }
}

// ---------------------------------------------------------------------------
// repoless tree semantics (direct Tree manipulation)
// ---------------------------------------------------------------------------

fn simple_tree_with_etc() -> Tree {
    let mut t = Tree::new();
    t.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    t.add_file(
        "/etc/hostname",
        Arc::from(b"repoless\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    t.add_directory("/var", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    t.add_file(
        "/var/lib/dummy",
        Arc::from(b"x\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    t
}

#[test]
fn repoless_etc_remapped() {
    let mut tree = simple_tree_with_etc();
    // Add runtime dirs with children to test dropping.
    tree.add_directory("/run", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/run/child",
        Arc::from(b"drop".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let mut out = Vec::new();
    repoless_commit_tree(&mut tree, false, &mut out).unwrap();
    assert!(!tree.has("/etc"), "/etc should be removed after remap");
    assert!(tree.has("/usr/etc"), "/usr/etc should exist");
    assert!(tree.has("/usr/etc/hostname"));
    assert!(!tree.has("/run/child"), "runtime child should be dropped");
    assert!(tree.has("/run"), "runtime toplevel should stay");
}

#[test]
fn repoless_etc_both_present_errors() {
    let mut tree = simple_tree_with_etc();
    tree.add_directory("/usr/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    let mut out = Vec::new();
    let err = repoless_commit_tree(&mut tree, false, &mut out).unwrap_err();
    assert!(
        err.to_string().contains("both /etc and /usr/etc"),
        "got {err:?}"
    );
}

#[test]
fn repoless_etc_neither_errors() {
    let mut tree = Tree::new();
    let mut out = Vec::new();
    let err = repoless_commit_tree(&mut tree, false, &mut out).unwrap_err();
    assert!(
        err.to_string().contains("neither /etc nor /usr/etc"),
        "got {err:?}"
    );
}

#[test]
fn repoless_excluded_toplevels_non_dir_errors() {
    let mut tree = simple_tree_with_etc();
    tree.add_file(
        "/run",
        Arc::from(b"x".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let mut out = Vec::new();
    let err = repoless_commit_tree(&mut tree, false, &mut out).unwrap_err();
    assert!(
        err.to_string().contains("/run is not a directory"),
        "got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// fstab injection
// ---------------------------------------------------------------------------

const REPOPLESS_FILE_CONTEXTS: &str = "/.* system_u:object_r:usr_t:s0\n/etc(/.*)? system_u:object_r:etc_t:s0\n/ -d system_u:object_r:root_t:s0\n";

fn tree_with_generator() -> Tree {
    let mut t = Tree::new();
    t.add_file(
        "/usr/lib/systemd/system-generators/coreos-boot-mount-generator",
        Arc::from(b"#!/bin/sh\n".as_slice()),
        0o755,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    t.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    t.add_file(
        "/etc/hostname",
        Arc::from(b"h\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    t.add_directory("/usr/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    t
}

#[test]
fn repoless_fstab_no_generator_no_file() {
    let mut tree = Tree::new();
    let mut out = Vec::new();
    inject_repoless_fstab(&mut tree, false, &mut out).unwrap();
    assert!(!tree.has("/etc/fstab"));
}

#[test]
fn repoless_fstab_with_generator_injects() {
    let mut tree = tree_with_generator();
    let mut out = Vec::new();
    inject_repoless_fstab(&mut tree, true, &mut out).unwrap();
    let node = tree.node("/etc/fstab").expect("fstab should be injected");
    assert_eq!(
        node.content.as_ref(),
        b"/sysroot/boot /boot none ro,bind 0 0\n"
    );
    assert!(tree.has("/usr/lib/systemd/system/var.mount"));
    assert!(tree.has("/usr/lib/systemd/system/local-fs.target.requires/var.mount"));
    let log = String::from_utf8_lossy(&out);
    assert!(log.contains("coreos-boot-mount-generator"));
}

#[test]
fn repoless_fstab_existing_not_overwritten() {
    let mut tree = tree_with_generator();
    tree.add_file(
        "/etc/fstab",
        Arc::from(b"existing\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let mut out = Vec::new();
    inject_repoless_fstab(&mut tree, true, &mut out).unwrap();
    let node = tree.node("/etc/fstab").unwrap();
    assert_eq!(node.content.as_ref(), b"existing\n");
    let log = String::from_utf8_lossy(&out);
    assert!(log.contains("own /etc/fstab"));
}

// ---------------------------------------------------------------------------
// selinux labeling
// ---------------------------------------------------------------------------

#[test]
fn label_repoless_tree_assigns_ctx() {
    let mut tree = Tree::new();
    tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    // SELINUXTYPE per docs/composefs-parity.md ruling (selabel.rs:370-404)
    tree.add_directory("/etc/selinux", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/etc/selinux/config",
        Arc::from(b"SELINUX=enforcing\nSELINUXTYPE=targeted\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_directory(
        "/etc/selinux/targeted/contexts/files",
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_file(
        "/etc/selinux/targeted/contexts/files/file_contexts",
        Arc::from(REPOPLESS_FILE_CONTEXTS.as_bytes()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_file(
        "/etc/hostname",
        Arc::from(b"h\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_file(
        "/usr/bin/bash",
        Arc::from(b"bash".as_slice()),
        0o755,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let mut out = Vec::new();
    label_repoless_tree(&mut tree, true, &mut out).unwrap();
    let n = tree.node("/etc/hostname").unwrap();
    assert!(n.xattrs.contains_key("security.selinux"));
    // Raw context bytes with no trailing NUL per ruling (selabel.rs:420-429, divergence item 5)
    assert_eq!(n.xattrs["security.selinux"], b"system_u:object_r:etc_t:s0");
    let log = String::from_utf8_lossy(&out);
    assert!(log.contains("labeled"));
}

#[test]
fn label_repoless_tree_no_policy_strips_all() {
    // Per docs/composefs-parity.md ruling (selabel.rs:538-542): when the image
    // carries no policy at all (no /etc/selinux/config or no file_contexts),
    // every label is stripped. This replaces the earlier error return.
    let mut tree = Tree::new();
    let mut xattrs = BTreeMap::new();
    xattrs.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:old_t:s0".to_vec(),
    );
    tree.add_file(
        "/etc/hostname",
        Arc::from(b"h\n".as_slice()),
        0o644,
        0,
        0,
        xattrs,
        None,
    )
    .unwrap();
    let mut out = Vec::new();
    label_repoless_tree(&mut tree, false, &mut out).unwrap();
    let n = tree.node("/etc/hostname").unwrap();
    assert!(!n.xattrs.contains_key("security.selinux"));
}

#[test]
fn label_repoless_tree_policy_miss_removes_label() {
    // Policy miss removes the label (selabel.rs:420-429). A file whose path
    // does not match any file_contexts entry must lose its selinux xattr.
    let mut tree = Tree::new();
    tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_directory("/etc/selinux", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/etc/selinux/config",
        Arc::from(b"SELINUXTYPE=targeted\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_directory(
        "/etc/selinux/targeted/contexts/files",
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    // Only /etc is labeled; /tmp/unmatched will miss.
    tree.add_file(
        "/etc/selinux/targeted/contexts/files/file_contexts",
        Arc::from(b"/etc(/.*)? system_u:object_r:etc_t:s0\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let mut old_xattrs = BTreeMap::new();
    old_xattrs.insert("security.selinux".to_string(), b"old_label".to_vec());
    tree.add_file(
        "/tmp/unmatched",
        Arc::from(b"data".as_slice()),
        0o644,
        0,
        0,
        old_xattrs,
        None,
    )
    .unwrap();
    tree.add_file(
        "/etc/hostname",
        Arc::from(b"h\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let mut out = Vec::new();
    label_repoless_tree(&mut tree, false, &mut out).unwrap();
    assert!(
        !tree
            .node("/tmp/unmatched")
            .unwrap()
            .xattrs
            .contains_key("security.selinux")
    );
    assert!(
        tree.node("/etc/hostname")
            .unwrap()
            .xattrs
            .contains_key("security.selinux")
    );
}

#[test]
fn label_repoless_tree_labels_symlinks_via_l_type() {
    // Proves store.rs:784 Symlink=>Kind::Lnk wiring honors the `l` file-type
    // code. file_contexts has a kind-specific pair for the same literal
    // pattern: -l must match only symlinks and -- must match only regular
    // files. If the kind wiring regresses the assertions fail.
    let file_contexts =
        b"/usr/bin/link -l system_u:object_r:symlink_t:s0\n/usr/bin/link -- system_u:object_r:file_t:s0\n";

    // Symlink at /usr/bin/link must receive the -l entry.
    let mut tree = Tree::new();
    tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_directory("/etc/selinux", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/etc/selinux/config",
        Arc::from(b"SELINUXTYPE=targeted\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_directory(
        "/etc/selinux/targeted/contexts/files",
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_file(
        "/etc/selinux/targeted/contexts/files/file_contexts",
        Arc::from(file_contexts.as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_symlink("/usr/bin/link", "tiny.txt", 0, 0, BTreeMap::new(), None)
        .unwrap();
    let mut out = Vec::new();
    label_repoless_tree(&mut tree, false, &mut out).unwrap();
    assert_eq!(
        tree.node("/usr/bin/link").unwrap().xattrs["security.selinux"],
        b"system_u:object_r:symlink_t:s0"
    );

    // Regular file at the same pattern must receive the -- entry.
    let mut tree2 = Tree::new();
    tree2
        .add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree2
        .add_directory("/etc/selinux", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree2
        .add_file(
            "/etc/selinux/config",
            Arc::from(b"SELINUXTYPE=targeted\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    tree2
        .add_directory(
            "/etc/selinux/targeted/contexts/files",
            0o755,
            0,
            0,
            BTreeMap::new(),
        )
        .unwrap();
    tree2
        .add_file(
            "/etc/selinux/targeted/contexts/files/file_contexts",
            Arc::from(file_contexts.as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    tree2
        .add_file(
            "/usr/bin/link",
            Arc::from(b"#!/bin/sh\n".as_slice()),
            0o755,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    let mut out2 = Vec::new();
    label_repoless_tree(&mut tree2, false, &mut out2).unwrap();
    assert_eq!(
        tree2.node("/usr/bin/link").unwrap().xattrs["security.selinux"],
        b"system_u:object_r:file_t:s0"
    );
}

#[test]
fn label_repoless_tree_hardlink_members_with_differing_labels_split() {
    // Hardlinked paths that would receive different labels are split into
    // separate leaves (selabel.rs:474-499). Two files sharing the same backing
    // object but whose paths map to different contexts must end up with
    // different xattrs and thus separate hardlink groups.
    let mut tree = Tree::new();
    tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_directory("/etc/selinux", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/etc/selinux/config",
        Arc::from(b"SELINUXTYPE=targeted\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_directory(
        "/etc/selinux/targeted/contexts/files",
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_file(
        "/etc/selinux/targeted/contexts/files/file_contexts",
        Arc::from(b"/usr/bin/a system_u:object_r:bin_t:s0\n/usr/bin/b system_u:object_r:shell_exec_t:s0\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    // Two files sharing object_hash "h" initially with same xattrs
    let shared_content: Arc<[u8]> = Arc::from(b"shared".as_slice());
    tree.add_file(
        "/usr/bin/a",
        shared_content.clone(),
        0o644,
        0,
        0,
        BTreeMap::new(),
        Some("h".to_string()),
    )
    .unwrap();
    tree.add_file(
        "/usr/bin/b",
        shared_content.clone(),
        0o644,
        0,
        0,
        BTreeMap::new(),
        Some("h".to_string()),
    )
    .unwrap();
    // Initially they share hardlink group
    assert_eq!(tree.hardlink_groups().len(), 1);
    let mut out = Vec::new();
    label_repoless_tree(&mut tree, false, &mut out).unwrap();
    assert_eq!(
        tree.node("/usr/bin/a").unwrap().xattrs["security.selinux"],
        b"system_u:object_r:bin_t:s0"
    );
    assert_eq!(
        tree.node("/usr/bin/b").unwrap().xattrs["security.selinux"],
        b"system_u:object_r:shell_exec_t:s0"
    );
    // After labeling with differing labels they must split (no longer same group)
    assert!(
        tree.hardlink_groups().is_empty(),
        "hardlink members with differing labels must split"
    );
}

#[test]
fn label_repoless_tree_no_nul() {
    // Raw context bytes with no trailing NUL per ruling (selabel.rs:420-429).
    let mut tree = Tree::new();
    tree.add_directory("/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_directory("/etc/selinux", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        "/etc/selinux/config",
        Arc::from(b"SELINUXTYPE=targeted\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_directory(
        "/etc/selinux/targeted/contexts/files",
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_file(
        "/etc/selinux/targeted/contexts/files/file_contexts",
        Arc::from(b"/.* system_u:object_r:usr_t:s0\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_file(
        "/a",
        Arc::from(b"x".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let mut out = Vec::new();
    label_repoless_tree(&mut tree, false, &mut out).unwrap();
    let v = &tree.node("/a").unwrap().xattrs["security.selinux"];
    assert!(
        !v.ends_with(&[0]),
        "label must be raw bytes without trailing NUL"
    );
}

// ---------------------------------------------------------------------------
// commit-tree shape (excluded toplevels, fstab via etc remap)
// ---------------------------------------------------------------------------

#[test]
fn repoless_commit_tree_shape() {
    let mut tree = Tree::new();
    // Minimal repoless shape like Go fixture.
    for p in [
        "/etc", "/usr", "/var", "/run", "/tmp", "/dev", "/proc", "/sys", "/ostree",
    ] {
        if p == "/etc" {
            tree.add_directory(p, 0o755, 0, 0, BTreeMap::new()).unwrap();
        } else if p == "/ostree" {
            tree.add_symlink(p, "sysroot/ostree", 0, 0, BTreeMap::new(), None)
                .unwrap();
            continue;
        } else {
            tree.add_directory(p, 0o755, 0, 0, BTreeMap::new()).unwrap();
        }
    }
    tree.add_file(
        "/etc/hostname",
        Arc::from(b"repoless\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_file(
        "/run/child",
        Arc::from(b"x".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_file(
        "/tmp/child",
        Arc::from(b"x".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    for p in ["/dev/child", "/proc/child", "/sys/child"] {
        tree.add_file(
            p,
            Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    }
    tree.add_file(
        "/usr/bin/bash",
        Arc::from(b"bash".as_slice()),
        0o755,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let mut out = Vec::new();
    repoless_commit_tree(&mut tree, false, &mut out).unwrap();
    assert!(!tree.has("/etc"));
    assert!(tree.has("/usr/etc/hostname"));
    // Task 3 reverses the UKI wave's wider ostree-ext list: only
    // boot, sysroot and run are emptied (composefs-oci parity, ledger
    // item 6); tmp, proc, sys, dev keep their content. This was the
    // deferred minor from the UKI wave.
    assert!(tree.has("/run"), "/run toplevel should stay");
    assert!(!tree.has("/run/child"), "/run children dropped");
    for d in ["/tmp", "/dev", "/proc", "/sys"] {
        assert!(tree.has(d), "{d} toplevel should stay");
        assert!(tree.has(&format!("{d}/child")), "{d} children must survive");
    }
    assert!(tree.has("/ostree"));
}

// ---------------------------------------------------------------------------
// merge commit metadata keys
// ---------------------------------------------------------------------------

fn build_test_store_with_commit(labels: BTreeMap<String, String>) -> (ObjectStore, String) {
    // Build a tiny tree and synthesize a commit to use as container commit.
    let mut tree = Tree::new();
    tree.add_file(
        "/a.txt",
        Arc::from(b"hello\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let opts = SynthOptions {
        subject: "test".to_string(),
        body: "".to_string(),
        timestamp: 1_000_000,
        metadata: vec![],
    };
    let repo = synthesize_repo(&tree, &opts).unwrap();
    let store = ObjectStore::from_synth_repo(&repo);
    // Insert labels-related metadata? We'll create a commit with version/linux via direct synth_commit.
    // Instead, synthesize a commit with specific metadata using synth_commit directly.
    use naedoko_ostree::synth::{SynthCommitInput, SynthMetaEntry, SynthMetaValue, synth_commit};
    use sha2::{Digest as _, Sha256};
    // Create dirmeta/dirtree for a simple commit
    let cm = labels;
    let mut meta = Vec::new();
    if let Some(v) = cm.get("version") {
        meta.push(SynthMetaEntry {
            key: "version".to_string(),
            value: SynthMetaValue::Str(v.clone()),
        });
    }
    if let Some(v) = cm.get("ostree.linux") {
        meta.push(SynthMetaEntry {
            key: "ostree.linux".to_string(),
            value: SynthMetaValue::Str(v.clone()),
        });
    }
    // Use repo's commit tree/meta for parent
    let ci_data = store
        .get(&ObjectId::new(ObjectKind::Commit, repo.commit.clone()))
        .unwrap()
        .data
        .to_vec();
    let ci = naedoko_ostree::parse_commit(&ci_data).unwrap();
    let input = SynthCommitInput {
        metadata: meta,
        parent: None,
        related: vec![],
        subject: "container".to_string(),
        body: "".to_string(),
        timestamp: 1_234_567,
        tree_checksum: ci.tree_hash.clone().unwrap(),
        meta_checksum: ci.dir_meta_hash.clone().unwrap(),
    };
    let data = synth_commit(&input).unwrap();
    let hash = hex::encode(Sha256::digest(&data));
    let mut new_store = ObjectStore::new();
    new_store.set_repo_mode(RepoMode::new("bare"));
    // Copy existing objects
    for (id, obj) in store.iter() {
        new_store.insert(id.clone(), obj.clone());
    }
    new_store.insert(
        ObjectId::new(ObjectKind::Commit, hash.clone()),
        Object {
            data: Arc::from(data),
            mode: 0o644,
            uid: 0,
            gid: 0,
            symlink: None,
            is_symlink: false,
        },
    );
    (new_store, hash)
}

#[test]
fn merge_commit_carries_expected_keys() {
    let mut labels = BTreeMap::new();
    labels.insert(
        "org.opencontainers.image.version".to_string(),
        "1.2.3".to_string(),
    );
    labels.insert("ostree.linux".to_string(), "6.8.0".to_string());

    let (store, container) = build_test_store_with_commit({
        let mut m = BTreeMap::new();
        m.insert("version".to_string(), "from-commit".to_string());
        m.insert("ostree.linux".to_string(), "6.8.0".to_string());
        m
    });

    let mut cm_labels = BTreeMap::new();
    cm_labels.insert(
        "org.opencontainers.image.version".to_string(),
        "1.2.3".to_string(),
    );
    let cm = repoless_commit_info(
        br#"{"created":"2026-12-19T00:00:00Z"}"#,
        br#"{"layers":[]}"#,
        &cm_labels,
    );

    let (hash, data) = repo_backed_merge_commit(&store, &container, &cm).unwrap();
    let ci = naedoko_ostree::parse_commit(&data).unwrap();
    assert!(ci.metadata.contains_key("version"));
    assert!(ci.metadata.contains_key("ostree.bootable"));
    assert!(ci.metadata.contains_key("ostree.linux"));
    assert!(ci.metadata.contains_key("ostree.manifest-digest"));
    assert!(ci.metadata.contains_key("ostree.manifest"));
    assert!(ci.metadata.contains_key("ostree.container.image-config"));
    assert_eq!(ci.parent.as_deref(), Some(container.as_str()));
    // Hash matches sha256 of bytes
    use sha2::Digest as _;
    let calc = hex::encode(sha2::Sha256::digest(&data));
    assert_eq!(calc, hash);
}

// ---------------------------------------------------------------------------
// closure and objects summary lines via build_offline_tree_from_layers
// ---------------------------------------------------------------------------

fn write_repo_layer(tar_path: &Path, repo_objects: &[naedoko_ostree::synth::SynthObject]) {
    use naedoko_ostree::synth::SynthBody;
    let mut builder = tar::Builder::new(Vec::new());
    // config
    let config_bytes = b"[core]\nrepo_version=1\nmode=bare\n";
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_size(config_bytes.len() as u64);
    hdr.set_mode(0o644);
    hdr.set_uid(0);
    hdr.set_gid(0);
    hdr.set_path("sysroot/ostree/repo/config").unwrap();
    hdr.set_cksum();
    builder.append(&hdr, config_bytes.as_slice()).unwrap();
    for o in repo_objects {
        if o.kind == naedoko_ostree::ObjectKind::FileXattrsLink {
            continue;
        }
        let ext = o.kind.extension();
        let path = format!("objects/{}/{}{}", &o.hash[..2], &o.hash[2..], ext);
        match &o.body {
            SynthBody::Symlink { target } => {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Symlink);
                hdr.set_size(0);
                hdr.set_mode(0o777);
                hdr.set_uid(0);
                hdr.set_gid(0);
                hdr.set_link_name(target).unwrap();
                hdr.set_path(&path).unwrap();
                hdr.set_cksum();
                builder.append(&hdr, &[][..]).unwrap();
            }
            SynthBody::File { data, mode } => {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Regular);
                hdr.set_size(data.len() as u64);
                hdr.set_mode(*mode & 0o7777);
                hdr.set_uid(0);
                hdr.set_gid(0);
                hdr.set_path(&path).unwrap();
                hdr.set_cksum();
                builder.append(&hdr, data.as_ref()).unwrap();
            }
            SynthBody::Metadata(d) => {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Regular);
                hdr.set_size(d.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_uid(0);
                hdr.set_gid(0);
                hdr.set_path(&path).unwrap();
                hdr.set_cksum();
                builder.append(&hdr, d.as_ref()).unwrap();
            }
        }
    }
    let bytes = builder.into_inner().unwrap();
    std::fs::write(tar_path, bytes).unwrap();
}

#[test]
fn build_offline_tree_selects_commit_and_logs() {
    // Build a repo with two commits: oldest and newest.
    // Each commit must carry the minimal deployment shape the sysroot expects.
    let kver = "6.12.0-1.fc45.x86_64";
    let mut tree1 = Tree::new();
    tree1
        .add_file(
            "/a.txt",
            Arc::from(b"v1\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    tree1
        .add_directory("/usr/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree1
        .add_file(
            "/usr/etc/hostname",
            Arc::from(b"h1\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    tree1
        .add_directory("/var/lib", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree1
        .add_file(
            "/var/lib/dummy",
            Arc::from(b"x\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    tree1
        .add_directory(
            &format!("/usr/lib/modules/{kver}"),
            0o755,
            0,
            0,
            BTreeMap::new(),
        )
        .unwrap();
    tree1
        .add_file(
            &format!("/usr/lib/modules/{kver}/vmlinuz"),
            Arc::from(b"vmlinuz".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    tree1
        .add_file(
            &format!("/usr/lib/modules/{kver}/initramfs.img"),
            Arc::from(b"initramfs".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    add_minimal_boot_files(&mut tree1, kver);
    let opts1 = SynthOptions {
        subject: "v1".to_string(),
        body: "".to_string(),
        timestamp: 100,
        metadata: vec![],
    };
    let repo1 = synthesize_repo(&tree1, &opts1).unwrap();

    let mut tree2 = Tree::new();
    tree2
        .add_file(
            "/a.txt",
            Arc::from(b"v2\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    tree2
        .add_directory("/usr/etc", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree2
        .add_file(
            "/usr/etc/hostname",
            Arc::from(b"h2\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    tree2
        .add_directory("/var/lib", 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree2
        .add_file(
            "/var/lib/dummy",
            Arc::from(b"x\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    tree2
        .add_directory(
            &format!("/usr/lib/modules/{kver}"),
            0o755,
            0,
            0,
            BTreeMap::new(),
        )
        .unwrap();
    tree2
        .add_file(
            &format!("/usr/lib/modules/{kver}/vmlinuz"),
            Arc::from(b"vmlinuz".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    tree2
        .add_file(
            &format!("/usr/lib/modules/{kver}/initramfs.img"),
            Arc::from(b"initramfs".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    add_minimal_boot_files(&mut tree2, kver);
    let opts2 = SynthOptions {
        subject: "v2".to_string(),
        body: "".to_string(),
        timestamp: 200,
        metadata: vec![],
    };
    let repo2 = synthesize_repo(&tree2, &opts2).unwrap();

    // Combine objects into one repo directory layer
    let dir = tempdir().unwrap();
    let layer_path = dir.path().join("layer.tar");
    // Create a dir for docker-save
    let img_dir = dir.path().join("img");
    std::fs::create_dir(&img_dir).unwrap();
    // Write config with label pointing to first commit? We'll test both with and without label.
    let config_with_label = format!(
        r#"{{"created":"2026-12-19T00:00:00Z","config":{{"Labels":{{"ostree.commit":"{}"}}}}}}"#,
        repo1.commit
    );
    std::fs::write(img_dir.join("config.json"), config_with_label.as_bytes()).unwrap();
    // Build combined objects: need to merge repo1+repo2 objects but ensure both commits present
    let mut all_objs = repo1.objects.clone();
    all_objs.extend(repo2.objects.clone());
    // Dedupe by hash+kind
    let mut seen = std::collections::BTreeSet::new();
    let mut uniq = Vec::new();
    for o in all_objs {
        let key = (o.hash.clone(), o.kind.extension().to_string());
        if seen.insert(key) {
            uniq.push(o);
        }
    }
    write_repo_layer(&layer_path, &uniq);
    std::fs::write(
        img_dir.join("manifest.json"),
        br#"[{"Config":"config.json","RepoTags":["test:latest"],"Layers":["layer.tar"]}]"#,
    )
    .unwrap();
    std::fs::copy(&layer_path, img_dir.join("layer.tar")).unwrap();

    let extraction = naedoko_oci_image::resolve_docker_save_dir(&img_dir).unwrap();

    // Without label, should pick newest (repo2)
    let config_no_label = br#"{"config":{"Labels":{}}}"#;
    let mut extraction2 = naedoko_oci_image::resolve_docker_save_dir(&img_dir).unwrap();
    // Override config_json to no label case
    extraction2.config_json = config_no_label.to_vec();

    let mut log = Vec::new();
    let meta_inputs = naedoko::pipeline::MetaInputs {
        rootfs_uuid: "uuid-1".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction2,
        &meta_inputs,
        true,
        &mut log,
    )
    .unwrap();
    let log_str = String::from_utf8_lossy(&log);
    assert!(
        log_str.contains("repository closure:"),
        "log {log_str:?} should contain closure line"
    );
    assert!(
        log_str.contains("objects:"),
        "log {log_str:?} should contain objects summary"
    );
    // Newest commit is repo2.commit, but merge commit will be different; check that it selected newest via log
    assert!(
        log_str.contains("no ostree.commit label; using newest commit"),
        "log {log_str:?}"
    );

    // With label, should pick labeled commit
    let mut log2 = Vec::new();
    let (_tree2, meta2) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &meta_inputs,
        true,
        &mut log2,
    )
    .unwrap();
    let log2_str = String::from_utf8_lossy(&log2);
    assert!(log2_str.contains("using commit"), "log {log2_str:?}");
    // The final meta commit is merge commit, not the original labeled; but log should mention labeled commit selection
    assert!(log2_str.contains(&repo1.commit[..8]) || log2_str.contains("from image label"));
    let _ = meta;
    let _ = meta2;
}

// ---------------------------------------------------------------------------
// repoless full dispatch via extraction (flatten -> commit)
// ---------------------------------------------------------------------------

#[test]
fn repoless_dispatch_via_extraction() {
    let dir = tempdir().unwrap();
    let img_dir = dir.path().join("img");
    std::fs::create_dir(&img_dir).unwrap();

    // Build a simple repoless layer: container filesystem with /etc/hostname and selinux policy.
    // Helper to push tar entry
    fn push_tar(
        builder: &mut tar::Builder<Vec<u8>>,
        name: &str,
        data: &[u8],
        mode: u32,
        typ: tar::EntryType,
        link: Option<&str>,
    ) {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(typ);
        hdr.set_size(data.len() as u64);
        hdr.set_mode(mode);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_path(name).unwrap();
        if let Some(t) = link {
            hdr.set_link_name(t).unwrap();
        }
        hdr.set_cksum();
        builder.append(&hdr, data).unwrap();
    }

    let mut builder = tar::Builder::new(Vec::new());
    // Dirs
    for d in [
        "etc",
        "etc/selinux/targeted/contexts/files",
        "usr/bin",
        "var/lib",
        "run",
        "tmp",
        "usr/lib",
        "usr/lib/modules/6.12.0-1.fc45.x86_64",
    ] {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Directory);
        hdr.set_size(0);
        hdr.set_mode(0o755);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_path(d).unwrap();
        hdr.set_cksum();
        builder.append(&hdr, &[][..]).unwrap();
    }
    push_tar(
        &mut builder,
        "etc/hostname",
        b"repoless\n",
        0o644,
        tar::EntryType::Regular,
        None,
    );
    push_tar(
        &mut builder,
        "usr/lib/os-release",
        b"PRETTY_NAME=\"Test\"\n",
        0o644,
        tar::EntryType::Regular,
        None,
    );
    push_tar(
        &mut builder,
        "etc/selinux/targeted/contexts/files/file_contexts",
        REPOPLESS_FILE_CONTEXTS.as_bytes(),
        0o644,
        tar::EntryType::Regular,
        None,
    );
    push_tar(
        &mut builder,
        "usr/bin/bootc",
        b"bootc",
        0o755,
        tar::EntryType::Regular,
        None,
    );
    push_tar(
        &mut builder,
        "usr/bin/bash",
        b"bash",
        0o755,
        tar::EntryType::Regular,
        None,
    );
    push_tar(
        &mut builder,
        "var/lib/dummy",
        b"x\n",
        0o644,
        tar::EntryType::Regular,
        None,
    );
    push_tar(
        &mut builder,
        "run/child",
        b"drop\n",
        0o644,
        tar::EntryType::Regular,
        None,
    );
    push_tar(
        &mut builder,
        "usr/lib/modules/6.12.0-1.fc45.x86_64/vmlinuz",
        b"vmlinuz",
        0o644,
        tar::EntryType::Regular,
        None,
    );
    push_tar(
        &mut builder,
        "usr/lib/modules/6.12.0-1.fc45.x86_64/initramfs.img",
        b"initramfs",
        0o644,
        tar::EntryType::Regular,
        None,
    );
    let layer_bytes = builder.into_inner().unwrap();
    std::fs::write(img_dir.join("layer.tar"), &layer_bytes).unwrap();
    let config = br#"{"created":"2026-12-19T00:00:00Z","config":{"Labels":{"org.opencontainers.image.version":"1"}}}"#;
    std::fs::write(img_dir.join("config.json"), config).unwrap();
    std::fs::write(
        img_dir.join("manifest.json"),
        br#"[{"Config":"config.json","RepoTags":["test:latest"],"Layers":["layer.tar"]}]"#,
    )
    .unwrap();

    let extraction = naedoko_oci_image::resolve_docker_save_dir(&img_dir).unwrap();
    let mut log = Vec::new();
    let inputs = naedoko::pipeline::MetaInputs {
        rootfs_uuid: "uuid-2".to_string(),
        bootfs_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
    };
    let (_tree, meta) = naedoko::pipeline::store::build_offline_tree_from_layers(
        &extraction,
        &inputs,
        true,
        &mut log,
    )
    .unwrap();
    assert!(!meta.commit.is_empty());
    assert_eq!(meta.manifest_sha256.len(), 64);
    assert_eq!(meta.canonical_ref, "test:latest");
    let log_str = String::from_utf8_lossy(&log);
    assert!(log_str.contains("image backend: repoless"));
    assert!(log_str.contains("flattened container filesystem"));
    assert!(log_str.contains("synthesized commit"));
}

fn cm_timestamp(created: &str) -> u64 {
    let cfg = format!(r#"{{"created":"{created}"}}"#);
    let labels = BTreeMap::new();
    let cm = repoless_commit_info(cfg.as_bytes(), b"", &labels);
    cm.timestamp
}

#[test]
fn repoless_timestamp_valid_z() {
    assert_eq!(cm_timestamp("2026-12-19T00:00:00Z"), 1797638400);
}

#[test]
fn repoless_timestamp_valid_z_lowercase() {
    assert_eq!(cm_timestamp("2026-12-19T00:00:00z"), 1797638400);
}

#[test]
fn repoless_timestamp_valid_offset_positive() {
    // 05:00 at +05:00 is 00:00 UTC
    assert_eq!(cm_timestamp("2026-12-19T05:00:00+05:00"), 1797638400);
    // 02:00 at +02:00 is 00:00 UTC
    assert_eq!(cm_timestamp("2026-12-19T02:00:00+02:00"), 1797638400);
}

#[test]
fn repoless_timestamp_valid_offset_negative() {
    // 00:00 at -05:00 is 05:00 UTC
    assert_eq!(cm_timestamp("2026-12-19T00:00:00-05:00"), 1797656400);
    // 19:00 at -05:00 on previous day is 00:00 UTC same day
    assert_eq!(cm_timestamp("2026-12-18T19:00:00-05:00"), 1797638400);
}

#[test]
fn repoless_timestamp_fractional_1_digit() {
    assert_eq!(cm_timestamp("2026-12-19T00:00:00.1Z"), 1797638400);
}

#[test]
fn repoless_timestamp_fractional_3_digits() {
    assert_eq!(cm_timestamp("2026-12-19T00:00:00.123Z"), 1797638400);
}

#[test]
fn repoless_timestamp_fractional_9_digits() {
    assert_eq!(cm_timestamp("2026-12-19T00:00:00.123456789Z"), 1797638400);
}

#[test]
fn repoless_timestamp_fractional_with_offset() {
    assert_eq!(cm_timestamp("2026-12-19T05:00:00.123+05:00"), 1797638400);
    assert_eq!(
        cm_timestamp("2026-12-19T00:00:00.123456789-05:00"),
        1797656400
    );
}

#[test]
fn repoless_timestamp_reject_missing_colon_offset() {
    assert_eq!(cm_timestamp("2026-12-19T00:00:00+0500"), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-19T00:00:00-0500"), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-19T05:00:00+0500"), 946_684_800);
}

#[test]
fn repoless_timestamp_reject_truncated() {
    assert_eq!(cm_timestamp("2026-12-19T00:00:00"), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-19"), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-19T00:00"), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-19T00:00:00."), 946_684_800);
    assert_eq!(cm_timestamp(""), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-19T00:00:00+05"), 946_684_800);
}

#[test]
fn repoless_timestamp_fallback_on_invalid() {
    assert_eq!(cm_timestamp("not-a-date"), 946_684_800);
    assert_eq!(cm_timestamp("2026-13-01T00:00:00Z"), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-32T00:00:00Z"), 946_684_800);
}

#[test]
fn repoless_timestamp_fallback_zero() {
    assert_eq!(cm_timestamp("1970-01-01T00:00:00Z"), 946_684_800);
}

#[test]
fn repoless_timestamp_reject_invalid_components() {
    assert_eq!(cm_timestamp("2026-12-19T24:00:00Z"), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-19T00:60:00Z"), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-19T00:00:60Z"), 946_684_800);
    assert_eq!(cm_timestamp("2026-02-30T00:00:00Z"), 946_684_800);
    assert_eq!(cm_timestamp("2026-04-31T00:00:00Z"), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-19T00:00:00+24:00"), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-19T00:00:00+05:60"), 946_684_800);
    assert_eq!(cm_timestamp("2026-12-19T00:00:00.1234567890Z"), 946_684_800);
}
