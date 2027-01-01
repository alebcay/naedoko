//! Flattener integration tests, replaying layer tars through the
//! public flatten entry points.

#![allow(clippy::unwrap_used, clippy::expect_used)]

pub mod support;

use base64::Engine as _;
use naedoko_ostree::{OstreeError, flatten, flatten_paths};
use support::*;

#[test]
fn flatten_single_layer() {
    let entries = vec![
        dir("usr/", 0o755),
        dir("usr/bin/", 0o755),
        TestEntry {
            name: "usr/bin/tool".to_string(),
            data: b"tool-bytes".to_vec(),
            mode: 0o755,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        },
        TestEntry {
            name: "etc/motd".to_string(),
            data: b"hello\n".to_vec(),
            mode: 0o644,
            uid: 3,
            gid: 4,
            entry_type: tar::EntryType::Regular,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        },
        sym("bin", "usr/bin"),
    ];
    let tar_bytes = build_tar(&entries);
    let (tree, stats) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    tree.validate().unwrap();
    let n = tree.node("/etc/motd").expect("/etc/motd missing");
    assert_eq!(n.kind, naedoko_stage::NodeKind::File);
    assert_eq!(n.content.as_ref(), b"hello\n");
    assert_eq!(n.mode, 0o644);
    assert_eq!(n.uid, 3);
    assert_eq!(n.gid, 4);
    let l = tree.node("/bin").expect("/bin missing");
    assert_eq!(l.kind, naedoko_stage::NodeKind::Symlink);
    assert_eq!(l.target, "usr/bin");
    assert_eq!(stats.files, 2);
    assert_eq!(stats.directories, 4);
    assert_eq!(stats.symlinks, 1);
}

#[test]
fn flatten_later_layer_overrides() {
    let base = build_tar(&[reg("etc/config", b"old")]);
    let top = build_tar(&[TestEntry {
        name: "etc/config".to_string(),
        data: b"new".to_vec(),
        mode: 0o600,
        uid: 7,
        gid: 0,
        entry_type: tar::EntryType::Regular,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }]);
    let (tree, _) = flatten(vec![layer_source("base", base), layer_source("top", top)]).unwrap();
    let n = tree.node("/etc/config").unwrap();
    assert_eq!(n.content.as_ref(), b"new");
    assert_eq!(n.mode, 0o600);
    assert_eq!(n.uid, 7);
}

#[test]
fn flatten_dot_slash_prefix() {
    let tar_bytes = build_tar(&[reg("./usr/./x", b"y")]);
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    assert!(
        tree.has("/usr/x"),
        "./-prefixed entry not normalized to /usr/x"
    );
}

#[test]
fn flatten_dir_metadata_last_layer_wins() {
    let base = build_tar(&[dir("srv/", 0o755), dir("srv/data/", 0o700)]);
    let top = build_tar(&[dir("srv/data/", 0o755)]);
    let (tree, _) = flatten(vec![layer_source("base", base), layer_source("top", top)]).unwrap();
    let n = tree.node("/srv/data").unwrap();
    assert_eq!(n.mode, 0o755, "/srv/data mode = {:o}, want 0755", n.mode);
}

#[test]
fn flatten_type_transitions() {
    let base = build_tar(&[
        dir("a/", 0o755),
        reg("a/child", b"c"),
        reg("b", b"file-b"),
        sym("c", "b"),
    ]);
    let top = build_tar(&[
        reg("a", b"a-is-now-a-file"),
        dir("b/", 0o755),
        reg("b/inner", b"i"),
        reg("c", b"c-is-now-a-file"),
        sym("d", "b"),
        reg("d", b"d-is-now-a-file"),
    ]);
    let (tree, _) = flatten(vec![layer_source("base", base), layer_source("top", top)]).unwrap();
    tree.validate().unwrap();
    let n = tree.node("/a").unwrap();
    assert_eq!(n.kind, naedoko_stage::NodeKind::File);
    assert_eq!(n.content.as_ref(), b"a-is-now-a-file");
    assert!(!tree.has("/a/child"), "/a/child survived dir->file");
    let n = tree.node("/b").unwrap();
    assert_eq!(n.kind, naedoko_stage::NodeKind::Directory);
    assert!(tree.has("/b/inner"));
    let n = tree.node("/c").unwrap();
    assert_eq!(n.kind, naedoko_stage::NodeKind::File);
    let n = tree.node("/d").unwrap();
    assert_eq!(n.kind, naedoko_stage::NodeKind::File);
}

#[test]
fn flatten_pax_xattrs() {
    let capability =
        b"\x01\x00\x00\x02\x00\x14\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let entries = vec![TestEntry {
        name: "usr/bin/ping".to_string(),
        data: b"x".to_vec(),
        mode: 0o644,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Regular,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: vec![(
            "SCHILY.xattr.security.capability".to_string(),
            capability.to_vec(),
        )],
    }];
    let tar_bytes = build_tar(&entries);
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let n = tree.node("/usr/bin/ping").unwrap();
    assert_eq!(n.xattrs.get("security.capability").unwrap(), capability);
}

#[test]
fn flatten_pax_xattrs_on_dir_and_symlink() {
    // Per docs/composefs-parity.md ruling (CONTAINER_XATTR_ALLOWLIST):
    // only security.capability survives the layer allowlist; user.marker and
    // other xattrs are dropped at read.
    let entries = vec![
        TestEntry {
            name: "srv/".to_string(),
            data: Vec::new(),
            mode: 0o755,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Directory,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: vec![("SCHILY.xattr.user.marker".to_string(), b"dir".to_vec())],
        },
        TestEntry {
            name: "srv/link".to_string(),
            data: Vec::new(),
            mode: 0o777,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Symlink,
            link_name: Some("target".to_string()),
            dev_major: None,
            dev_minor: None,
            pax: vec![("SCHILY.xattr.user.marker".to_string(), b"sym".to_vec())],
        },
    ];
    let tar_bytes = build_tar(&entries);
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let d = tree.node("/srv").unwrap();
    assert!(!d.xattrs.contains_key("user.marker"));
    let s = tree.node("/srv/link").unwrap();
    assert!(!s.xattrs.contains_key("user.marker"));
}

#[test]
fn flatten_rejects_non_utf8_entry_name() {
    // Go carried the raw bytes into the image; the loud-failure
    // ruling for the tar boundary turns non-UTF-8 entry names into
    // a named error (recorded divergence). 5b validates the outer
    // docker-save tar; these inner layer tars are validated here.
    let e = reg("placeholder", b"x");
    let tar_bytes = build_tar_raw_name(&e, b"etc\xff/passwd");
    let err = match flatten(vec![layer_source("l.tar", tar_bytes)]) {
        Ok(_) => panic!("non-UTF-8 entry name accepted"),
        Err(e) => e,
    };
    assert!(
        matches!(&err, OstreeError::Layer { source, .. }
            if matches!(&**source, OstreeError::NonUtf8EntryName { .. })),
        "got {err:?}"
    );
}

#[test]
fn flatten_gzip_layer() {
    let tar_bytes = build_tar(&[reg("etc/hostname", b"host\n")]);
    let gz_bytes = gzip_compress(&tar_bytes);
    let (tree, _) = flatten(vec![layer_source("l.tar.gz", gz_bytes)]).unwrap();
    let n = tree.node("/etc/hostname").unwrap();
    assert_eq!(n.content.as_ref(), b"host\n");
}

#[test]
fn flatten_rejects_unsafe_paths() {
    for name in ["../escape", "/absolute", "a/../../b"] {
        let tar_bytes = build_tar(&[reg(name, b"x")]);
        let res = flatten(vec![layer_source("l.tar", tar_bytes)]);
        assert!(res.is_err(), "unsafe path {name:?} accepted");
    }
}

#[test]
fn flatten_empty_name_skipped() {
    let entries = vec![
        TestEntry {
            name: "./".to_string(),
            data: Vec::new(),
            mode: 0o755,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Directory,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        },
        dir("usr/", 0o755),
        reg("usr/x", b"x"),
    ];
    let tar_bytes = build_tar(&entries);
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    assert!(tree.has("/usr/x"), "/usr/x missing despite './' root entry");
}

#[test]
fn flatten_layer_not_found() {
    let p = std::path::PathBuf::from("/nonexistent/path/missing.tar");
    let res = flatten_paths(std::slice::from_ref(&p));
    assert!(res.is_err(), "missing layer accepted");
    match res {
        Ok(_) => panic!("expected error"),
        Err(OstreeError::Layer { source, .. }) => {
            assert!(
                matches!(*source, OstreeError::OpenLayer { .. }),
                "got {source:?}"
            );
        }
        Err(other) => panic!("expected Layer(OpenLayer), got {other:?}"),
    }
}

#[test]
fn flatten_devices_are_errors() {
    let cases = vec![
        chr("dev/node", 1, 3),
        TestEntry {
            name: "dev/blk".to_string(),
            data: Vec::new(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Block,
            link_name: None,
            dev_major: Some(8),
            dev_minor: Some(0),
            pax: Vec::new(),
        },
        TestEntry {
            name: "dev/fifo".to_string(),
            data: Vec::new(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Fifo,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        },
    ];
    for e in cases {
        let tar_bytes = build_tar(std::slice::from_ref(&e));
        let res = flatten(vec![layer_source("l.tar", tar_bytes)]);
        assert!(res.is_err(), "device entry {:?} accepted", e.name);
    }
}

#[test]
fn flatten_libarchive_xattrs() {
    // LIBARCHIVE base64 with and without b64: prefix, invalid base64 fallback, empty names skip.
    let valid_b64 = base64::engine::general_purpose::STANDARD.encode(b"hello");
    let invalid_b64 = "!!! not base64 !!!";
    let entries = vec![TestEntry {
        name: "a".to_string(),
        data: b"x".to_vec(),
        mode: 0o644,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Regular,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: vec![
            (
                "LIBARCHIVE.xattr.user.valid".to_string(),
                valid_b64.as_bytes().to_vec(),
            ),
            (
                "LIBARCHIVE.xattr.user.prefixed".to_string(),
                format!("b64:{valid_b64}").as_bytes().to_vec(),
            ),
            (
                "LIBARCHIVE.xattr.user.invalid".to_string(),
                invalid_b64.as_bytes().to_vec(),
            ),
            (
                "LIBARCHIVE.xattr.user.spaced".to_string(),
                format!(" {valid_b64} ").into_bytes(),
            ),
            ("LIBARCHIVE.xattr.".to_string(), b"skip".to_vec()),
            ("SCHILY.xattr.".to_string(), b"skip2".to_vec()),
        ],
    }];
    let tar_bytes = build_tar(&entries);
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let n = tree.node("/a").unwrap();
    // Per ruling only security.capability is kept; user.* are dropped.
    assert!(!n.xattrs.contains_key("user.valid"));
    assert!(!n.xattrs.contains_key("user.prefixed"));
    assert!(!n.xattrs.contains_key("user.invalid"));
    assert!(!n.xattrs.contains_key("user.spaced"));
    assert!(!n.xattrs.contains_key(""), "empty name should be skipped");
}

#[test]
fn flatten_entry_name_in_unsafe_path_error() {
    let tar_bytes = build_tar(&[reg("../escape", b"x")]);
    let Err(err) = flatten(vec![layer_source("base.tar", tar_bytes)]) else {
        panic!("expected error");
    };
    let msg = err.to_string();
    assert!(
        msg.contains("../escape"),
        "unsafe-path error should carry entry name, got: {msg}"
    );
    assert!(
        msg.contains("base.tar"),
        "unsafe-path error should carry layer name, got: {msg}"
    );
}

#[test]
fn flatten_entry_name_in_device_error() {
    let tar_bytes = build_tar(&[chr("dev/node", 1, 3)]);
    let Err(err) = flatten(vec![layer_source("layer0.tar", tar_bytes)]) else {
        panic!("expected error");
    };
    let msg = err.to_string();
    assert!(
        msg.contains("dev/node"),
        "device error should carry entry name, got: {msg}"
    );
    assert!(
        msg.contains("layer0.tar"),
        "device error should carry layer name, got: {msg}"
    );
}

#[test]
fn flatten_entry_name_in_unsupported_type_error() {
    let tar_bytes = build_tar(&[TestEntry {
        name: "weird".to_string(),
        data: Vec::new(),
        mode: 0o644,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::new(b'A'),
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }]);
    let Err(err) = flatten(vec![layer_source("l.tar", tar_bytes)]) else {
        panic!("expected error");
    };
    let msg = err.to_string();
    assert!(
        msg.contains("weird"),
        "unsupported-type error should carry entry name, got: {msg}"
    );
    assert!(
        msg.contains("l.tar"),
        "unsupported-type error should carry layer name, got: {msg}"
    );
}

#[test]
fn flatten_whiteout_deletes() {
    let base = build_tar(&[
        dir("var/lib/", 0o755),
        reg("var/lib/keep", b"k"),
        reg("var/lib/gone", b"g"),
        dir("var/lib/sub/", 0o755),
        reg("var/lib/sub/deep", b"d"),
    ]);
    let top = build_tar(&[
        wht("var/lib/.wh.gone"),
        wht("var/lib/.wh.sub"),
        wht("var/lib/.wh.never-existed"),
    ]);
    let (tree, _) = flatten(vec![
        layer_source("base.tar", base),
        layer_source("top.tar", top),
    ])
    .unwrap();
    assert!(
        tree.has("/var/lib/keep"),
        "/var/lib/keep deleted by whiteout"
    );
    for p in ["/var/lib/gone", "/var/lib/sub", "/var/lib/sub/deep"] {
        assert!(!tree.has(p), "{p} survived its whiteout");
    }
    assert!(
        !tree.has("/var/lib/.wh.never-existed") && !tree.has("/var/lib/.wh.gone"),
        "whiteout marker files leaked into the tree"
    );
}

#[test]
fn flatten_whiteout_deletes_symlink() {
    let base = build_tar(&[sym("usr/bin/python", "python3")]);
    let top = build_tar(&[wht("usr/bin/.wh.python")]);
    let (tree, _) = flatten(vec![
        layer_source("base.tar", base),
        layer_source("top.tar", top),
    ])
    .unwrap();
    assert!(
        !tree.has("/usr/bin/python"),
        "symlink survived its whiteout"
    );
    assert!(
        tree.has("/usr/bin"),
        "parent directory removed by the whiteout"
    );
}

#[test]
fn flatten_opaque_dir() {
    let base = build_tar(&[
        dir("opt/app/", 0o755),
        reg("opt/app/lower1", b"1"),
        reg("opt/app/lower2", b"2"),
    ]);
    let top = build_tar(&[
        dir("opt/app/", 0o755),
        wht("opt/app/.wh..wh..opq"),
        reg("opt/app/upper", b"3"),
    ]);
    let (tree, _) = flatten(vec![
        layer_source("base.tar", base),
        layer_source("top.tar", top),
    ])
    .unwrap();
    for p in ["/opt/app/lower1", "/opt/app/lower2"] {
        assert!(!tree.has(p), "{p} survived the opaque marker");
    }
    assert!(
        tree.has("/opt/app/upper"),
        "/opt/app/upper missing (same-layer entry after opaque marker)"
    );
    assert!(tree.has("/opt/app"), "opaque directory itself missing");
}

#[test]
fn flatten_opaque_marker_on_missing_dir() {
    let top = build_tar(&[
        wht("opt/new/.wh..wh..opq"),
        dir("opt/new/", 0o755),
        reg("opt/new/file", b"x"),
    ]);
    let (tree, _) = flatten(vec![layer_source("top.tar", top)]).unwrap();
    assert!(
        tree.has("/opt/new") && tree.has("/opt/new/file"),
        "directory or file lost to an opaque marker on a missing directory"
    );
}

#[test]
fn flatten_legacy_char_device_whiteout() {
    let base = build_tar(&[reg("etc/old", b"x")]);
    let top = build_tar(&[chr("etc/old", 0, 0)]);
    let (tree, _) = flatten(vec![
        layer_source("base.tar", base),
        layer_source("top.tar", top),
    ])
    .unwrap();
    assert!(
        !tree.has("/etc/old"),
        "legacy char-device whiteout did not delete /etc/old"
    );
}

#[test]
fn flatten_directory_named_wh_is_not_whiteout() {
    let tar_bytes = build_tar(&[dir(".wh.foo/", 0o755), dir("a/.wh.bar/", 0o755)]);
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    assert!(
        tree.has("/.wh.foo"),
        "directory .wh.foo should be stored literally"
    );
    assert!(
        tree.has("/a/.wh.bar"),
        "directory a/.wh.bar should be stored literally"
    );
    let n = tree.node("/.wh.foo").unwrap();
    assert_eq!(n.kind, naedoko_stage::NodeKind::Directory);
}

#[test]
fn flatten_whiteout_empty_target_is_error() {
    let tar_bytes = build_tar(&[wht("a/.wh.")]);
    let res = flatten(vec![layer_source("l.tar", tar_bytes)]);
    assert!(res.is_err(), "whiteout with empty target accepted");
}

#[test]
fn flatten_whiteout_removes_absent_is_silent() {
    let base = build_tar(&[reg("a/file", b"x")]);
    let top = build_tar(&[wht("a/.wh.nonexistent")]);
    let (tree, _) = flatten(vec![
        layer_source("base.tar", base),
        layer_source("top.tar", top),
    ])
    .unwrap();
    assert!(
        tree.has("/a/file"),
        "existing file removed by unrelated whiteout"
    );
    assert!(!tree.has("/a/.wh.nonexistent"), "whiteout marker leaked");
}

#[test]
fn flatten_hardlink() {
    let layer = build_tar(&[
        dir("usr/share/doc/", 0o755),
        reg("usr/share/doc/copying", b"license-text"),
        hard("usr/share/doc/pkg/COPYING", "usr/share/doc/copying"),
    ]);
    let (tree, stats) = flatten(vec![layer_source("l.tar", layer)]).unwrap();
    let a = tree
        .node("/usr/share/doc/copying")
        .expect("copying missing");
    let b = tree
        .node("/usr/share/doc/pkg/COPYING")
        .expect("hardlink endpoint missing");
    assert_eq!(
        a.content.as_ref(),
        b.content.as_ref(),
        "hardlink content differs"
    );
    assert!(
        std::sync::Arc::ptr_eq(&a.content, &b.content),
        "hardlink content is not shared"
    );
    assert_eq!(
        stats.hardlinks, 1,
        "stats.Hardlinks = {}, want 1",
        stats.hardlinks
    );
}

#[test]
fn flatten_hardlink_chain() {
    let layer = build_tar(&[
        dir("usr/share/", 0o755),
        reg("usr/share/a", b"shared"),
        hard("usr/share/b", "usr/share/a"),
        hard("usr/share/c", "usr/share/b"),
    ]);
    let (tree, stats) = flatten(vec![layer_source("l.tar", layer)]).unwrap();
    let a = tree.node("/usr/share/a").unwrap();
    let b = tree.node("/usr/share/b").unwrap();
    let c = tree.node("/usr/share/c").unwrap();
    assert!(std::sync::Arc::ptr_eq(&a.content, &b.content));
    assert!(std::sync::Arc::ptr_eq(&b.content, &c.content));
    assert_eq!(
        stats.hardlinks, 2,
        "stats.Hardlinks = {}, want 2",
        stats.hardlinks
    );
}

#[test]
fn flatten_hardlink_dot_slash_linkname() {
    let layer = build_tar(&[reg("usr/x", b"v"), hard("usr/y", "./usr/x")]);
    let (tree, _) = flatten(vec![layer_source("l.tar", layer)]).unwrap();
    let y = tree.node("/usr/y").expect("/usr/y missing");
    assert_eq!(y.kind, naedoko_stage::NodeKind::File);
    assert_eq!(y.content.as_ref(), b"v");
}

#[test]
fn flatten_hardlink_to_symlink() {
    let layer = build_tar(&[
        dir("usr/bin/", 0o755),
        sym(
            "sysroot/ostree/repo/objects/e4/obj.file",
            "xtables-nft-multi",
        ),
        hard(
            "usr/bin/ip6tables-nft-save",
            "sysroot/ostree/repo/objects/e4/obj.file",
        ),
    ]);
    let (tree, stats) = flatten(vec![layer_source("l.tar", layer)]).unwrap();
    let s = tree
        .node("/usr/bin/ip6tables-nft-save")
        .expect("/usr/bin/ip6tables-nft-save missing");
    assert_eq!(s.kind, naedoko_stage::NodeKind::Symlink);
    assert_eq!(s.target, "xtables-nft-multi");
    assert_eq!(
        stats.hardlinks, 1,
        "stats.Hardlinks = {}, want 1",
        stats.hardlinks
    );
}

#[test]
fn flatten_hardlink_ownership_and_xattrs() {
    let cap = b"\x01\x00\x00\x02\x00\x14\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let layer = build_tar(&[reg("usr/share/doc/copying", b"license-text"), {
        let mut e = hard("usr/share/doc/pkg/COPYING", "usr/share/doc/copying");
        e.mode = 0o600;
        e.uid = 1000;
        e.gid = 1001;
        e.pax = vec![("SCHILY.xattr.security.capability".to_string(), cap.to_vec())];
        e
    }]);
    let (tree, _) = flatten(vec![layer_source("l.tar", layer)]).unwrap();
    let b = tree.node("/usr/share/doc/pkg/COPYING").unwrap();
    assert_eq!(b.mode, 0o600);
    assert_eq!(b.uid, 1000);
    assert_eq!(b.gid, 1001);
    assert_eq!(b.xattrs.get("security.capability").unwrap(), cap);
    // Symlink variant: only capability survives allowlist
    let layer2 = build_tar(&[sym("orig", "target1"), {
        let mut e = hard("alias", "orig");
        e.uid = 7;
        e.gid = 8;
        e.pax = vec![("SCHILY.xattr.user.marker".to_string(), b"sym".to_vec())];
        e
    }]);
    let (tree2, _) = flatten(vec![layer_source("l2.tar", layer2)]).unwrap();
    let alias = tree2.node("/alias").unwrap();
    assert_eq!(alias.kind, naedoko_stage::NodeKind::Symlink);
    assert_eq!(alias.target, "target1");
    assert_eq!(alias.uid, 7);
    assert_eq!(alias.gid, 8);
    assert!(!alias.xattrs.contains_key("user.marker"));
}

#[test]
fn flatten_dangling_hardlink_is_error() {
    let layer = build_tar(&[hard("a", "missing-target")]);
    let res = flatten(vec![layer_source("l.tar", layer)]);
    assert!(res.is_err(), "dangling hardlink accepted");
    let msg = match res {
        Ok(_) => panic!("expected error"),
        Err(e) => e.to_string(),
    };
    assert!(
        msg.contains("does not exist") || msg.contains("data entry must come first"),
        "dangling hardlink error should mention missing target, got: {msg}"
    );
}

#[test]
fn flatten_hardlink_to_directory_is_error() {
    let layer = build_tar(&[dir("usr/share/", 0o755), hard("usr/alias", "usr/share")]);
    let res = flatten(vec![layer_source("l.tar", layer)]);
    assert!(res.is_err(), "hardlink to a directory accepted");
}

#[test]
fn flatten_hardlink_invalid_target_is_error() {
    for bad in ["/absolute", "../escape", "a//b", "a/./b", ""] {
        let layer = build_tar(&[reg("src", b"x"), hard("dst", bad)]);
        let res = flatten(vec![layer_source("l.tar", layer)]);
        assert!(res.is_err(), "hardlink with target {bad:?} accepted");
    }
}

#[test]
fn flatten_stats_counters() {
    let base = build_tar(&[
        dir("a/", 0o755),
        reg("a/one", b"1"),
        reg("a/two", b"22"),
        reg("gone", b"333"),
    ]);
    let mid = build_tar(&[
        wht("a/.wh.one"),
        wht(".wh.gone"),
        wht("a/.wh..wh..opq"),
        reg("a/three", b"4444"),
    ]);
    let top = build_tar(&[reg("b", b"55555"), hard("b-link", "b")]);
    let (_, stats) = flatten(vec![
        layer_source("base.tar", base),
        layer_source("mid.tar", mid),
        layer_source("top.tar", top),
    ])
    .unwrap();
    assert_eq!(stats.layers, 3, "stats.Layers = {}, want 3", stats.layers);
    assert_eq!(
        stats.whiteouts, 2,
        "stats.Whiteouts = {}, want 2",
        stats.whiteouts
    );
    assert_eq!(
        stats.opaque_dirs, 1,
        "stats.OpaqueDirs = {}, want 1",
        stats.opaque_dirs
    );
    assert_eq!(
        stats.hardlinks, 1,
        "stats.Hardlinks = {}, want 1",
        stats.hardlinks
    );
    assert_eq!(
        stats.content_bytes, 14,
        "stats.ContentBytes = {}, want 14",
        stats.content_bytes
    );
    assert_eq!(stats.files, 3, "stats.Files = {}, want 3", stats.files);
}

fn long_target_path() -> String {
    // 112-char path exceeding 100-byte ustar linkname field; triggers PAX
    // linkpath or GNU K. Use a realistic deep path similar to the
    // fedora-bootc evidence (108-char hardlink target in PAX).
    format!("usr/share/doc/{}/COPYING", "a".repeat(80))
}

fn build_long_regular_and_hardlink_gnu(long_path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut builder = tar::Builder::new(&mut out);
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_size(b"license-text".len() as u64);
    hdr.set_mode(0o644);
    hdr.set_uid(0);
    hdr.set_gid(0);
    hdr.set_mtime(0);
    builder
        .append_data(&mut hdr, long_path, b"license-text".as_slice())
        .unwrap();
    let mut hdr2 = tar::Header::new_gnu();
    hdr2.set_entry_type(tar::EntryType::Link);
    hdr2.set_size(0);
    hdr2.set_mode(0o644);
    hdr2.set_uid(0);
    hdr2.set_gid(0);
    hdr2.set_mtime(0);
    builder
        .append_link(&mut hdr2, "short/link", long_path)
        .unwrap();
    builder.finish().unwrap();
    drop(builder);
    out
}

fn build_long_regular_and_hardlink_pax(long_path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut builder = tar::Builder::new(&mut out);
    // Regular file via GNU long-name handling (path >100 handled by builder).
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_size(b"license-text".len() as u64);
    hdr.set_mode(0o644);
    hdr.set_uid(0);
    hdr.set_gid(0);
    hdr.set_mtime(0);
    builder
        .append_data(&mut hdr, long_path, b"license-text".as_slice())
        .unwrap();
    // Hardlink with explicit PAX linkpath record.
    builder
        .append_pax_extensions([("linkpath", long_path.as_bytes())])
        .unwrap();
    let mut hdr2 = tar::Header::new_gnu();
    hdr2.set_entry_type(tar::EntryType::Link);
    hdr2.set_size(0);
    hdr2.set_mode(0o644);
    hdr2.set_uid(0);
    hdr2.set_gid(0);
    hdr2.set_mtime(0);
    hdr2.set_path("short/link-pax").unwrap();
    hdr2.set_cksum();
    builder.append(&hdr2, std::io::empty()).unwrap();
    builder.finish().unwrap();
    drop(builder);
    out
}

fn build_long_symlink_gnu(long_target: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut builder = tar::Builder::new(&mut out);
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Symlink);
    hdr.set_size(0);
    hdr.set_mode(0o777);
    hdr.set_uid(0);
    hdr.set_gid(0);
    hdr.set_mtime(0);
    builder
        .append_link(&mut hdr, "short/sym", long_target)
        .unwrap();
    builder.finish().unwrap();
    drop(builder);
    out
}

fn build_long_symlink_pax(long_target: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut builder = tar::Builder::new(&mut out);
    builder
        .append_pax_extensions([("linkpath", long_target.as_bytes())])
        .unwrap();
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Symlink);
    hdr.set_size(0);
    hdr.set_mode(0o777);
    hdr.set_uid(0);
    hdr.set_gid(0);
    hdr.set_mtime(0);
    hdr.set_path("short/sym-pax").unwrap();
    hdr.set_cksum();
    builder.append(&hdr, std::io::empty()).unwrap();
    builder.finish().unwrap();
    drop(builder);
    out
}

#[test]
fn flatten_hardlink_long_target_gnu() {
    let long = long_target_path();
    assert!(long.len() > 100, "long target must exceed 100 chars");
    let tar_bytes = build_long_regular_and_hardlink_gnu(&long);
    let (tree, stats) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let a = tree.node(&format!("/{long}")).expect("long file missing");
    let b = tree.node("/short/link").expect("hardlink missing");
    assert_eq!(
        a.content.as_ref(),
        b.content.as_ref(),
        "hardlink content differs"
    );
    assert!(
        std::sync::Arc::ptr_eq(&a.content, &b.content),
        "hardlink content not shared"
    );
    assert_eq!(stats.hardlinks, 1);
}

#[test]
fn flatten_hardlink_long_target_pax() {
    let long = long_target_path();
    assert!(long.len() > 100);
    let tar_bytes = build_long_regular_and_hardlink_pax(&long);
    let (tree, stats) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let a = tree.node(&format!("/{long}")).unwrap();
    let b = tree.node("/short/link-pax").expect("pax hardlink missing");
    assert_eq!(a.content.as_ref(), b.content.as_ref());
    assert!(std::sync::Arc::ptr_eq(&a.content, &b.content));
    assert_eq!(stats.hardlinks, 1);
}

#[test]
fn flatten_symlink_long_target_gnu() {
    let long = long_target_path();
    assert!(long.len() > 100);
    let tar_bytes = build_long_symlink_gnu(&long);
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let n = tree.node("/short/sym").expect("symlink missing");
    assert_eq!(n.kind, naedoko_stage::NodeKind::Symlink);
    assert_eq!(n.target, long, "symlink target truncated");
}

#[test]
fn flatten_symlink_long_target_pax() {
    let long = long_target_path();
    assert!(long.len() > 100);
    let tar_bytes = build_long_symlink_pax(&long);
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let n = tree.node("/short/sym-pax").expect("pax symlink missing");
    assert_eq!(n.kind, naedoko_stage::NodeKind::Symlink);
    assert_eq!(n.target, long, "pax symlink target truncated");
}

#[test]
fn flatten_mtime_nanos_round_trip() {
    // TDD: tar mtime 1798243200.123456789 survives flatten
    // PAX mtime is "1798243200.123456789" — sec 1798243200, nsec 123456789
    let mut out = Vec::new();
    let mut builder = tar::Builder::new(&mut out);
    builder
        .append_pax_extensions([("mtime", "1798243200.123456789".as_bytes())])
        .unwrap();
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_size(5);
    hdr.set_mode(0o644);
    hdr.set_uid(0);
    hdr.set_gid(0);
    hdr.set_mtime(1798243200);
    hdr.set_path("a").unwrap();
    hdr.set_cksum();
    builder.append(&hdr, b"hello".as_slice()).unwrap();
    builder.finish().unwrap();
    drop(builder);
    let (tree, _) = flatten(vec![layer_source("l.tar", out)]).unwrap();
    let node = tree.node("/a").expect("missing");
    assert_eq!(node.mtime_sec, 1798243200);
    assert_eq!(node.mtime_nsec, 123456789);
}

#[test]
fn flatten_hardlink_mtime_winner_is_target() {
    // Documented winner: target's mtime wins (first regular file), matching composefs-oci leaf reuse.
    // Hardlink header mtime 200 is ignored; file at hard.txt gets orig's 100.
    let mut builder = tar::Builder::new(Vec::new());
    let mut h1 = tar::Header::new_gnu();
    h1.set_entry_type(tar::EntryType::Regular);
    h1.set_size(7);
    h1.set_mode(0o644);
    h1.set_uid(0);
    h1.set_gid(0);
    h1.set_mtime(100);
    h1.set_path("orig.txt").unwrap();
    h1.set_cksum();
    builder.append(&h1, b"shared\n".as_slice()).unwrap();
    let mut h2 = tar::Header::new_gnu();
    h2.set_entry_type(tar::EntryType::Link);
    h2.set_mode(0o644);
    h2.set_uid(0);
    h2.set_gid(0);
    h2.set_size(0);
    h2.set_mtime(200);
    h2.set_path("hard.txt").unwrap();
    h2.set_link_name("orig.txt").unwrap();
    h2.set_cksum();
    builder.append(&h2, &[] as &[u8]).unwrap();
    let tar_bytes = builder.into_inner().unwrap();
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let orig = tree.node("/orig.txt").unwrap();
    let hard = tree.node("/hard.txt").unwrap();
    assert_eq!(orig.mtime_sec, 100);
    assert_eq!(
        hard.mtime_sec, 100,
        "hardlink should inherit target's 100, not header's 200"
    );
    assert_eq!(hard.mtime_nsec, 0);
}

#[test]
fn flatten_directory_mtime_preserved() {
    let mut builder = tar::Builder::new(Vec::new());
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Directory);
    hdr.set_size(0);
    hdr.set_mode(0o755);
    hdr.set_uid(0);
    hdr.set_gid(0);
    hdr.set_mtime(1790000100);
    hdr.set_path("etc").unwrap();
    hdr.set_cksum();
    builder.append(&hdr, &[] as &[u8]).unwrap();
    let tar_bytes = builder.into_inner().unwrap();
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let node = tree.node("/etc").unwrap();
    assert_eq!(node.mtime_sec, 1790000100);
    assert_eq!(node.mtime_nsec, 0);
}

#[test]
fn flatten_allowlist_keeps_only_capability() {
    // Per docs/composefs-parity.md ruling: layer-xattr allowlist keeps ONLY
    // security.capability; everything else from layers is dropped at read.
    let cap = b"\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let entries = vec![TestEntry {
        name: "usr/bin/tool".to_string(),
        data: b"x".to_vec(),
        mode: 0o755,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Regular,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: vec![
            ("SCHILY.xattr.security.capability".to_string(), cap.to_vec()),
            (
                "SCHILY.xattr.security.selinux".to_string(),
                b"system_u:object_r:bin_t:s0".to_vec(),
            ),
            ("SCHILY.xattr.user.foo".to_string(), b"bar".to_vec()),
            (
                "SCHILY.xattr.trusted.overlay.opaque".to_string(),
                b"y".to_vec(),
            ),
        ],
    }];
    let tar_bytes = build_tar(&entries);
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let n = tree.node("/usr/bin/tool").unwrap();
    assert_eq!(n.xattrs.get("security.capability").unwrap(), cap);
    assert!(!n.xattrs.contains_key("security.selinux"));
    assert!(!n.xattrs.contains_key("user.foo"));
    assert!(!n.xattrs.contains_key("trusted.overlay.opaque"));
}

#[test]
fn flatten_libarchive_capability_base64_kept() {
    // LIBARCHIVE encoding for capability with optional b64: prefix must also
    // pass through the allowlist (standard alphabet, fallback to raw).
    let cap = b"\x01\x00\x00\x02\x00\x00\x00\x00";
    let b64 = base64::engine::general_purpose::STANDARD.encode(cap);
    let entries = vec![TestEntry {
        name: "usr/bin/cap".to_string(),
        data: b"x".to_vec(),
        mode: 0o755,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Regular,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: vec![(
            "LIBARCHIVE.xattr.security.capability".to_string(),
            b64.as_bytes().to_vec(),
        )],
    }];
    let tar_bytes = build_tar(&entries);
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let n = tree.node("/usr/bin/cap").unwrap();
    assert_eq!(n.xattrs.get("security.capability").unwrap(), cap);
}

#[test]
fn flatten_selinux_from_layers_is_dropped() {
    // Even if the layer carries security.selinux via PAX, it must be dropped
    // before labeling (no path where layer SELinux labels survive).
    let entries = vec![TestEntry {
        name: "etc/hosts".to_string(),
        data: b"127.0.0.1\\n".to_vec(),
        mode: 0o644,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Regular,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: vec![(
            "SCHILY.xattr.security.selinux".to_string(),
            b"system_u:object_r:etc_t:s0".to_vec(),
        )],
    }];
    let tar_bytes = build_tar(&entries);
    let (tree, _) = flatten(vec![layer_source("l.tar", tar_bytes)]).unwrap();
    let n = tree.node("/etc/hosts").unwrap();
    assert!(!n.xattrs.contains_key("security.selinux"));
}
