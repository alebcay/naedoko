//! Labeling integration test for the flatten pipeline.

#![allow(clippy::unwrap_used, clippy::expect_used)]

pub mod support;

use std::collections::BTreeMap;

use naedoko_ostree::flatten;
use naedoko_selinux::{Kind, Labeler};
use support::*;

const SYNTHETIC_FILE_CONTEXTS: &str = r#"/usr/bin/app	--	system_u:object_r:app_exec_t:s0
/usr/bin(/.*)?		system_u:object_r:bin_t:s0
/usr/lib(/.*)?		system_u:object_r:lib_t:s0
/usr/lib64(/.*)?		system_u:object_r:lib_t:s0
/usr/share(/.*)?		system_u:object_r:usr_t:s0
/srv/data	-d		system_u:object_r:srv_dir_t:s0
/srv/data(/.*)?		system_u:object_r:srv_content_t:s0
/etc(/.*)?		system_u:object_r:etc_t:s0
/var/etc(/.*)?		system_u:object_r:vetc_t:s0
/var/run/k3s(/.*)?		system_u:object_r:k3s_var_run_t:s0
"#;

#[test]
fn flatten_then_label_synthetic_image() {
    let capability =
        b"\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

    let base = build_tar(&[
        dir("etc/selinux/targeted/contexts/files/", 0o755),
        reg("etc/selinux/config", b"SELINUXTYPE=targeted\n"),
        reg(
            "etc/selinux/targeted/contexts/files/file_contexts",
            SYNTHETIC_FILE_CONTEXTS.as_bytes(),
        ),
        reg(
            "etc/selinux/targeted/contexts/files/file_contexts.subs_dist",
            b"/var/etc /etc\n",
        ),
        dir("usr/bin/", 0o755),
        TestEntry {
            name: "usr/bin/app".to_string(),
            data: b"app-v1".to_vec(),
            mode: 0o755,
            uid: 0,
            gid: 0,
            entry_type: tar::EntryType::Regular,
            link_name: None,
            dev_major: None,
            dev_minor: None,
            pax: Vec::new(),
        },
        reg("usr/lib64/libapp.so", b"libapp"),
        sym("usr/bin/app-link", "app"),
        dir("srv/data/", 0o700),
        reg("srv/data/keep", b"keep"),
        reg("srv/data/stale", b"stale"),
        reg("var/etc/motd", b"motd\n"),
        dir("var/run/k3s/", 0o755),
    ]);

    let mid = build_tar(&[
        TestEntry {
            name: "usr/bin/app".to_string(),
            data: b"app-v2".to_vec(),
            mode: 0o755,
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
        },
        wht("srv/data/.wh.stale"),
        wht("srv/data/.wh.never"),
    ]);

    let top = build_tar(&[
        dir("usr/share/docs/", 0o755),
        reg("usr/share/docs/copying", b"license"),
        hard("usr/share/docs/pkg/COPYING", "usr/share/docs/copying"),
    ]);

    let (tree, stats) = flatten(vec![
        layer_source("base.tar", base),
        layer_source("mid.tar", mid),
        layer_source("top.tar", top),
    ])
    .expect("flatten");

    tree.validate().expect("validate");
    assert_eq!(
        stats.whiteouts, 2,
        "stats.whiteouts = {}, want 2",
        stats.whiteouts
    );

    let read_file = |path: &str| -> Vec<u8> {
        let n = tree
            .node(path)
            .unwrap_or_else(|| panic!("policy file {path} missing"));
        assert_eq!(
            n.kind,
            naedoko_stage::NodeKind::File,
            "policy file {path} not a file"
        );
        n.content.to_vec()
    };

    let labeler = Labeler::new(
        &read_file("/etc/selinux/targeted/contexts/files/file_contexts"),
        &[],
        &[],
        &[],
        &read_file("/etc/selinux/targeted/contexts/files/file_contexts.subs_dist"),
    )
    .expect("NewLabeler");

    let mut labels: BTreeMap<String, String> = BTreeMap::new();
    for p in tree.paths() {
        if p == "/" {
            continue;
        }
        let n = tree.node(&p).unwrap();
        let kind = match n.kind {
            naedoko_stage::NodeKind::Directory => Kind::Dir,
            naedoko_stage::NodeKind::Symlink => Kind::Lnk,
            naedoko_stage::NodeKind::File => Kind::Reg,
        };
        if let Some(ctx) = labeler.lookup(&p, kind).expect("lookup") {
            labels.insert(p.clone(), ctx);
        }
    }

    let expected: BTreeMap<&str, &str> = [
        ("/usr/bin/app", "system_u:object_r:app_exec_t:s0"),
        ("/usr/bin/app-link", "system_u:object_r:bin_t:s0"),
        ("/usr/lib64/libapp.so", "system_u:object_r:lib_t:s0"),
        ("/usr/share/docs/copying", "system_u:object_r:usr_t:s0"),
        ("/usr/share/docs/pkg/COPYING", "system_u:object_r:usr_t:s0"),
        ("/srv/data", "system_u:object_r:srv_dir_t:s0"),
        ("/srv/data/keep", "system_u:object_r:srv_content_t:s0"),
        ("/var/etc/motd", "system_u:object_r:etc_t:s0"),
        ("/etc/selinux/config", "system_u:object_r:etc_t:s0"),
        ("/var/run/k3s", "system_u:object_r:k3s_var_run_t:s0"),
    ]
    .into_iter()
    .collect();

    for (path, want) in expected {
        let got = labels
            .get(path)
            .unwrap_or_else(|| panic!("label({path}) missing"));
        assert_eq!(got, want, "label({path}) = {got:?}, want {want:?}");
    }

    assert!(
        !labels.contains_key("/srv/data/stale"),
        "/srv/data/stale labeled despite whiteout"
    );
    assert!(
        !tree.has("/srv/data/stale"),
        "/srv/data/stale survived its whiteout"
    );

    let n = tree.node("/usr/bin/app").unwrap();
    assert_eq!(n.content.as_ref(), b"app-v2", "mid-layer override content");
    assert_eq!(
        n.xattrs.get("security.capability").unwrap(),
        capability,
        "security.capability xattr lost"
    );

    let a = tree.node("/usr/share/docs/copying").unwrap();
    let b = tree.node("/usr/share/docs/pkg/COPYING").unwrap();
    assert!(
        std::sync::Arc::ptr_eq(&a.content, &b.content),
        "hardlink pair does not share content"
    );
    assert_eq!(
        labels.get("/usr/share/docs/copying"),
        labels.get("/usr/share/docs/pkg/COPYING"),
        "hardlink pair labels differ"
    );

    assert!(!tree.has("/srv/data/.wh.never"), "whiteout marker leaked");
}
