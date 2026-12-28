//! Labeling integration test for the flatten pipeline.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::Cursor;

use naedoko_ostree::{LayerSource, flatten};
use naedoko_selinux::{Kind, Labeler};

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

struct TestEntry {
    name: String,
    data: Vec<u8>,
    mode: u32,
    uid: u64,
    gid: u64,
    entry_type: tar::EntryType,
    link_name: Option<String>,
    dev_major: Option<u32>,
    dev_minor: Option<u32>,
    pax: Vec<(String, Vec<u8>)>,
}

fn build_tar(entries: &[TestEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut builder = tar::Builder::new(&mut out);
    for e in entries {
        if !e.pax.is_empty() {
            let pax_refs: Vec<(&str, &[u8])> = e
                .pax
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_slice()))
                .collect();
            builder.append_pax_extensions(pax_refs).unwrap();
        }
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(e.entry_type);
        header.set_size(e.data.len() as u64);
        header.set_mode(e.mode);
        header.set_uid(e.uid);
        header.set_gid(e.gid);
        header.set_mtime(0);
        if let Some(link) = &e.link_name {
            header.set_link_name_literal(link.as_bytes()).unwrap();
        }
        if let Some(maj) = e.dev_major {
            header.set_device_major(maj).unwrap();
        }
        if let Some(min) = e.dev_minor {
            header.set_device_minor(min).unwrap();
        }
        if header.set_path(&e.name).is_err() {
            let slot = &mut header.as_old_mut().name;
            *slot = [0; 100];
            let bytes = e.name.as_bytes();
            let len = bytes.len().min(slot.len() - 1);
            slot[..len].copy_from_slice(&bytes[..len]);
        }
        header.set_cksum();
        builder.append(&header, e.data.as_slice()).unwrap();
    }
    builder.finish().unwrap();
    drop(builder);
    out
}

fn layer_source(name: &str, tar_bytes: Vec<u8>) -> LayerSource {
    LayerSource {
        name: name.to_string(),
        reader: Box::new(Cursor::new(tar_bytes)),
    }
}

fn reg(name: &str, data: &[u8]) -> TestEntry {
    TestEntry {
        name: name.to_string(),
        data: data.to_vec(),
        mode: 0o644,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Regular,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }
}

fn dir(name: &str, mode: u32) -> TestEntry {
    TestEntry {
        name: name.to_string(),
        data: Vec::new(),
        mode,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Directory,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }
}

fn sym(name: &str, target: &str) -> TestEntry {
    TestEntry {
        name: name.to_string(),
        data: Vec::new(),
        mode: 0o777,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Symlink,
        link_name: Some(target.to_string()),
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }
}

fn hard(name: &str, target: &str) -> TestEntry {
    TestEntry {
        name: name.to_string(),
        data: Vec::new(),
        mode: 0o644,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Link,
        link_name: Some(target.to_string()),
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }
}

fn wht(name: &str) -> TestEntry {
    TestEntry {
        name: name.to_string(),
        data: Vec::new(),
        mode: 0o644,
        uid: 0,
        gid: 0,
        entry_type: tar::EntryType::Regular,
        link_name: None,
        dev_major: None,
        dev_minor: None,
        pax: Vec::new(),
    }
}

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
