//! Oracle against reference repo.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[test]
fn synth_matches_reference_repo() {
    let tar_path = std::env::var("OSTREE_REF_TAR").unwrap_or_default();
    if tar_path.is_empty() {
        eprintln!("skip: OSTREE_REF_TAR not set");
        return;
    }
    let extraction = naedoko_oci_image::resolve_image(&tar_path).unwrap();
    let store = naedoko_ostree::load_object_store_paths(&extraction.layer_paths).unwrap();

    // dirmetas: decode, re-encode, byte-compare
    let mut dirmeta_bad = 0;
    for (id, obj) in store.iter() {
        if id.kind != naedoko_ostree::ObjectKind::DirMeta {
            continue;
        }
        let m = naedoko_ostree::parse_dir_meta(&obj.data)
            .unwrap_or_else(|e| panic!("dirmeta {}: parse: {:?}", id.hash, e));
        let got = naedoko_ostree::synth::synth_dir_meta(m.uid, m.gid, m.mode, &m.xattrs);
        if got != obj.data.as_ref() {
            eprintln!("dirmeta {}: re-encode differs", &id.hash[..12]);
            dirmeta_bad += 1;
            if dirmeta_bad > 5 {
                panic!("too many dirmeta mismatches");
            }
        }
    }

    // dirtrees
    let mut dirtree_bad = 0;
    for (id, obj) in store.iter() {
        if id.kind != naedoko_ostree::ObjectKind::DirTree {
            continue;
        }
        let entries = naedoko_ostree::parse_dir_tree(&obj.data)
            .unwrap_or_else(|e| panic!("dirtree {}: parse: {:?}", id.hash, e));
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        for e in entries {
            match e.child {
                naedoko_ostree::TreeEntryChild::Dir {
                    tree_hash,
                    meta_hash,
                } => {
                    dirs.push(naedoko_ostree::synth::SynthDirEntry {
                        name: e.name,
                        tree_checksum: tree_hash,
                        meta_checksum: meta_hash,
                    });
                }
                naedoko_ostree::TreeEntryChild::File { hash } => {
                    files.push(naedoko_ostree::synth::SynthFileEntry {
                        name: e.name,
                        checksum: hash,
                    });
                }
            }
        }
        let got = naedoko_ostree::synth::synth_dir_tree(&files, &dirs).unwrap();
        if got != obj.data.as_ref() {
            eprintln!("dirtree {}: re-encode differs", &id.hash[..12]);
            dirtree_bad += 1;
            if dirtree_bad > 5 {
                panic!("too many dirtree mismatches");
            }
        }
    }

    // xattrs links: parse, re-encode, byte-compare.
    let mut link_bad = 0;
    for (id, obj) in store.iter() {
        if id.kind != naedoko_ostree::ObjectKind::FileXattrsLink {
            continue;
        }
        let xa = naedoko_ostree::parse_xattrs_link(&obj.data)
            .unwrap_or_else(|e| panic!("xattrs-link {}: parse: {:?}", id.hash, e));
        let got = naedoko_ostree::synth::synth_xattrs_link(&xa);
        if got != obj.data.as_ref() {
            eprintln!("xattrs-link {}: re-encode differs", &id.hash[..12]);
            link_bad += 1;
            if link_bad > 5 {
                panic!("too many xattrs-link mismatches");
            }
        }
    }

    // files checksum
    let mut file_bad = 0;
    for (id, obj) in store.iter() {
        if id.kind != naedoko_ostree::ObjectKind::File {
            continue;
        }
        let xattrs = store
            .get(&naedoko_ostree::ObjectId::new(
                naedoko_ostree::ObjectKind::FileXattrsLink,
                id.hash.clone(),
            ))
            .map(|link_obj| naedoko_ostree::parse_xattrs_link(&link_obj.data).unwrap())
            .unwrap_or_default();

        let got = if obj.is_symlink {
            naedoko_ostree::synth::synth_file_checksum(
                obj.uid,
                obj.gid,
                0o120000 | 0o777,
                obj.symlink.as_deref().unwrap(),
                &xattrs,
                &[],
            )
            .unwrap()
        } else {
            let mode = 0o100000 | obj.mode;
            naedoko_ostree::synth::synth_file_checksum(
                obj.uid, obj.gid, mode, None, &xattrs, &obj.data,
            )
            .unwrap()
        };
        if got != id.hash {
            eprintln!(
                "file {}: recomputed checksum {}",
                &id.hash[..12],
                &got[..12]
            );
            file_bad += 1;
            if file_bad > 5 {
                panic!("too many file checksum mismatches");
            }
        }
    }

    // The commit is only parsed: its rpmostree metadata carries
    // arbitrary variant shapes the encoder does not model, so
    // object-level correctness is covered by the checks above.
    for (id, obj) in store.iter() {
        if id.kind != naedoko_ostree::ObjectKind::Commit {
            continue;
        }
        naedoko_ostree::parse_commit(&obj.data)
            .unwrap_or_else(|e| panic!("commit {}: parse: {:?}", id.hash, e));
    }

    if dirmeta_bad + dirtree_bad + link_bad + file_bad != 0 {
        panic!("encoders do not reproduce the reference repository");
    }
    assert!(
        store
            .iter()
            .any(|(id, _)| id.kind == naedoko_ostree::ObjectKind::DirMeta)
    );
    assert!(
        store
            .iter()
            .any(|(id, _)| id.kind == naedoko_ostree::ObjectKind::DirTree)
    );
    assert!(
        store
            .iter()
            .any(|(id, _)| id.kind == naedoko_ostree::ObjectKind::File)
    );
}
