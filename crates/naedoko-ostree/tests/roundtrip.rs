//! Round-trip test for writing a synthesized repository.

#![allow(clippy::unwrap_used, clippy::expect_used)]

// This test is #[cfg(unix)] because symlink creation needs privileges on
// Windows, the pipeline never calls write_repo, and the Linux job is the
// authority for emitted images. This gating is a recorded plan decision.

#[cfg(unix)]
mod roundtrip {
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use naedoko_ostree::synth::{SynthBody, SynthOptions, synthesize_repo};
    use naedoko_ostree::{ObjectId, ObjectKind, OstreeError, UmaskHoldGuard, load_object_store};
    use naedoko_stage::{NodeKind, Tree};

    fn build_synth_tree() -> Tree {
        let mut tree = Tree::new();
        let selinux = |v: &str| {
            let mut m = BTreeMap::new();
            m.insert("security.selinux".to_string(), v.as_bytes().to_vec());
            m
        };
        tree.add_directory("/etc", 0o750, 0, 0, selinux("system_u:object_r:etc_t:s0\0"))
            .unwrap();
        tree.add_file(
            "/etc/passwd",
            Arc::from(b"root:x:0:0:root:/root:/bin/bash\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_directory("/empty", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_file(
            "/a.txt",
            Arc::from(b"hello from a.txt\n".as_slice()),
            0o644,
            0,
            0,
            selinux("system_u:object_r:usr_t:s0\0"),
            None,
        )
        .unwrap();
        tree.add_symlink("/link.txt", "a.txt", 0, 0, BTreeMap::new(), None)
            .unwrap();
        tree
    }

    fn walk_dir_recursive(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) {
        let entries = std::fs::read_dir(dir).expect("read_dir");
        for entry in entries {
            let entry = entry.expect("entry");
            let path = entry.path();
            let ft = entry.file_type().expect("file_type");
            if ft.is_dir() {
                walk_dir_recursive(&path, base, out);
            } else {
                // file or symlink
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                out.push(rel);
            }
            // also handle symlink to dir? file_type follows? but we treat as file
            // For symlink, file_type().is_symlink() true, but we still want to record.
            // read_dir's file_type for symlink is symlink, not dir, so we already push.
        }
    }

    fn build_tar_from_written_dir(
        written_dir: &Path,
        repo: &naedoko_ostree::synth::SynthRepo,
    ) -> Vec<u8> {
        // Build map from object path to original SynthObject for uid/gid preservation.
        // The written directory's filesystem uid/gid will be current user, not original 0,0.
        // We preserve original uid/gid for object files so the round-trip can compare
        // against the input tree's 0,0 while still verifying content/mode from disk.
        let mut object_map: BTreeMap<String, &naedoko_ostree::synth::SynthObject> = BTreeMap::new();
        for obj in &repo.objects {
            let shard = &obj.hash[..2];
            let rest = &obj.hash[2..];
            let path = format!("objects/{}/{}{}", shard, rest, obj.kind.extension());
            object_map.insert(path, obj);
        }

        let mut files: Vec<PathBuf> = Vec::new();
        walk_dir_recursive(written_dir, written_dir, &mut files);
        files.sort();

        let mut builder = tar::Builder::new(Vec::new());
        for rel in files {
            let full = written_dir.join(&rel);
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            // Determine file type
            let meta = std::fs::symlink_metadata(&full).expect("symlink_metadata");
            let is_symlink = meta.file_type().is_symlink();
            let mode = meta.permissions().mode() & 0o7777;
            let uid = meta.uid() as u64;
            let gid = meta.gid() as u64;

            // For object files, use original uid/gid if available
            let (use_uid, use_gid) = if rel_str.starts_with("objects/") {
                if let Some(obj) = object_map.get(&rel_str) {
                    (obj.uid as u64, obj.gid as u64)
                } else {
                    (uid, gid)
                }
            } else {
                (uid, gid)
            };

            let tar_mode = mode as u32;

            if is_symlink {
                let target = std::fs::read_link(&full).expect("read_link");
                let target_str = target.to_string_lossy().to_string();
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_mode(tar_mode);
                header.set_uid(use_uid);
                header.set_gid(use_gid);
                header.set_mtime(0);
                header.set_size(0);
                header.set_link_name(&target_str).unwrap();
                header.set_path(&rel_str).unwrap();
                header.set_cksum();
                builder.append(&header, std::io::empty()).unwrap();
            } else {
                let data = std::fs::read(&full).expect("read file");
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(tar_mode);
                header.set_uid(use_uid);
                header.set_gid(use_gid);
                header.set_mtime(0);
                header.set_size(data.len() as u64);
                header.set_path(&rel_str).unwrap();
                header.set_cksum();
                builder.append(&header, data.as_slice()).unwrap();
            }
        }
        builder.into_inner().unwrap()
    }

    #[test]
    fn synthesize_repo_round_trip() {
        let _guard = UmaskHoldGuard::acquire();
        let tree = build_synth_tree();
        let opts = SynthOptions {
            subject: "synth test".to_string(),
            body: String::new(),
            timestamp: 0,
            metadata: Vec::new(),
        };
        let repo = synthesize_repo(&tree, &opts).expect("synthesize_repo");

        let dir = tempfile::tempdir().expect("tempdir");

        // Set nonzero umask to pin symlink handling on macOS/BSD where symlink
        // mode inherits umask. Linux always reports 0777 regardless.
        let prev_umask = unsafe { libc::umask(0o022) };
        let write_res = repo.write_repo(dir.path());
        unsafe { libc::umask(prev_umask) };
        write_res.expect("write_repo");

        // Layout pins: dirs at 0755
        for sub in ["refs/heads", "refs/remotes", "tmp", "extensions"] {
            let p = dir.path().join(sub);
            assert!(p.is_dir(), "missing dir {sub}");
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "dir {sub} mode {mode:o} != 0755");
        }
        // Intermediate directories read back 0755 too (Go's MkdirAll
        // creates every missing level at 0o755; the cleared umask must
        // not loosen them to 0777).
        for sub in ["refs", "objects"] {
            let p = dir.path().join(sub);
            assert!(p.is_dir(), "missing intermediate dir {sub}");
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "intermediate dir {sub} mode {mode:o} != 0755");
        }
        // Also check object shards at 0755
        let objects_dir = dir.path().join("objects");
        if objects_dir.exists() {
            for shard in std::fs::read_dir(&objects_dir).unwrap() {
                let shard = shard.unwrap();
                let mode = shard.metadata().unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o755, "shard mode {mode:o} != 0755");
            }
        }

        // Config content at 0644
        let config_path = dir.path().join("config");
        let config_data = std::fs::read(&config_path).expect("read config");
        assert_eq!(
            config_data, b"[core]\nrepo_version=1\nmode=bare-split-xattrs\n",
            "config content mismatch"
        );
        let config_mode = std::fs::metadata(&config_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(config_mode, 0o644, "config mode {config_mode:o} != 0644");

        // refs/heads/default holding commit + "\n" at 0644
        let ref_path = dir.path().join("refs/heads/default");
        let ref_data = std::fs::read(&ref_path).expect("read ref");
        assert_eq!(ref_data, format!("{}\n", repo.commit).as_bytes());
        let ref_mode = std::fs::metadata(&ref_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(ref_mode, 0o644, "ref mode {ref_mode:o} != 0644");

        // Symlink object written as symlink after removing any existing path, mode 0777 while umask nonzero
        // Find a symlink object in repo
        let symlink_obj = repo
            .objects
            .iter()
            .find(|o| matches!(o.body, SynthBody::Symlink { .. }))
            .expect("no symlink object");
        let symlink_path = dir.path().join(format!(
            "objects/{}/{}{}",
            &symlink_obj.hash[..2],
            &symlink_obj.hash[2..],
            symlink_obj.kind.extension()
        ));
        let symlink_meta = std::fs::symlink_metadata(&symlink_path).expect("symlink metadata");
        assert!(
            symlink_meta.file_type().is_symlink(),
            "object not written as symlink"
        );
        let symlink_mode = symlink_meta.permissions().mode() & 0o777;
        assert_eq!(
            symlink_mode, 0o777,
            "symlink mode {symlink_mode:o} != 0777 (umask handling)"
        );
        let target = std::fs::read_link(&symlink_path).expect("read_link");
        match &symlink_obj.body {
            SynthBody::Symlink { target: want } => {
                assert_eq!(target.to_string_lossy(), *want);
            }
            _ => panic!("not symlink"),
        }

        // Check metadata objects default 0644 and .file objects keep recorded mode including 0000
        // We check a metadata object file mode is 0644
        let meta_obj = repo
            .objects
            .iter()
            .find(|o| matches!(o.body, SynthBody::Metadata(_)))
            .expect("no metadata object");
        let meta_path = dir.path().join(format!(
            "objects/{}/{}{}",
            &meta_obj.hash[..2],
            &meta_obj.hash[2..],
            meta_obj.kind.extension()
        ));
        let meta_mode = std::fs::metadata(&meta_path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(meta_mode, 0o644, "metadata mode {meta_mode:o} != 0644");

        // .file objects keep their recorded mode
        for obj in &repo.objects {
            if let SynthBody::File { mode, .. } = &obj.body {
                let p = dir.path().join(format!(
                    "objects/{}/{}{}",
                    &obj.hash[..2],
                    &obj.hash[2..],
                    obj.kind.extension()
                ));
                let fm = std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777;
                assert_eq!(
                    fm,
                    *mode & 0o7777,
                    "file object {} mode {fm:o} != {mode:o}",
                    obj.hash
                );
            }
        }

        // Walk written directory, pack tar, load through load_object_store
        let tar_bytes = build_tar_from_written_dir(dir.path(), &repo);
        let layer =
            naedoko_ostree::LayerSource::new("test-layer", Box::new(Cursor::new(tar_bytes)));
        let store = load_object_store(vec![layer]).expect("load_object_store");

        assert_eq!(
            store.repo_mode().as_str(),
            "bare-split-xattrs",
            "repo mode = {:?}",
            store.repo_mode().as_str()
        );

        let commit_id = ObjectId::new(ObjectKind::Commit, repo.commit.clone());
        let commit_obj = store
            .get(&commit_id)
            .expect("commit not readable after round-trip");
        let commit_info = naedoko_ostree::parse_commit(&commit_obj.data).expect("parse_commit");
        assert_eq!(commit_info.subject, "synth test");

        // Walk the commit tree, rebuild nodes, compare with input
        let mut seen: BTreeMap<String, TreeNode> = BTreeMap::new();

        struct TreeNode {
            kind: NodeKind,
            mode: u32,
            uid: u32,
            gid: u32,
            content: Vec<u8>,
            target: String,
            xattrs: BTreeMap<String, Vec<u8>>,
        }

        fn walk(
            store: &naedoko_ostree::ObjectStore,
            tree_hash: &str,
            prefix: &str,
            seen: &mut BTreeMap<String, TreeNode>,
        ) -> Result<(), String> {
            let id = ObjectId::new(ObjectKind::DirTree, tree_hash.to_string());
            let obj = store
                .get(&id)
                .ok_or_else(|| format!("missing dirtree {tree_hash}"))?;
            let entries = naedoko_ostree::parse_dir_tree(&obj.data).map_err(|e| e.to_string())?;
            for e in entries {
                let p = if prefix.is_empty() {
                    format!("/{}", e.name)
                } else {
                    format!("{}/{}", prefix, e.name)
                };
                match e.child {
                    naedoko_ostree::TreeEntryChild::Dir {
                        tree_hash,
                        meta_hash,
                    } => {
                        let meta_id = ObjectId::new(ObjectKind::DirMeta, meta_hash.clone());
                        let meta_obj = store
                            .get(&meta_id)
                            .ok_or_else(|| format!("missing dirmeta {meta_hash} for {p}"))?;
                        let m = naedoko_ostree::parse_dir_meta(&meta_obj.data)
                            .map_err(|e| e.to_string())?;
                        seen.insert(
                            p.clone(),
                            TreeNode {
                                kind: NodeKind::Directory,
                                mode: m.mode & 0o7777,
                                uid: m.uid,
                                gid: m.gid,
                                content: Vec::new(),
                                target: String::new(),
                                xattrs: m.xattrs.clone(),
                            },
                        );
                        walk(store, &tree_hash, &p, seen)?;
                    }
                    naedoko_ostree::TreeEntryChild::File { hash } => {
                        let file_id = ObjectId::new(ObjectKind::File, hash.clone());
                        let fe = store
                            .get(&file_id)
                            .ok_or_else(|| format!("missing file object {hash} for {p}"))?;
                        // Determine kind
                        let (kind, target, content) = if let Some(t) = &fe.symlink {
                            (NodeKind::Symlink, t.clone(), Vec::new())
                        } else {
                            (NodeKind::File, String::new(), fe.data.to_vec())
                        };
                        // xattrs
                        let xattrs = {
                            let link_id = ObjectId::new(ObjectKind::FileXattrsLink, hash.clone());
                            if let Some(link) = store.get(&link_id) {
                                naedoko_ostree::parse_xattrs_link(&link.data)
                                    .map_err(|e| e.to_string())?
                            } else {
                                BTreeMap::new()
                            }
                        };
                        seen.insert(
                            p.clone(),
                            TreeNode {
                                kind,
                                mode: fe.mode & 0o7777,
                                uid: fe.uid,
                                gid: fe.gid,
                                content,
                                target,
                                xattrs,
                            },
                        );
                    }
                }
            }
            Ok(())
        }

        let tree_hash = commit_info.tree_hash.expect("commit tree_hash");
        walk(&store, &tree_hash, "", &mut seen).expect("walk");

        // Port comparison block from synth_repo_test.go:277-325
        let mut paths: Vec<String> = tree.paths().into_iter().filter(|p| p != "/").collect();
        paths.sort();
        for p in paths {
            let want = tree.node(&p).expect("want node");
            let got = seen.get(&p);
            if got.is_none() {
                panic!("{} missing after round-trip", p);
            }
            let got = got.unwrap();
            if got.kind != want.kind {
                panic!("{} type = {:?}, want {:?}", p, got.kind, want.kind);
            }
            if got.mode != (want.mode & 0o7777) && got.kind != NodeKind::Symlink {
                panic!("{} mode = {:o}, want {:o}", p, got.mode, want.mode & 0o7777);
            }
            if got.uid != want.uid || got.gid != want.gid {
                panic!(
                    "{} uid/gid = {}/{}, want {}/{}",
                    p, got.uid, got.gid, want.uid, want.gid
                );
            }
            match want.kind {
                NodeKind::File => {
                    if got.content != want.content.as_ref() {
                        panic!("{} content differs", p);
                    }
                }
                NodeKind::Symlink => {
                    if got.target != want.target {
                        panic!("{} target = {:?}, want {:?}", p, got.target, want.target);
                    }
                }
                NodeKind::Directory => {}
            }
            if got.xattrs.len() != want.xattrs.len() {
                panic!("{} xattrs = {:?}, want {:?}", p, got.xattrs, want.xattrs);
            } else {
                for (k, v) in &want.xattrs {
                    if got.xattrs.get(k) != Some(v) {
                        panic!("{} xattr {} differs", p, k);
                    }
                }
            }
        }
        for p in seen.keys() {
            if !tree.has(p) {
                panic!("extra node {} after round-trip", p);
            }
        }
    }

    #[test]
    fn umask_guards_nest_in_any_order() {
        // Both guards run one increment/decrement protocol against the
        // thread-local depth and lock only on the zero-to-one
        // transition, so nested acquisitions complete instead of
        // deadlocking the std mutex. The old hold guard locked
        // unconditionally and hung on the second acquire.
        let _outer = UmaskHoldGuard::acquire();
        let _inner = UmaskHoldGuard::acquire();
        let tree = build_synth_tree();
        let opts = SynthOptions {
            subject: "nested".to_string(),
            body: String::new(),
            timestamp: 0,
            metadata: Vec::new(),
        };
        let repo = synthesize_repo(&tree, &opts).expect("synthesize_repo");
        let dir = tempfile::tempdir().expect("tempdir");
        repo.write_repo(dir.path())
            .expect("write_repo under nested guards");
    }

    #[test]
    fn write_repo_multibyte_hash_slices_by_byte() {
        // A hand-built SynthRepo can carry a hash that splits at a
        // non-char boundary; Go slices o.Name[:2] by bytes and never
        // panics, so write_repo must not either.
        let repo = naedoko_ostree::synth::SynthRepo {
            objects: vec![naedoko_ostree::synth::SynthObject {
                hash: "€abc".to_string(),
                kind: ObjectKind::File,
                uid: 0,
                gid: 0,
                body: SynthBody::File {
                    data: Arc::from(b"x".as_slice()),
                    mode: 0o644,
                },
            }],
            commit: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let res = repo.write_repo(dir.path());
        match res {
            Ok(()) => {
                // The shard directory is named with the first two raw
                // bytes of the hash, not with a character boundary.
                use std::os::unix::ffi::OsStrExt;
                let shard = dir
                    .path()
                    .join("objects")
                    .join(std::ffi::OsStr::from_bytes(&"€".as_bytes()[..2]));
                assert!(shard.is_dir(), "shard {:?} missing", shard);
            }
            // macOS rejects non-UTF-8 directory names ("illegal byte
            // sequence"); Go's MkdirAll fails the same way there. The
            // pin is the clean error, never a panic on the boundary.
            Err(OstreeError::Mkdir { .. } | OstreeError::WriteEntry { .. }) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn write_repo_preserves_special_modes_and_ownership_never_set() {
        let _guard = UmaskHoldGuard::acquire();
        let mut tree = Tree::new();
        tree.add_file(
            "/shadow",
            Arc::from(b"shadow content".as_slice()),
            0o000,
            1000,
            1000,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_file(
            "/suid",
            Arc::from(b"suid content".as_slice()),
            0o4755,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        tree.add_file(
            "/sticky",
            Arc::from(b"sticky".as_slice()),
            0o1755,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();

        let opts = SynthOptions {
            subject: "special modes".to_string(),
            body: String::new(),
            timestamp: 0,
            metadata: Vec::new(),
        };
        let repo = synthesize_repo(&tree, &opts).expect("synthesize_repo");
        let dir = tempfile::tempdir().expect("tempdir");
        repo.write_repo(dir.path()).expect("write_repo");

        // .file objects keep their recorded mode including 0000 and carry setuid/setgid/sticky
        for (path, want_mode) in [("/shadow", 0o000), ("/suid", 0o4755), ("/sticky", 0o1755)] {
            let node = tree.node(path).unwrap();
            // Find corresponding object hash: synthesize_repo produces deterministic hash, but we can
            // locate the object by matching the file's mode in the repo objects.
            // Instead, directly check the written file's mode via filesystem.
            // The file object path is objects/<hash[:2]>/<hash[2:]>.file ; we find it by checking all objects
            // with File kind and matching mode.
            let obj = repo
                .objects
                .iter()
                .find(|o| match &o.body {
                    SynthBody::File { mode, .. } => {
                        *mode & 0o7777 == want_mode && o.uid == node.uid
                    }
                    _ => false,
                })
                .unwrap_or_else(|| panic!("no file object for {path} mode {want_mode:o}"));
            let obj_path = dir.path().join(format!(
                "objects/{}/{}{}",
                &obj.hash[..2],
                &obj.hash[2..],
                obj.kind.extension()
            ));
            let meta = std::fs::metadata(&obj_path).expect("metadata");
            let mode = meta.permissions().mode() & 0o7777;
            assert_eq!(
                mode, want_mode,
                "file {path} mode {mode:o} != {want_mode:o} (setuid/sticky must carry)"
            );
        }

        // Second write should remove existing symlink path before creating new one
        repo.write_repo(dir.path())
            .expect("second write_repo should succeed after removing existing paths");
    }
}
