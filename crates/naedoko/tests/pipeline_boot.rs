#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::collapsible_if,
    unused_imports,
    unused_variables
)]
#![deny(missing_docs)]

//! Boot and sysroot tail tests, ported from `offline_build_test.go` boot-tail
//! cases, `composefs_input_test.go`, `composefs_emit_test.go` and
//! `manual_xattrdiff_test.go` labeling checks.

use std::collections::BTreeMap;
use std::sync::Arc;

use sha2::Digest;

use naedoko::pipeline::boot::{
    bls_options, esp_files_from_tree, grub_cfg, grubenv_bytes, pretty_name_from_os_release,
    write_aleph_json_tree, write_boot_symlinks_tree, write_bootc_storage_skeleton_tree,
    write_loader_entries_tree, write_origin, write_repo_refs,
};
use naedoko::pipeline::label::apply_sysroot_labels;
use naedoko_erofs::emit::{DirSpec, EntrySpec, FileContent, FileSpec, ImageSpec, SymlinkSpec};
use naedoko_stage::{NodeKind, Tree};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn ensure_dir(tree: &mut Tree, path: &str) {
    if tree.has(path) {
        return;
    }
    let _ = tree.add_directory(path, 0o755, 0, 0, BTreeMap::new());
}

fn make_tree_with_kernel(kver: &str, commit: &str, with_dtb: bool) -> (Tree, String) {
    let deploy_prefix = format!("/ostree/deploy/default/deploy/{commit}.0");
    let mut tree = Tree::new();
    // Support dirs that sysroot normally creates
    for d in ["deploy", "backing", "var"] {
        let p = format!("/ostree/deploy/default/{d}");
        tree.add_directory(&p, 0o755, 0, 0, BTreeMap::new())
            .unwrap();
    }
    // Deployment root
    tree.add_directory(&deploy_prefix, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    // os-release
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/os-release"),
        Arc::from(b"PRETTY_NAME=\"Fedora 42\"\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    // Modules
    tree.add_directory(
        &format!("{deploy_prefix}/usr/lib/modules/{kver}"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/modules/{kver}/vmlinuz"),
        Arc::from(b"kernel".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/modules/{kver}/initramfs.img"),
        Arc::from(b"initramfs".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    if with_dtb {
        tree.add_directory(
            &format!("{deploy_prefix}/usr/lib/modules/{kver}/dtb"),
            0o755,
            0,
            0,
            BTreeMap::new(),
        )
        .unwrap();
        tree.add_file(
            &format!("{deploy_prefix}/usr/lib/modules/{kver}/dtb/board.dtb"),
            Arc::from(b"dtb".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    }
    // Pre-create deployment etc seed
    tree.add_directory(
        &format!("{deploy_prefix}/usr/etc"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/usr/etc/hostname"),
        Arc::from(b"synthetic\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    // Sync kernel into /boot (mirrors sysroot step)
    let boot_dir = format!("/boot/ostree/default-{commit}");
    tree.add_directory(&boot_dir, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    for (src, dst) in [
        ("vmlinuz", format!("vmlinuz-{kver}")),
        ("initramfs.img", format!("initramfs-{kver}.img")),
    ] {
        let src_path = format!("{deploy_prefix}/usr/lib/modules/{kver}/{src}");
        let node = tree.node(&src_path).unwrap().clone();
        tree.add_file(
            &format!("{boot_dir}/{dst}"),
            Arc::clone(&node.content),
            0o644,
            0,
            0,
            node.xattrs.clone(),
            node.object_hash.clone(),
        )
        .unwrap();
    }
    if with_dtb {
        tree.clone_subtree(
            &format!("{deploy_prefix}/usr/lib/modules/{kver}/dtb"),
            &format!("{boot_dir}/dtb"),
        )
        .unwrap();
    }
    (tree, deploy_prefix)
}

// ---------------------------------------------------------------------------
// blsOptions
// ---------------------------------------------------------------------------

#[test]
fn bls_options_amd64_gets_console() {
    let opts = bls_options("uuid-1", "abc123", "amd64", "6.12.0-1.fc45.x86_64");
    assert!(opts.contains("root=UUID=uuid-1"));
    assert!(opts.contains("ostree=/ostree/boot.0/default/abc123/0"));
    assert!(opts.contains("console=tty0"));
    assert!(opts.contains("console=ttyS0,115200n8"));
}

#[test]
fn bls_options_kver_suffix_x86_64_gets_console() {
    let opts = bls_options("uuid-1", "abc", "arm64", "6.12.0-1.fc45.x86_64");
    assert!(opts.contains("console=ttyS0"));
}

#[test]
fn bls_options_arm64_no_console() {
    let opts = bls_options("uuid-1", "abc", "arm64", "6.12.0-1.fc45.aarch64");
    assert!(!opts.contains("console="));
    assert_eq!(
        opts,
        "root=UUID=uuid-1 rw ostree=/ostree/boot.0/default/abc/0"
    );
}

// ---------------------------------------------------------------------------
// prettyName
// ---------------------------------------------------------------------------

#[test]
fn pretty_name_extracts() {
    assert_eq!(
        pretty_name_from_os_release("PRETTY_NAME=\"Fedora Rawhide\"\nID=fedora\n"),
        "Fedora Rawhide"
    );
    assert_eq!(pretty_name_from_os_release("ID=fedora\n"), "Linux");
    assert_eq!(
        pretty_name_from_os_release("PRETTY_NAME=NoQuotes\n"),
        "NoQuotes"
    );
}

// ---------------------------------------------------------------------------
// grubenv + grub_cfg
// ---------------------------------------------------------------------------

#[test]
fn grubenv_bytes_is_1024_and_header() {
    let b = grubenv_bytes();
    assert_eq!(b.len(), 1024);
    assert!(b.starts_with(b"# GRUB Environment Block\n"));
    // padded with '#'
    assert!(b.ends_with(b"#"));
}

#[test]
fn grub_cfg_contains_required_sections() {
    let cfg = grub_cfg();
    assert!(cfg.contains("load_video"));
    assert!(cfg.contains("blscfg"));
    assert!(cfg.contains("insmod all_video"));
    assert!(cfg.contains("bootuuid.cfg"));
}

// ---------------------------------------------------------------------------
// esp_files_from_tree
// ---------------------------------------------------------------------------

#[test]
fn esp_files_filtering() {
    let commit = "a".repeat(64);
    let deploy_prefix = format!("/ostree/deploy/default/deploy/{commit}.0");
    let mut tree = Tree::new();
    tree.add_directory(&deploy_prefix, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    // Valid EFI payload: should be captured
    tree.add_directory(
        &format!("{deploy_prefix}/usr/lib/efi/vendor/EFI/BOOT"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/efi/vendor/EFI/BOOT/BOOTX64.EFI"),
        Arc::from(b"efi1".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    // Nested under vendor prefix before EFI: rel includes vendor parts, but efiIdx finds EFI, dest = EFI/BOOT/BOOTX64.EFI
    // Dotfile hidden should be skipped
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/efi/vendor/EFI/BOOT/.hidden"),
        Arc::from(b"hide".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    // No EFI segment -> skipped
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/efi/vendor/foo/bar"),
        Arc::from(b"nope".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    // Non-file type skipped (directory already)
    let files = esp_files_from_tree(&tree, &deploy_prefix);
    assert_eq!(files.len(), 1);
    assert_eq!(files.get("EFI/BOOT/BOOTX64.EFI").unwrap(), b"efi1");
    assert!(!files.contains_key("EFI/BOOT/.hidden"));
}

// ---------------------------------------------------------------------------
// write_loader_entries_tree
// ---------------------------------------------------------------------------

#[test]
fn write_loader_entries_creates_bls_and_grub() {
    let kver = "6.12.0-1.fc45.x86_64";
    let commit = "b".repeat(64);
    let (mut tree, deploy_prefix) = make_tree_with_kernel(kver, &commit, false);
    let uuid = "11111111-2222-3333-4444-555555555555";
    write_loader_entries_tree(&mut tree, &deploy_prefix, &commit, kver, uuid, "amd64").unwrap();

    // BLS entry
    let bls = tree
        .node("/boot/loader.0/entries/ostree-0.conf")
        .expect("bls missing");
    let content = std::str::from_utf8(&bls.content).unwrap();
    assert!(content.contains("title Fedora 42 (ostree:0)"));
    assert!(content.contains("version 0"));
    assert!(content.contains(&format!(
        "root=UUID={uuid} rw ostree=/ostree/boot.0/default/{commit}/0"
    )));
    assert!(content.contains("console=tty0"));
    assert!(content.contains(&format!(
        "linux /boot/ostree/default-{commit}/vmlinuz-{kver}"
    )));
    assert!(content.contains(&format!(
        "initrd /boot/ostree/default-{commit}/initramfs-{kver}.img"
    )));
    assert!(!content.contains("fdtdir"));

    // Loader symlink
    let link = tree.node("/boot/loader").unwrap();
    assert_eq!(link.kind, NodeKind::Symlink);
    assert_eq!(link.target, "loader.0");

    // Efi dir
    assert!(tree.has("/boot/efi"));
    // Grub files
    assert!(tree.has("/boot/grub2/grub.cfg"));
    let cfg = tree.node("/boot/grub2/bootuuid.cfg").unwrap();
    assert!(std::str::from_utf8(&cfg.content).unwrap().contains(uuid));
    let grub = tree.node("/boot/grub2/grubenv").unwrap();
    assert_eq!(grub.content.len(), 1024);
}

#[test]
fn write_loader_entries_with_dtb_adds_fdtdir() {
    let kver = "6.12.0-1.fc45.x86_64";
    let commit = "c".repeat(64);
    let (mut tree, deploy_prefix) = make_tree_with_kernel(kver, &commit, true);
    write_loader_entries_tree(&mut tree, &deploy_prefix, &commit, kver, "uuid", "arm64").unwrap();
    let bls = tree.node("/boot/loader.0/entries/ostree-0.conf").unwrap();
    let content = std::str::from_utf8(&bls.content).unwrap();
    assert!(content.contains(&format!("fdtdir /boot/ostree/default-{commit}/dtb")));
}

#[test]
fn write_loader_entries_missing_kernel_fails() {
    let commit = "d".repeat(64);
    let kver = "6.12.0-1.fc45.x86_64";
    let deploy_prefix = format!("/ostree/deploy/default/deploy/{commit}.0");
    let mut tree = Tree::new();
    tree.add_directory(&deploy_prefix, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/usr/lib/os-release"),
        Arc::from(b"PRETTY_NAME=\"Test\"\n".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    // Only initramfs, no kernel (do not pre-create loader entries; function creates them)
    let boot_dir = format!("/boot/ostree/default-{commit}");
    tree.add_directory(&boot_dir, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        &format!("{boot_dir}/initramfs-{kver}.img"),
        Arc::from(b"initrd".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let err = write_loader_entries_tree(
        &mut tree,
        &deploy_prefix,
        &commit,
        kver,
        "abcd-1234",
        "amd64",
    )
    .unwrap_err();
    assert!(err.to_string().contains("vmlinuz"));
}

#[test]
fn write_loader_entries_missing_os_release_fails() {
    let commit = "e".repeat(64);
    let kver = "6.12.0-1.fc45.x86_64";
    let deploy_prefix = format!("/ostree/deploy/default/deploy/{commit}.0");
    let mut tree = Tree::new();
    tree.add_directory(&deploy_prefix, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    let boot_dir = format!("/boot/ostree/default-{commit}");
    tree.add_directory(&boot_dir, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_file(
        &format!("{boot_dir}/vmlinuz-{kver}"),
        Arc::from(b"k".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    tree.add_file(
        &format!("{boot_dir}/initramfs-{kver}.img"),
        Arc::from(b"i".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let err = write_loader_entries_tree(&mut tree, &deploy_prefix, &commit, kver, "uuid", "amd64")
        .unwrap_err();
    assert!(err.to_string().contains("os-release"));
}

// ---------------------------------------------------------------------------
// write_boot_symlinks_tree
// ---------------------------------------------------------------------------

#[test]
fn write_boot_symlinks_creates() {
    let commit = "f".repeat(64);
    let mut tree = Tree::new();
    write_boot_symlinks_tree(&mut tree, &commit).unwrap();
    let dir = format!("/ostree/boot.0.1/default/{commit}");
    assert!(tree.has(&dir));
    let link = tree
        .node(&format!("{dir}/0"))
        .expect("deploy symlink missing");
    assert_eq!(link.kind, NodeKind::Symlink);
    assert_eq!(
        link.target,
        format!("../../../deploy/default/deploy/{commit}.0")
    );
    let boot0 = tree.node("/ostree/boot.0").unwrap();
    assert_eq!(boot0.target, "boot.0.1");
}

// ---------------------------------------------------------------------------
// write_repo_refs
// ---------------------------------------------------------------------------

#[test]
fn write_repo_refs_creates_default_and_container_refs() {
    let commit = "aa".repeat(32);
    let container_commit = "bb".repeat(32);
    let manifest_json = br#"{"layers":[{"digest":"sha256:deadbeef1234"}]}"#;
    let canonical = "registry.example.com/test:latest";
    let mut tree = Tree::new();
    // Need container blob/image parent dirs; add_directory handles parents, but write_repo_refs should create them
    write_repo_refs(
        &mut tree,
        &commit,
        manifest_json,
        Some(&container_commit),
        canonical,
    )
    .unwrap();
    let default_ref = tree.node("/ostree/repo/refs/heads/default").unwrap();
    assert_eq!(
        default_ref.content.as_ref(),
        format!("{commit}\n").as_bytes()
    );

    // escaped blob ref for sha256:deadbeef1234 -> check contains escaped form
    // escapeForRef: ascii alnum kept, ':' becomes _3A_, so sha256:.. => sha256_3A_deadbeef1234
    let blob_path = "/ostree/repo/refs/heads/ostree/container/blob/sha256_3A_deadbeef1234";
    let blob = tree.node(blob_path).expect("blob ref missing");
    assert_eq!(
        blob.content.as_ref(),
        format!("{container_commit}\n").as_bytes()
    );

    // The exact escape may vary, but check prefix and that file content matches
    let image_path_prefix = "/ostree/repo/refs/heads/ostree/container/image/";
    let mut found_image = false;
    for p in tree.paths() {
        if p.starts_with(image_path_prefix) {
            if let Some(n) = tree.node(&p) {
                if n.kind == NodeKind::File {
                    assert_eq!(n.content.as_ref(), format!("{commit}\n").as_bytes());
                    found_image = true;
                }
            }
        }
    }
    assert!(found_image, "image ref missing");
    // When container_commit None, blob should point at commit
    let mut tree2 = Tree::new();
    write_repo_refs(&mut tree2, &commit, manifest_json, None, canonical).unwrap();
    let blob2 = tree2.node(blob_path).unwrap();
    assert_eq!(blob2.content.as_ref(), format!("{commit}\n").as_bytes());
}

// ---------------------------------------------------------------------------
// write_origin
// ---------------------------------------------------------------------------

#[test]
fn write_origin_serializes_ref() {
    let commit = "11".repeat(32);
    let deploy_prefix = format!("/ostree/deploy/default/deploy/{commit}.0");
    let mut tree = Tree::new();
    tree.add_directory(&deploy_prefix, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    let canonical = "myreg/myimage:latest";
    write_origin(&mut tree, &deploy_prefix, canonical).unwrap();
    let origin = tree
        .node(&format!("{deploy_prefix}.origin"))
        .expect("origin missing");
    let content = std::str::from_utf8(&origin.content).unwrap();
    assert_eq!(
        content,
        format!("[origin]\ncontainer-image-reference=ostree-unverified-registry:{canonical}\n")
    );
}

// ---------------------------------------------------------------------------
// write_aleph
// ---------------------------------------------------------------------------

#[test]
fn write_aleph_json_fields() {
    let mut tree = Tree::new();
    let manifest_sha = "deadbeef".repeat(8); // 64 hex
    let canonical = "example.com/img:latest";
    let kver = "6.12.0-1.fc45.x86_64";
    let mut labels = BTreeMap::new();
    labels.insert(
        "org.opencontainers.image.version".to_string(),
        "42".to_string(),
    );
    labels.insert("foo".to_string(), "bar".to_string());
    write_aleph_json_tree(&mut tree, &manifest_sha, canonical, kver, &labels).unwrap();
    let node = tree.node("/.bootc-aleph.json").expect("aleph missing");
    let v: serde_json::Value = serde_json::from_slice(&node.content).unwrap();
    assert_eq!(v["digest"], format!("sha256:{manifest_sha}"));
    assert_eq!(v["image"], canonical);
    assert_eq!(v["target-image"], canonical);
    assert_eq!(v["kernel"], kver);
    assert_eq!(v["selinux"], "enabled");
    assert_eq!(v["version"], "42");
    assert_eq!(v["labels"]["foo"], "bar");
    assert!(v["timestamp"].is_null());
    // empty sha -> empty digest
    let mut tree2 = Tree::new();
    write_aleph_json_tree(&mut tree2, "", canonical, kver, &BTreeMap::new()).unwrap();
    let v2: serde_json::Value =
        serde_json::from_slice(&tree2.node("/.bootc-aleph.json").unwrap().content).unwrap();
    assert_eq!(v2["digest"], "");
}

// ---------------------------------------------------------------------------
// bootc storage skeleton
// ---------------------------------------------------------------------------

#[test]
fn bootc_storage_skeleton_created() {
    let mut tree = Tree::new();
    write_bootc_storage_skeleton_tree(&mut tree).unwrap();
    let base = "/ostree/bootc/storage";
    for d in [
        "libpod",
        "volumes",
        "overlay",
        "overlay-images",
        "overlay-containers",
        "overlay-layers",
        "tmp",
    ] {
        assert!(tree.has(&format!("{base}/{d}")), "missing {d}");
    }
    let marker = tree.node(&format!("{base}/.bootc_labeled")).unwrap();
    assert_eq!(marker.content.len(), 0);
}

// ---------------------------------------------------------------------------
// apply_sysroot_labels
// ---------------------------------------------------------------------------

#[test]
fn apply_sysroot_labels_sets_static_and_shard_and_metadata() {
    let commit = "aa".repeat(32);
    let mut tree = Tree::new();
    // Create skeleton paths that should be labeled
    for p in [
        "/",
        "/.bootc-aleph.json",
        "/boot",
        "/boot/efi",
        "/boot/loader",
        "/boot/loader.0",
        "/boot/loader.0/entries",
        "/boot/loader.0/entries/ostree-0.conf",
        "/boot/ostree",
        &format!("/boot/ostree/default-{commit}"),
        "/boot/grub2",
        "/boot/grub2/grub.cfg",
        "/boot/grub2/bootuuid.cfg",
        "/boot/grub2/grubenv",
        "/ostree",
        "/ostree/boot.0",
        "/ostree/boot.0.1",
        "/ostree/boot.0.1/default",
        &format!("/ostree/boot.0.1/default/{commit}"),
        "/ostree/deploy",
        "/ostree/deploy/default",
        "/ostree/deploy/default/deploy",
        "/ostree/deploy/default/backing",
        "/ostree/bootc",
        &format!("/ostree/boot.0.1/default/{commit}/0"),
        "/ostree/deploy/default/var",
        &format!("/ostree/deploy/default/deploy/{commit}.0.origin"),
        "/ostree/repo",
        "/ostree/repo/tmp",
        "/ostree/repo/extensions",
        "/ostree/repo/state",
        "/ostree/repo/refs",
        "/ostree/repo/refs/heads",
        "/ostree/repo/refs/mirrors",
        "/ostree/repo/refs/remotes",
        "/ostree/repo/objects",
        "/ostree/repo/refs/heads/default",
        "/ostree/repo/config",
        "/ostree/repo/objects/00",
        "/ostree/repo/objects/ff",
        "/ostree/bootc/storage",
        "/ostree/bootc/storage/libpod",
        "/ostree/bootc/storage/volumes",
        "/ostree/bootc/storage/overlay-containers",
        "/ostree/bootc/storage/.bootc_labeled",
        "/ostree/bootc/storage/overlay",
        "/ostree/bootc/storage/overlay-images",
        "/ostree/bootc/storage/overlay-layers",
    ] {
        let p = p.to_string();
        if p == "/" {
            continue;
        }
        if tree.has(&p) {
            continue;
        }
        let is_file = p.ends_with(".conf")
            || p.ends_with(".cfg")
            || p.ends_with(".json")
            || p.ends_with(".origin")
            || p.ends_with("grubenv")
            || p.ends_with(".file")
            || p.ends_with(".commit")
            || p.ends_with(".dirtree");
        if is_file {
            let _ = tree.add_file(
                &p,
                Arc::from(Vec::<u8>::new()),
                0o644,
                0,
                0,
                BTreeMap::new(),
                None,
            );
        } else {
            let _ = tree.add_directory(&p, 0o755, 0, 0, BTreeMap::new());
        }
    }
    // Metadata objects: .dirtree with existing xattr should be skipped
    let hash = "ab".repeat(32);
    let dirtree_path = format!("/ostree/repo/objects/{}/{}.dirtree", &hash[..2], &hash[2..]);
    let mut xa = BTreeMap::new();
    xa.insert("security.selinux".to_string(), b"existing\x00".to_vec());
    tree.add_file(&dirtree_path, Arc::from(vec![1u8]), 0o644, 0, 0, xa, None)
        .unwrap();
    let commit_path = format!("/ostree/repo/objects/{}/{}.commit", &hash[..2], &hash[2..]);
    tree.add_file(
        &commit_path,
        Arc::from(vec![2u8]),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let file_path = format!("/ostree/repo/objects/{}/{}.file", &hash[..2], &hash[2..]);
    let mut file_xa = BTreeMap::new();
    file_xa.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:bin_t:s0\x00".to_vec(),
    );
    tree.add_file(
        &file_path,
        Arc::from(vec![3u8]),
        0o644,
        0,
        0,
        file_xa.clone(),
        None,
    )
    .unwrap();

    let mut log = Vec::new();
    apply_sysroot_labels(&mut tree, &commit, true, &mut log).unwrap();
    let log_str = String::from_utf8_lossy(&log);
    // No skipped paths because we created all; log should be empty or no skipped message
    // Check labels
    let check = |path: &str, want: &str| {
        let n = tree.node(path).unwrap_or_else(|| panic!("missing {path}"));
        let got = n.xattrs.get("security.selinux").expect("xattr missing");
        assert_eq!(got, format!("{want}\x00").as_bytes(), "path {path}");
    };
    check("/", "system_u:object_r:root_t:s0");
    check("/boot", "system_u:object_r:boot_t:s0");
    check("/ostree", "system_u:object_r:usr_t:s0");
    check(
        &format!("/ostree/boot.0.1/default/{commit}/0"),
        "system_u:object_r:root_t:s0",
    );
    check("/ostree/deploy/default/var", "system_u:object_r:var_t:s0");
    check("/ostree/repo", "system_u:object_r:system_conf_t:s0");
    check(
        "/ostree/repo/objects/00",
        "system_u:object_r:system_conf_t:s0",
    );
    // Metadata object with existing xattr not overwritten
    let n = tree.node(&dirtree_path).unwrap();
    assert_eq!(n.xattrs.get("security.selinux").unwrap(), b"existing\x00");
    let n2 = tree.node(&commit_path).unwrap();
    assert_eq!(
        n2.xattrs.get("security.selinux").unwrap(),
        b"system_u:object_r:system_conf_t:s0\x00"
    );
    // File payload xattrs preserved
    let n3 = tree.node(&file_path).unwrap();
    assert_eq!(
        n3.xattrs.get("security.selinux").unwrap(),
        b"system_u:object_r:bin_t:s0\x00"
    );
    // Storage labels
    check(
        "/ostree/bootc/storage",
        "system_u:object_r:container_var_lib_t:s0",
    );
    check(
        "/ostree/bootc/storage/overlay",
        "system_u:object_r:container_ro_file_t:s0",
    );
    // Skipped counting: many shard dirs missing, so log should contain skipped count
    assert!(log_str.contains("skipped"));
}

#[test]
fn apply_sysroot_labels_skipped_logged_when_verbose() {
    let commit = "bb".repeat(32);
    let mut tree = Tree::new();
    // Only create "/" and a couple others, leave many missing
    tree.add_directory("/", 0o755, 0, 0, BTreeMap::new()).ok();
    // Also need to handle that "/" already exists via Tree::new? It creates root automatically.
    // We'll not add most paths to force skipped
    let mut log = Vec::new();
    apply_sysroot_labels(&mut tree, &commit, true, &mut log).unwrap();
    let log_str = String::from_utf8_lossy(&log);
    assert!(
        log_str.contains("sysroot labels:"),
        "should log skipped count when verbose"
    );
    assert!(log_str.contains("skipped"));
}

#[test]
fn apply_sysroot_labels_skipped_suppressed_when_not_verbose() {
    let commit = "bb".repeat(32);
    let mut tree = Tree::new();
    tree.add_directory("/", 0o755, 0, 0, BTreeMap::new()).ok();
    let mut log = Vec::new();
    apply_sysroot_labels(&mut tree, &commit, false, &mut log).unwrap();
    assert!(
        log.is_empty(),
        "should not log skipped count when not verbose, got: {}",
        String::from_utf8_lossy(&log)
    );
}

// ---------------------------------------------------------------------------
// composefs emission
// ---------------------------------------------------------------------------

#[test]
fn composefs_emits_mirrors_deployment_and_whiteouts() {
    use naedoko::pipeline::boot::emit_composefs_image;
    let commit = "cc".repeat(32);
    let deploy_prefix = format!("/ostree/deploy/default/deploy/{commit}.0");
    let mut tree = Tree::new();
    // Create deployment directories
    tree.add_directory(&deploy_prefix, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    // Regular file with object hash and selinux
    let mut xa = BTreeMap::new();
    xa.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:bin_t:s0\x00".to_vec(),
    );
    let content = b"hello-world".to_vec();
    let hash = hex::encode(sha2::Sha256::digest(&content));
    ensure_dir(&mut tree, &format!("{deploy_prefix}/usr"));
    ensure_dir(&mut tree, &format!("{deploy_prefix}/usr/bin"));
    tree.add_file(
        &format!("{deploy_prefix}/usr/bin/app"),
        Arc::from(content.clone()),
        0o755,
        0,
        0,
        xa.clone(),
        Some(hash.clone()),
    )
    .unwrap();
    // Symlink
    tree.add_symlink(
        &format!("{deploy_prefix}/usr/bin/link"),
        "/usr/bin/app",
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    // Need repository object for redirect verification
    let repo_obj = format!("/ostree/repo/objects/{}/{}.file", &hash[..2], &hash[2..]);
    tree.add_file(
        &repo_obj,
        Arc::from(content.clone()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        Some(hash.clone()),
    )
    .unwrap();
    // Need repo config/metadata to have some xattrs? Not needed for emit but check tree contains deployment
    let mut log = Vec::new();
    emit_composefs_image(&mut tree, &deploy_prefix, true, &mut log).unwrap();
    let log_str = String::from_utf8_lossy(&log);
    assert!(log_str.contains("composefs deployment image emitted"));
    // Check .ostree.cfs exists
    let cfs = tree
        .node(&format!("{deploy_prefix}/.ostree.cfs"))
        .expect(".ostree.cfs missing");
    assert_eq!(cfs.mode & 0o777, 0o644);
    assert_eq!(
        cfs.xattrs.get("security.selinux").unwrap(),
        b"system_u:object_r:system_conf_t:s0\x00"
    );
    // Parse emitted image and check whiteouts
    let img = cfs.content.as_ref();
    assert!(!img.is_empty());
    naedoko_erofs::verify::validate(img).expect("emitted image failed validate");
    let parsed = naedoko_erofs::verify::parse(img).expect("parse failed");
    let whiteouts = parsed
        .keys()
        .filter(|k| k.len() == 3 && k.starts_with('/'))
        .count();
    assert_eq!(whiteouts, 256, "whiteouts count via verify::parse");
    // Ensure tree still has deployment file (not overwritten)
    assert!(tree.has(&format!("{deploy_prefix}/usr/bin/app")));
}

#[test]
fn composefs_emits_refuses_nesting() {
    let commit = "dd".repeat(32);
    let deploy_prefix = format!("/ostree/deploy/default/deploy/{commit}.0");
    let mut tree = Tree::new();
    tree.add_directory(&deploy_prefix, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    // Pre-existing .ostree.cfs should cause error
    tree.add_file(
        &format!("{deploy_prefix}/.ostree.cfs"),
        Arc::from(b"old".as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let mut log = Vec::new();
    let err =
        naedoko::pipeline::boot::emit_composefs_image(&mut tree, &deploy_prefix, false, &mut log)
            .unwrap_err();
    assert!(err.to_string().contains(".ostree.cfs"));
}

#[test]
fn composefs_input_tree_shape_matches_classic_checkout() {
    // Build a simple deployment tree manually and emit, then read back via erofs reader and compare node by node
    let commit = "ee".repeat(32);
    let deploy_prefix = format!("/ostree/deploy/default/deploy/{commit}.0");
    let mut tree = Tree::new();
    tree.add_directory(&deploy_prefix, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    // Directory structure with xattrs, symlink, file
    let host_content = b"host\n";
    let host_hash = hex::encode(sha2::Sha256::digest(host_content));
    tree.add_directory(
        &format!("{deploy_prefix}/etc"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_file(
        &format!("{deploy_prefix}/etc/hostname"),
        Arc::from(host_content.as_slice()),
        0o644,
        0,
        0,
        BTreeMap::new(),
        Some(host_hash.clone()),
    )
    .unwrap();
    let repo_path = format!(
        "/ostree/repo/objects/{}/{}.file",
        &host_hash[..2],
        &host_hash[2..]
    );
    if !tree.has(&repo_path) {
        tree.add_file(
            &repo_path,
            Arc::from(host_content.as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            Some(host_hash.clone()),
        )
        .unwrap();
    }
    tree.add_directory(
        &format!("{deploy_prefix}/usr"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_symlink(
        &format!("{deploy_prefix}/usr/link"),
        "etc/hostname",
        0,
        0,
        BTreeMap::new(),
        None,
    )
    .unwrap();
    let mut log = Vec::new();
    naedoko::pipeline::boot::emit_composefs_image(&mut tree, &deploy_prefix, false, &mut log)
        .unwrap();
    let cfs = tree.node(&format!("{deploy_prefix}/.ostree.cfs")).unwrap();
    // Use erofs reader to walk and collect entries, ensure they mirror deployment (excluding .ostree.cfs)
    let image = cfs.content.as_ref();
    // Validate image is well-formed
    naedoko_erofs::verify::validate(image).unwrap();
    // Count whiteouts: image should carry 256
    // We check via reader walk that lists entries including whiteouts
    let read_tree = naedoko_erofs::reader::walk(image, "/", &mut |p: &str| {
        let obj_path = format!("/ostree/repo/objects{p}");
        if let Some(n) = tree.node(&obj_path) {
            Ok(n.content.to_vec())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                p.to_string(),
            ))
        }
    })
    .expect("walk");
    // Whiteouts are not in the deployment tree (they are overlayfs artifacts); count them via verify::parse
    let parsed = naedoko_erofs::verify::parse(image).expect("parse");
    let whiteouts = parsed
        .keys()
        .filter(|k| k.len() == 3 && k.starts_with('/'))
        .count();
    assert_eq!(whiteouts, 256);
    assert!(read_tree.entries.contains_key("/etc/hostname"));
    assert!(read_tree.entries.contains_key("/usr/link"));
    assert!(!read_tree.entries.contains_key("/.ostree.cfs"));
}

// ---------------------------------------------------------------------------
// Manual xattrdiff style labeling with selinux policy
// ---------------------------------------------------------------------------

#[test]
fn label_application_over_labeled_tree_preserves_deployment_contexts() {
    // Simulate a deployment tree labeled via file_contexts (repoless path uses labeling)
    // Then after applying sysroot labels, deployment file contexts preserved, sysroot skeleton gets static labels
    let commit = "ff".repeat(32);
    let mut tree = Tree::new();
    // Fake policy file (minimal)
    let fc = b"/usr/bin/app system_u:object_r:bin_t:s0\n/etc/hostname system_u:object_r:etc_t:s0\n";
    // Build deployment with policy
    let deploy_prefix = format!("/ostree/deploy/default/deploy/{commit}.0");
    tree.add_directory(&deploy_prefix, 0o755, 0, 0, BTreeMap::new())
        .unwrap();
    tree.add_directory(
        &format!("{deploy_prefix}/usr"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    tree.add_directory(
        &format!("{deploy_prefix}/usr/bin"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    let mut bin_xa = BTreeMap::new();
    bin_xa.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:bin_t:s0\x00".to_vec(),
    );
    tree.add_file(
        &format!("{deploy_prefix}/usr/bin/app"),
        Arc::from(b"bin".as_slice()),
        0o755,
        0,
        0,
        bin_xa.clone(),
        None,
    )
    .unwrap();
    tree.add_directory(
        &format!("{deploy_prefix}/etc"),
        0o755,
        0,
        0,
        BTreeMap::new(),
    )
    .unwrap();
    let mut etc_xa = BTreeMap::new();
    etc_xa.insert(
        "security.selinux".to_string(),
        b"system_u:object_r:etc_t:s0\x00".to_vec(),
    );
    tree.add_file(
        &format!("{deploy_prefix}/etc/hostname"),
        Arc::from(b"host\n".as_slice()),
        0o644,
        0,
        0,
        etc_xa.clone(),
        None,
    )
    .unwrap();
    // Add sysroot skeleton paths that should be relabeled
    for p in ["/boot", "/ostree", "/ostree/boot.0", "/ostree/repo"] {
        if !tree.has(p) {
            tree.add_directory(p, 0o755, 0, 0, BTreeMap::new()).unwrap();
        }
    }
    // Apply sysroot labels
    let mut log = Vec::new();
    apply_sysroot_labels(&mut tree, &commit, true, &mut log).unwrap();
    // Deployment contexts preserved
    let bin_node = tree.node(&format!("{deploy_prefix}/usr/bin/app")).unwrap();
    assert_eq!(
        bin_node.xattrs.get("security.selinux").unwrap(),
        b"system_u:object_r:bin_t:s0\x00"
    );
    let etc_node = tree.node(&format!("{deploy_prefix}/etc/hostname")).unwrap();
    assert_eq!(
        etc_node.xattrs.get("security.selinux").unwrap(),
        b"system_u:object_r:etc_t:s0\x00"
    );
    // Sysroot labels applied
    let boot_node = tree.node("/boot").unwrap();
    assert_eq!(
        boot_node.xattrs.get("security.selinux").unwrap(),
        b"system_u:object_r:boot_t:s0\x00"
    );
    let ostree_node = tree.node("/ostree").unwrap();
    assert_eq!(
        ostree_node.xattrs.get("security.selinux").unwrap(),
        b"system_u:object_r:usr_t:s0\x00"
    );
}
