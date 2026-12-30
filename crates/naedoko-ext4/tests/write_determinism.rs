//! The writer is deterministic: identical inputs produce identical bytes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod harness;

use harness::writer_input::{Entry, writable_tree};
use naedoko_block::BlockDevice;
use naedoko_ext4::Inode;
use naedoko_ext4::write::{DirSpec, FileContent, FileSpec, FormatParams, SymlinkSpec};
use naedoko_testutil::InMemory;

const SCENARIOS: [&str; 12] = [
    "smoke",
    "dirs",
    "symlinks",
    "many-files",
    "xattrs",
    "hardlinks",
    "sparse",
    "bs-1k",
    "bs-2k",
    "inode-256",
    "no-64bit",
    "no-metacsum",
];

// The smoke scenario's writer-built image digest, first pinned when
// phase 3b closed; re-pin it only when the writer's bytes change for a
// recorded reason.
const SMOKE_WRITER_SHA256: &str =
    "8ad90107b539e3207201be7f0ce40acb74264a0fa8b28ff37bb9eaae00ddb207";

fn writer_params(
    manifest: &harness::Manifest,
    writable: &harness::writer_input::WritableTree,
) -> FormatParams {
    let ext64bit = !manifest.fs.features_off.iter().any(|f| f.name == "64bit");
    let metadata_csum = !manifest
        .fs
        .features_off
        .iter()
        .any(|f| f.name == "metadata_csum");
    let has_journal = manifest.fs.features.iter().any(|f| f.name == "has_journal")
        && !manifest
            .fs
            .features_off
            .iter()
            .any(|f| f.name == "has_journal");
    let inodes = (writable.entries.len() as u32).checked_add(64).unwrap();
    FormatParams {
        uuid: manifest.fs.uuid,
        blocks: manifest.fs.blocks,
        block_size: manifest.fs.block_size,
        inode_size: manifest.fs.inode_size,
        inodes: Some(inodes),
        volume_name: String::new(),
        ext64bit,
        metadata_csum,
        has_journal,
    }
}

fn build_image(name: &str) -> InMemory {
    let manifest = harness::load_manifest(name);
    let writable = writable_tree(&manifest, name);
    let params = writer_params(&manifest, &writable);
    build_image_with_params(&params, &writable)
}

fn build_image_with_params(
    params: &FormatParams,
    writable: &harness::writer_input::WritableTree,
) -> InMemory {
    let total = params
        .blocks
        .checked_mul(u64::from(params.block_size))
        .unwrap();
    let mut dev = InMemory::new(total).unwrap();
    let root = DirSpec {
        mode: writable.root.mode,
        uid: writable.root.uid,
        gid: writable.root.gid,
        xattrs: writable.root.xattrs.clone(),
    };
    let mut writer = naedoko_ext4::write::Writer::format(&mut dev, params, root).unwrap();

    let mut sorted: Vec<&(String, Entry)> = writable.entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));

    let mut path_to_inode: std::collections::BTreeMap<String, Inode> =
        std::collections::BTreeMap::new();
    path_to_inode.insert("/".to_string(), Inode(2));

    for (path, entry) in &sorted {
        if let Entry::Dir(spec) = entry {
            let ino = writer
                .mkdir(
                    path,
                    DirSpec {
                        mode: spec.mode,
                        uid: spec.uid,
                        gid: spec.gid,
                        xattrs: spec.xattrs.clone(),
                    },
                )
                .unwrap();
            path_to_inode.insert((*path).clone(), ino);
        }
    }

    for (path, entry) in &sorted {
        match entry {
            Entry::Dir(_) => {}
            Entry::File(spec) => {
                let ino = writer
                    .write_file(
                        path,
                        FileSpec {
                            mode: spec.mode,
                            uid: spec.uid,
                            gid: spec.gid,
                            xattrs: spec.xattrs.clone(),
                            content: FileContent {
                                size: spec.content.size,
                                runs: spec.content.runs.clone(),
                            },
                        },
                    )
                    .unwrap();
                path_to_inode.insert((*path).clone(), ino);
            }
            Entry::Symlink(spec) => {
                let ino = writer
                    .symlink(
                        path,
                        SymlinkSpec {
                            mode: spec.mode,
                            uid: spec.uid,
                            gid: spec.gid,
                            xattrs: spec.xattrs.clone(),
                            target: spec.target.clone(),
                        },
                    )
                    .unwrap();
                path_to_inode.insert((*path).clone(), ino);
            }
        }
    }

    for group in &writable.hardlinks {
        let rep = &group[0];
        let ino = *path_to_inode
            .get(rep)
            .unwrap_or_else(|| panic!("hardlink rep {rep} missing"));
        for member in &group[1..] {
            writer.link(ino, member).unwrap();
            path_to_inode.insert(member.clone(), ino);
        }
    }

    writer.finish().unwrap();
    dev
}

fn image_bytes(dev: &InMemory) -> Vec<u8> {
    let size = dev.size() as usize;
    let mut buf = vec![0u8; size];
    dev.read_at(0, &mut buf).unwrap();
    buf
}

fn image_sha256(dev: &InMemory) -> String {
    use sha2::{Digest, Sha256};
    let bytes = image_bytes(dev);
    let hash = Sha256::digest(&bytes);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn two_builds_are_identical() {
    for name in SCENARIOS {
        let a = image_bytes(&build_image(name));
        let b = image_bytes(&build_image(name));
        assert_eq!(a, b, "two builds of {name} must be byte-identical");
    }
}

#[test]
fn golden_sha_is_pinned() {
    let dev = build_image("smoke");
    let digest = image_sha256(&dev);
    assert_eq!(
        digest, SMOKE_WRITER_SHA256,
        "smoke writer SHA-256 mismatch: got {digest}"
    );
}

#[test]
fn seed_changes_with_uuid() {
    let manifest = harness::load_manifest("smoke");
    let writable = writable_tree(&manifest, "smoke");
    let mut params_a = writer_params(&manifest, &writable);
    let mut params_b = writer_params(&manifest, &writable);

    let uuid_a: [u8; 16] = [0x01; 16];
    let uuid_b: [u8; 16] = [0x02; 16];
    params_a.uuid = uuid_a;
    params_b.uuid = uuid_b;

    let dev_a1 = build_image_with_params(&params_a, &writable);
    let dev_a2 = build_image_with_params(&params_a, &writable);
    let dev_b1 = build_image_with_params(&params_b, &writable);
    let dev_b2 = build_image_with_params(&params_b, &writable);

    let sha_a1 = image_sha256(&dev_a1);
    let sha_a2 = image_sha256(&dev_a2);
    let sha_b1 = image_sha256(&dev_b1);
    let sha_b2 = image_sha256(&dev_b2);

    assert_eq!(sha_a1, sha_a2, "digest under UUID A must be stable");
    assert_eq!(sha_b1, sha_b2, "digest under UUID B must be stable");
    assert_ne!(sha_a1, sha_b1, "digests under different UUIDs must differ");

    let bytes_a = image_bytes(&dev_a1);
    let bytes_b = image_bytes(&dev_b1);
    assert_ne!(bytes_a, bytes_b, "images under different UUIDs must differ");
}
