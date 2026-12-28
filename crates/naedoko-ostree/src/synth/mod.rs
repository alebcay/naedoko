//! OSTree object synthesis from a stage tree.
//!
//! A labeled [`naedoko_stage::Tree`] becomes a byte-exact
//! bare-split-xattrs repository. All encoders use
//! [`naedoko_gvariant::encode`] with the pinned type strings verified
//! against GLib goldens.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use naedoko_gvariant::{Type, Value, encode};
use sha2::{Digest, Sha256};

use crate::OstreeError;
use crate::store::{Object, ObjectId, ObjectKind, ObjectStore, RepoMode};

mod checksum;

fn pinned_type(s: &'static str) -> Type {
    Type::parse(s).unwrap_or_else(|e| panic!("invalid pinned type string {s}: {e}"))
}

/// Builds the `a(ayay)` xattrs array shared by the file-header, dirmeta
/// and xattrs-link encoders.
///
/// Fills `name_buffers` with each xattr name plus its trailing NUL and
/// returns the array value borrowing those buffers; the caller keeps
/// `name_buffers` alive until `encode` consumes the value.
fn xattrs_array<'a>(
    name_buffers: &'a mut Vec<Vec<u8>>,
    xattrs: &'a BTreeMap<String, Vec<u8>>,
) -> Value<'a> {
    for k in xattrs.keys() {
        let mut nb = k.as_bytes().to_vec();
        nb.push(0);
        name_buffers.push(nb);
    }
    let mut items = Vec::with_capacity(xattrs.len());
    for (i, (_, v)) in xattrs.iter().enumerate() {
        items.push(Value::Tuple(vec![
            Value::Bytes(name_buffers[i].as_slice()),
            Value::Bytes(v.as_slice()),
        ]));
    }
    Value::Array {
        element: pinned_type("(ayay)"),
        items,
    }
}

pub use checksum::synth_file_checksum;

/// Serializes a `.file-xattrs-link` object: `a(ayay)` sorted by name.
#[must_use]
pub fn synth_xattrs_link(xattrs: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let ty = pinned_type("a(ayay)");
    let mut name_buffers = Vec::with_capacity(xattrs.len());
    let value = xattrs_array(&mut name_buffers, xattrs);
    encode(&ty, &value).unwrap_or_else(|e| panic!("encode xattrs link failed: {e}"))
}

/// Serializes a `.dirmeta` object: `(uuua(ayay))`.
#[must_use]
pub fn synth_dir_meta(
    uid: u32,
    gid: u32,
    mode: u32,
    xattrs: &BTreeMap<String, Vec<u8>>,
) -> Vec<u8> {
    let ty = pinned_type("(uuua(ayay))");
    let mut name_buffers = Vec::with_capacity(xattrs.len());
    let xattrs_value = xattrs_array(&mut name_buffers, xattrs);
    let value = Value::Tuple(vec![
        Value::Uint32(uid.to_be_bytes()),
        Value::Uint32(gid.to_be_bytes()),
        Value::Uint32(mode.to_be_bytes()),
        xattrs_value,
    ]);
    encode(&ty, &value).unwrap_or_else(|e| panic!("encode dirmeta failed: {e}"))
}

/// One file (or symlink) in a dirtree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthFileEntry {
    /// Entry name.
    pub name: String,
    /// 64-hex `.file` checksum.
    pub checksum: String,
}

/// One subdirectory in a dirtree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthDirEntry {
    /// Entry name.
    pub name: String,
    /// Tree checksum.
    pub tree_checksum: String,
    /// Meta checksum.
    pub meta_checksum: String,
}

/// Serializes a `.dirtree` object: `(a(say)a(sayay))`.
///
/// Entries are written in the order given.
///
/// # Errors
///
/// Returns [`OstreeError::InvalidChecksum`] when any entry checksum is
/// not 64 hex characters. Go's encoder silently wrote an empty `ay`
/// member for the same input; rejecting it is a recorded divergence.
pub fn synth_dir_tree(
    files: &[SynthFileEntry],
    dirs: &[SynthDirEntry],
) -> Result<Vec<u8>, OstreeError> {
    let ty = pinned_type("(a(say)a(sayay))");
    // The decoded hash buffers must outlive the Values, so they are
    // collected before the items are built.
    let mut file_hash_buffers = Vec::with_capacity(files.len());
    for f in files {
        file_hash_buffers.push(validated_checksum(&f.checksum, "dirtree file checksum")?);
    }
    let mut file_items = Vec::with_capacity(files.len());
    for (f, hb) in files.iter().zip(file_hash_buffers.iter()) {
        file_items.push(Value::Tuple(vec![
            Value::Str(&f.name),
            Value::Bytes(hb.as_slice()),
        ]));
    }
    let files_array = Value::Array {
        element: pinned_type("(say)"),
        items: file_items,
    };
    let mut dir_tree_buffers = Vec::with_capacity(dirs.len());
    let mut dir_meta_buffers = Vec::with_capacity(dirs.len());
    for d in dirs {
        dir_tree_buffers.push(validated_checksum(
            &d.tree_checksum,
            "dirtree dir tree checksum",
        )?);
        dir_meta_buffers.push(validated_checksum(
            &d.meta_checksum,
            "dirtree dir meta checksum",
        )?);
    }
    let mut dir_items = Vec::with_capacity(dirs.len());
    for (d, (tb, mb)) in dirs
        .iter()
        .zip(dir_tree_buffers.iter().zip(dir_meta_buffers.iter()))
    {
        dir_items.push(Value::Tuple(vec![
            Value::Str(&d.name),
            Value::Bytes(tb.as_slice()),
            Value::Bytes(mb.as_slice()),
        ]));
    }
    let dirs_array = Value::Array {
        element: pinned_type("(sayay)"),
        items: dir_items,
    };
    let value = Value::Tuple(vec![files_array, dirs_array]);
    Ok(encode(&ty, &value).unwrap_or_else(|e| panic!("encode dirtree failed: {e}")))
}

/// Commit metadata value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SynthMetaValue {
    /// String `s`.
    Str(String),
    /// Boolean `b`.
    Bool(bool),
    /// Unsigned 64-bit `t` (big-endian).
    U64(u64),
    /// Byte array `ay`.
    Bytes(Vec<u8>),
}

/// One commit metadata entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthMetaEntry {
    /// Key.
    pub key: String,
    /// Value.
    pub value: SynthMetaValue,
}

/// One related-object reference in a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthRelatedEntry {
    /// Key.
    pub key: String,
    /// Checksum.
    pub checksum: String,
}

/// Input to synthesize a commit object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthCommitInput {
    /// Metadata dictionary.
    pub metadata: Vec<SynthMetaEntry>,
    /// Parent commit hash.
    pub parent: Option<String>,
    /// Related objects.
    pub related: Vec<SynthRelatedEntry>,
    /// Subject.
    pub subject: String,
    /// Body.
    pub body: String,
    /// Timestamp.
    pub timestamp: u64,
    /// Tree checksum (64 hex).
    pub tree_checksum: String,
    /// Meta checksum (empty or 64 hex).
    pub meta_checksum: String,
}

/// Returns whether `s` is 64 hexadecimal characters.
///
/// Go's `synth.go:172-177` accepted any 64-character string; Rust rejects non-hex as a
/// recorded divergence. Garbage cannot reach this path through `synthesize_repo` or the
/// pipeline's merge-commit path.
fn is_valid_hex64(s: &str) -> bool {
    if s.len() != 64 {
        return false;
    }
    s.bytes().all(|c| c.is_ascii_hexdigit())
}

fn decode_checksum(s: &str) -> Option<Vec<u8>> {
    if s.len() != 64 {
        return None;
    }
    match hex::decode(s) {
        Ok(v) if v.len() == 32 => Some(v),
        _ => None,
    }
}

/// Decodes a checksum that must be 64 hex characters.
///
/// Go's `checksumBytes` returned nil for other spellings and the
/// encoders silently wrote empty `ay` members; this crate fails loudly
/// instead, a recorded divergence from `synth.go`.
fn validated_checksum(s: &str, what: &'static str) -> Result<Vec<u8>, OstreeError> {
    decode_checksum(s).ok_or(OstreeError::InvalidChecksum { what })
}

/// Serializes a `.commit` object: `(a{sv}aya(say)sstayay)`.
///
/// # Errors
///
/// Returns [`OstreeError::InvalidCommitChecksums`] or
/// [`OstreeError::InvalidCommitParent`] when checksums are malformed.
pub fn synth_commit(input: &SynthCommitInput) -> Result<Vec<u8>, OstreeError> {
    if !is_valid_hex64(&input.tree_checksum) {
        return Err(OstreeError::InvalidCommitChecksums);
    }
    if !input.meta_checksum.is_empty() && !is_valid_hex64(&input.meta_checksum) {
        return Err(OstreeError::InvalidCommitChecksums);
    }
    if let Some(parent) = &input.parent
        && !is_valid_hex64(parent)
    {
        return Err(OstreeError::InvalidCommitParent);
    }
    let ty = pinned_type("(a{sv}aya(say)sstayay)");

    // Decode checksums into owned buffers that outlive the Values.
    let parent_bytes = match &input.parent {
        None => Vec::new(),
        Some(s) => decode_checksum(s).unwrap_or_default(),
    };
    let tree_bytes = decode_checksum(&input.tree_checksum).unwrap_or_default();
    let meta_bytes = if input.meta_checksum.is_empty() {
        Vec::new()
    } else {
        decode_checksum(&input.meta_checksum).unwrap_or_default()
    };

    // Metadata array.
    let mut meta_items = Vec::with_capacity(input.metadata.len());
    for entry in &input.metadata {
        let child = match &entry.value {
            SynthMetaValue::Str(s) => Value::Str(s.as_str()),
            SynthMetaValue::Bool(b) => Value::Bool(*b),
            SynthMetaValue::U64(v) => Value::Uint64(v.to_be_bytes()),
            SynthMetaValue::Bytes(b) => Value::Bytes(b.as_slice()),
        };
        let variant = Value::Variant(Box::new(child));
        let dict_entry =
            Value::DictEntry(Box::new(Value::Str(entry.key.as_str())), Box::new(variant));
        meta_items.push(dict_entry);
    }
    let meta_array = Value::Array {
        element: pinned_type("{sv}"),
        items: meta_items,
    };

    // Related array. The decoded buffers must outlive the Values.
    let mut related_buffers = Vec::with_capacity(input.related.len());
    for rel in &input.related {
        related_buffers.push(validated_checksum(
            &rel.checksum,
            "commit related checksum",
        )?);
    }
    let mut related_items = Vec::with_capacity(input.related.len());
    for (rel, buf) in input.related.iter().zip(related_buffers.iter()) {
        related_items.push(Value::Tuple(vec![
            Value::Str(rel.key.as_str()),
            Value::Bytes(buf.as_slice()),
        ]));
    }
    let related_array = Value::Array {
        element: pinned_type("(say)"),
        items: related_items,
    };

    let value = Value::Tuple(vec![
        meta_array,
        Value::Bytes(parent_bytes.as_slice()),
        related_array,
        Value::Str(input.subject.as_str()),
        Value::Str(input.body.as_str()),
        Value::Uint64(input.timestamp.to_be_bytes()),
        Value::Bytes(tree_bytes.as_slice()),
        Value::Bytes(meta_bytes.as_slice()),
    ]);
    let encoded = encode(&ty, &value).map_err(|e| OstreeError::Parse {
        kind: "commit",
        message: e.to_string(),
        source: None,
    })?;
    Ok(encoded)
}

/// Body of a synthesized object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SynthBody {
    /// Regular file.
    File {
        /// Content.
        data: Arc<[u8]>,
        /// Mode.
        mode: u32,
    },
    /// Symlink.
    Symlink {
        /// Target.
        target: String,
    },
    /// Metadata object.
    Metadata(Arc<[u8]>),
}

/// One synthesized repository object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthObject {
    /// 64-hex hash.
    pub hash: String,
    /// Object kind.
    pub kind: ObjectKind,
    /// Owner uid.
    pub uid: u32,
    /// Owner gid.
    pub gid: u32,
    /// Body.
    pub body: SynthBody,
}

/// A synthesized repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthRepo {
    /// All objects.
    pub objects: Vec<SynthObject>,
    /// Root commit hash.
    pub commit: String,
}

/// Options for synthesizing a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthOptions {
    /// Commit subject.
    pub subject: String,
    /// Commit body.
    pub body: String,
    /// Timestamp.
    pub timestamp: u64,
    /// Metadata.
    pub metadata: Vec<SynthMetaEntry>,
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn parent_of(path: &str) -> Option<String> {
    if path == "/" {
        return None;
    }
    match path.rfind('/') {
        None => None,
        Some(0) => Some("/".to_string()),
        Some(idx) => Some(path[..idx].to_string()),
    }
}

/// Synthesizes a repository from a stage tree.
///
/// # Errors
///
/// Returns an error when the tree is invalid or a commit cannot be
/// encoded.
pub fn synthesize_repo(
    tree: &naedoko_stage::Tree,
    opts: &SynthOptions,
) -> Result<SynthRepo, OstreeError> {
    tree.validate().map_err(|e| OstreeError::InvalidTree {
        reason: e.to_string(),
    })?;

    // Children grouped by parent, sorted bytewise.
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in tree.paths() {
        if p == "/" {
            continue;
        }
        let parent = parent_of(&p).unwrap_or_else(|| "/".to_string());
        children.entry(parent).or_default().push(p);
    }
    for kids in children.values_mut() {
        kids.sort();
    }

    let mut objects: Vec<SynthObject> = Vec::new();
    let mut seen: BTreeSet<(String, ObjectKind)> = BTreeSet::new();

    // Helper to add with dedup.
    let add_object = |obj: SynthObject,
                      seen: &mut BTreeSet<(String, ObjectKind)>,
                      objects: &mut Vec<SynthObject>| {
        let key = (obj.hash.clone(), obj.kind.clone());
        if seen.contains(&key) {
            return;
        }
        seen.insert(key);
        objects.push(obj);
    };

    fn synth_dir(
        path: &str,
        tree: &naedoko_stage::Tree,
        children: &BTreeMap<String, Vec<String>>,
        objects: &mut Vec<SynthObject>,
        seen: &mut BTreeSet<(String, ObjectKind)>,
    ) -> Result<(String, String), OstreeError> {
        let node = tree.node(path).ok_or_else(|| OstreeError::InvalidTree {
            reason: format!("missing node {path}"),
        })?;
        let dir_mode = 0o40000 | (node.mode & 0o7777);
        let meta_bytes = synth_dir_meta(node.uid, node.gid, dir_mode, &node.xattrs);
        let meta_hash = sha256_hex(&meta_bytes);
        let meta_obj = SynthObject {
            hash: meta_hash.clone(),
            kind: ObjectKind::DirMeta,
            uid: node.uid,
            gid: node.gid,
            body: SynthBody::Metadata(Arc::from(meta_bytes)),
        };
        let key = (meta_obj.hash.clone(), meta_obj.kind.clone());
        if !seen.contains(&key) {
            seen.insert(key);
            objects.push(meta_obj);
        }

        let mut files = Vec::new();
        let mut dirs = Vec::new();

        if let Some(kids) = children.get(path) {
            for child in kids {
                let cn = tree.node(child).ok_or_else(|| OstreeError::InvalidTree {
                    reason: format!("missing child {child}"),
                })?;
                let name = if path == "/" {
                    child[1..].to_string()
                } else {
                    child[path.len() + 1..].to_string()
                };
                match cn.kind {
                    naedoko_stage::NodeKind::Directory => {
                        let (ct, cm) = synth_dir(child, tree, children, objects, seen)?;
                        dirs.push(SynthDirEntry {
                            name,
                            tree_checksum: ct,
                            meta_checksum: cm,
                        });
                    }
                    naedoko_stage::NodeKind::File => {
                        let file_mode = 0o100000 | (cn.mode & 0o7777);
                        let csum = synth_file_checksum(
                            cn.uid,
                            cn.gid,
                            file_mode,
                            None,
                            &cn.xattrs,
                            &cn.content,
                        );
                        let file_obj = SynthObject {
                            hash: csum.clone(),
                            kind: ObjectKind::File,
                            uid: cn.uid,
                            gid: cn.gid,
                            body: SynthBody::File {
                                data: Arc::clone(&cn.content),
                                mode: cn.mode & 0o7777,
                            },
                        };
                        let key = (file_obj.hash.clone(), file_obj.kind.clone());
                        if !seen.contains(&key) {
                            seen.insert(key);
                            objects.push(file_obj);
                        }
                        let link_bytes = synth_xattrs_link(&cn.xattrs);
                        let link_obj = SynthObject {
                            hash: csum.clone(),
                            kind: ObjectKind::FileXattrsLink,
                            uid: 0,
                            gid: 0,
                            body: SynthBody::Metadata(Arc::from(link_bytes)),
                        };
                        let key2 = (link_obj.hash.clone(), link_obj.kind.clone());
                        if !seen.contains(&key2) {
                            seen.insert(key2);
                            objects.push(link_obj);
                        }
                        files.push(SynthFileEntry {
                            name,
                            checksum: csum,
                        });
                    }
                    naedoko_stage::NodeKind::Symlink => {
                        let csum = synth_file_checksum(
                            cn.uid,
                            cn.gid,
                            0o120000 | 0o777,
                            Some(&cn.target),
                            &cn.xattrs,
                            &[],
                        );
                        let sym_obj = SynthObject {
                            hash: csum.clone(),
                            kind: ObjectKind::File,
                            uid: cn.uid,
                            gid: cn.gid,
                            body: SynthBody::Symlink {
                                target: cn.target.clone(),
                            },
                        };
                        let key = (sym_obj.hash.clone(), sym_obj.kind.clone());
                        if !seen.contains(&key) {
                            seen.insert(key);
                            objects.push(sym_obj);
                        }
                        let link_bytes = synth_xattrs_link(&cn.xattrs);
                        let link_obj = SynthObject {
                            hash: csum.clone(),
                            kind: ObjectKind::FileXattrsLink,
                            uid: 0,
                            gid: 0,
                            body: SynthBody::Metadata(Arc::from(link_bytes)),
                        };
                        let key2 = (link_obj.hash.clone(), link_obj.kind.clone());
                        if !seen.contains(&key2) {
                            seen.insert(key2);
                            objects.push(link_obj);
                        }
                        files.push(SynthFileEntry {
                            name,
                            checksum: csum,
                        });
                    }
                }
            }
        }

        let dt_bytes = synth_dir_tree(&files, &dirs)?;
        let tree_hash = sha256_hex(&dt_bytes);
        let tree_obj = SynthObject {
            hash: tree_hash.clone(),
            kind: ObjectKind::DirTree,
            uid: 0,
            gid: 0,
            body: SynthBody::Metadata(Arc::from(dt_bytes)),
        };
        let key = (tree_obj.hash.clone(), tree_obj.kind.clone());
        if !seen.contains(&key) {
            seen.insert(key);
            objects.push(tree_obj);
        }
        Ok((tree_hash, meta_hash))
    }

    let (tree_hash, meta_hash) = synth_dir("/", tree, &children, &mut objects, &mut seen)?;

    let commit_input = SynthCommitInput {
        metadata: opts.metadata.clone(),
        parent: None,
        related: Vec::new(),
        subject: opts.subject.clone(),
        body: opts.body.clone(),
        timestamp: opts.timestamp,
        tree_checksum: tree_hash,
        meta_checksum: meta_hash,
    };
    let commit_bytes = synth_commit(&commit_input)?;
    let commit_hash = sha256_hex(&commit_bytes);
    let commit_obj = SynthObject {
        hash: commit_hash.clone(),
        kind: ObjectKind::Commit,
        uid: 0,
        gid: 0,
        body: SynthBody::Metadata(Arc::from(commit_bytes)),
    };
    add_object(commit_obj, &mut seen, &mut objects);

    // Sort by (hash, kind) for determinism.
    objects.sort_by(|a, b| {
        if a.hash != b.hash {
            return a.hash.cmp(&b.hash);
        }
        // Compare kind via its extension string for stable order.
        a.kind.extension().cmp(b.kind.extension())
    });

    Ok(SynthRepo {
        objects,
        commit: commit_hash,
    })
}

impl ObjectStore {
    /// Builds a store view over a synthesized repository.
    ///
    /// The mode is set to `bare-split-xattrs` and the content `Arc`s
    /// are shared, never copied.
    #[must_use]
    pub fn from_synth_repo(repo: &SynthRepo) -> Self {
        let mut store = ObjectStore::new();
        store.set_repo_mode(RepoMode::new("bare-split-xattrs"));
        for obj in &repo.objects {
            let (data, mode, uid, gid, symlink, is_symlink) = match &obj.body {
                SynthBody::File { data, mode } => {
                    (Arc::clone(data), *mode, obj.uid, obj.gid, None, false)
                }
                SynthBody::Symlink { target } => (
                    Arc::from(Vec::new()),
                    0o777,
                    obj.uid,
                    obj.gid,
                    Some(target.clone()),
                    true,
                ),
                SynthBody::Metadata(d) => (Arc::clone(d), 0, 0, 0, None, false),
            };
            let id = ObjectId::new(obj.kind.clone(), obj.hash.clone());
            let object = Object {
                data,
                mode,
                uid,
                gid,
                symlink,
                is_symlink,
            };
            store.insert(id, object);
        }
        store
    }
}
