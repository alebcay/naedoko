//! OSTree-to-tree materialization.
//!
//! Ports `internal/pipeline/offline_materialize.go`: `normalizePrefix`,
//! `joinTree`, `xattrsCache.of` and `buildFromCommit`.
//! Mirrors Go's `buildFromCommit` semantics and the recorded 5d contract
//! that every `WalkEntry` path routes through `stage::normalize`.

#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::sync::Arc;

use naedoko_ostree::{
    ObjectId, ObjectKind, ObjectStore, StoreSource, WalkEntry, decompress_object,
    parse_xattrs_link, walk_commit,
};
use naedoko_stage::Tree;

use crate::pipeline::PipelineError;

/// Validates an absolute, segment-clean prefix path.
///
/// Mirrors `normalizePrefix` in Go: must start with `/`, no empty
/// segments, no `.` or `..`, no NUL, and every component at most 255 bytes.
pub fn normalize_prefix(path: &str) -> Result<String, PipelineError> {
    if !path.starts_with('/') {
        return Err(PipelineError::Other(format!(
            "path must be absolute: {path:?}"
        )));
    }
    if path == "/" {
        return Ok("/".to_string());
    }
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    let mut out: Vec<&str> = Vec::with_capacity(parts.len());
    for p in parts {
        if p.contains('\0') {
            return Err(PipelineError::Other(format!(
                "invalid path {path:?}: segment {p:?} contains NUL"
            )));
        }
        if p.is_empty() || p == "." || p == ".." {
            return Err(PipelineError::Other(format!(
                "invalid path {path:?}: bad segment {p:?}"
            )));
        }
        if p.len() > 255 {
            return Err(PipelineError::Other(format!(
                "invalid path {path:?}: segment {p:?} is {} bytes; name components are limited to 255 bytes (NAME_MAX)",
                p.len()
            )));
        }
        out.push(p);
    }
    Ok(format!("/{}", out.join("/")))
}

/// Joins a prefix and an absolute path.
///
/// Mirrors `joinTree` in Go: `"/"` is identity.
#[must_use]
pub fn join_tree(prefix: &str, abs_path: &str) -> String {
    if abs_path == "/" {
        return prefix.to_string();
    }
    if prefix == "/" {
        return abs_path.to_string();
    }
    format!("{prefix}{abs_path}")
}

/// Cache for parsed `.file-xattrs-link` objects by hash.
#[derive(Debug, Default)]
struct XattrsCache {
    map: BTreeMap<String, Option<BTreeMap<String, Vec<u8>>>>,
}

impl XattrsCache {
    /// Returns the xattrs for `hash`, caching the parsed result.
    fn get(
        &mut self,
        store: &ObjectStore,
        hash: &str,
    ) -> Result<Option<BTreeMap<String, Vec<u8>>>, PipelineError> {
        if let Some(v) = self.map.get(hash) {
            return Ok(v.clone());
        }
        let oid = ObjectId::new(ObjectKind::FileXattrsLink, hash.to_string());
        let obj = match store.get(&oid) {
            Some(o) => o,
            None => {
                self.map.insert(hash.to_string(), None);
                return Ok(None);
            }
        };
        let raw: &[u8] = &obj.data;
        let data: Vec<u8> = if store.repo_mode().is_bare() {
            raw.to_vec()
        } else {
            decompress_object(raw)
                .map_err(PipelineError::Ostree)?
                .to_vec()
        };
        let xa = parse_xattrs_link(&data).map_err(PipelineError::Ostree)?;
        let result = if xa.is_empty() {
            None
        } else {
            Some(xa.clone())
        };
        // Cache cloned value
        self.map.insert(hash.to_string(), result.clone());
        Ok(result)
    }
}

struct Visitor<'a> {
    tree: &'a mut Tree,
    prefix: String,
    cache: XattrsCache,
    store: &'a ObjectStore,
    error: Option<PipelineError>,
}

impl naedoko_ostree::Visitor for Visitor<'_> {
    fn on_dir(
        &mut self,
        path: &str,
        meta: &naedoko_ostree::DirMeta,
    ) -> Result<(), naedoko_ostree::OstreeError> {
        let p = join_tree(&self.prefix, path);
        if p == "/" {
            self.tree
                .set_root_attributes(meta.mode, meta.uid, meta.gid, meta.xattrs.clone());
            return Ok(());
        }
        match self
            .tree
            .add_directory(&p, meta.mode, meta.uid, meta.gid, meta.xattrs.clone())
        {
            Ok(()) => Ok(()),
            Err(e) => {
                let msg = e.to_string();
                self.error = Some(PipelineError::Stage(e));
                Err(naedoko_ostree::OstreeError::VisitDir {
                    path: p.clone(),
                    source: Box::new(naedoko_ostree::OstreeError::Io(std::io::Error::other(msg))),
                })
            }
        }
    }

    fn on_entry(&mut self, entry: &WalkEntry) -> Result<(), naedoko_ostree::OstreeError> {
        let p = join_tree(&self.prefix, &entry.path);
        // Resolve xattrs via cache
        let xa_opt = match self.cache.get(self.store, &entry.object_hash) {
            Ok(v) => v,
            Err(e) => {
                self.error = Some(e);
                return Err(naedoko_ostree::OstreeError::VisitEntry {
                    path: p.clone(),
                    source: Box::new(naedoko_ostree::OstreeError::Io(std::io::Error::other(
                        "xattrs cache error",
                    ))),
                });
            }
        };
        let xa = xa_opt.unwrap_or_default();
        if let Some(target) = &entry.link_target {
            // Symlink entry: data is None
            match self.tree.add_symlink(
                &p,
                target,
                entry.uid,
                entry.gid,
                xa,
                Some(entry.object_hash.clone()),
            ) {
                Ok(()) => Ok(()),
                Err(e) => {
                    self.error = Some(PipelineError::Stage(e));
                    Err(naedoko_ostree::OstreeError::VisitEntry {
                        path: p.clone(),
                        source: Box::new(naedoko_ostree::OstreeError::Io(std::io::Error::other(
                            "stage error",
                        ))),
                    })
                }
            }
        } else {
            let data = entry.data.clone().unwrap_or_else(|| Arc::from(Vec::new()));
            match self.tree.add_file(
                &p,
                data,
                entry.mode,
                entry.uid,
                entry.gid,
                xa,
                Some(entry.object_hash.clone()),
            ) {
                Ok(()) => Ok(()),
                Err(e) => {
                    self.error = Some(PipelineError::Stage(e));
                    Err(naedoko_ostree::OstreeError::VisitEntry {
                        path: p.clone(),
                        source: Box::new(naedoko_ostree::OstreeError::Io(std::io::Error::other(
                            "stage error",
                        ))),
                    })
                }
            }
        }
    }
}

/// Builds a `Tree` from an OSTree commit.
///
/// Mirrors `buildFromCommit` in Go: walks the commit via `walk_commit` with
/// the `StoreSource` and inserts every directory and file/symlink into the
/// tree under `prefix`, preserving modes, ownership and xattrs via the
/// xattrs cache. Symlink targets are verbatim from the object store (Go
/// parity). Paths are routed through `stage::normalize` via `Tree` insertion.
///
/// # Errors
///
/// Returns an error if the prefix is not absolute/clean, the commit is
/// missing, or the tree cannot be written.
pub fn build_from_commit(
    store: &ObjectStore,
    commit: &str,
    prefix: &str,
) -> Result<Tree, PipelineError> {
    let p = if prefix.is_empty() { "/" } else { prefix };
    let normalized_prefix = normalize_prefix(p)?;
    let mut tree = Tree::new();
    let source = StoreSource::new(store);
    let mut visitor = Visitor {
        tree: &mut tree,
        prefix: normalized_prefix,
        cache: XattrsCache::default(),
        store,
        error: None,
    };
    let walk_result = walk_commit(&source, &mut visitor, commit);
    if let Some(e) = visitor.error.take() {
        return Err(e);
    }
    walk_result.map_err(PipelineError::Ostree)?;
    // Visitor borrows &mut tree; tree stays owned here — return it directly.
    Ok(tree)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn normalize_prefix_rejects() {
        assert!(normalize_prefix("nope").is_err());
        assert!(normalize_prefix("/a/../b").is_err());
        assert!(normalize_prefix("/a//b").is_err());
        assert!(normalize_prefix("/a/").is_err());
    }

    #[test]
    fn normalize_prefix_rejects_nul() {
        assert!(normalize_prefix("/\0a").is_err());
        assert!(normalize_prefix("/a/\0b").is_err());
        assert!(normalize_prefix("/a/b\0").is_err());
        assert!(normalize_prefix("/a/b/c").is_ok());
    }

    #[test]
    fn normalize_prefix_rejects_overlong() {
        let too_long = "a".repeat(256);
        assert!(normalize_prefix(&format!("/{too_long}")).is_err());
        assert!(normalize_prefix(&format!("/a/{too_long}")).is_err());
        assert!(normalize_prefix(&format!("/{}/b", "a".repeat(255))).is_ok());
    }

    #[test]
    fn join_tree_ok() {
        assert_eq!(join_tree("/", "/"), "/");
        assert_eq!(join_tree("/p", "/f"), "/p/f");
        assert_eq!(join_tree("/a", "/"), "/a");
    }
}
