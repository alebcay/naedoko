//! Injection of machine identity into the staged tree.

use std::collections::BTreeMap;
use std::sync::Arc;

use naedoko_stage::{NodeKind, Tree};

use crate::STATEROOT_VAR;
use crate::label::resolve_label;
use crate::manifest::{FileStanza, Machine, SeedError};
use crate::policy::{Policy, load_policy};

/// Builds the `security.selinux` xattr value for a type.
///
/// The value ends with a NUL, as libselinux writes it.
pub fn selinux_xattr(label: &str) -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    m.insert(
        "security.selinux".to_string(),
        naedoko_util::selinux_xattr_value(&format!("system_u:object_r:{label}:s0")),
    );
    m
}

/// Returns the `/var`-rooted ancestor directories of `path`, outermost
/// first, excluding `path` itself.
///
/// For `/var/lib/dbus/machine-id` this is `/var`, `/var/lib`,
/// `/var/lib/dbus`.
pub fn ancestors_of(path: &str) -> Vec<String> {
    let trimmed = path.trim_start_matches('/');
    let n = trimmed.split('/').count();
    let mut out = Vec::new();
    let mut acc = String::new();
    for part in trimmed.split('/').take(n.saturating_sub(1)) {
        acc.push('/');
        acc.push_str(part);
        out.push(acc.clone());
    }
    out
}

/// Appends the machine ID to the options line of a BLS entry.
///
/// The `/var` fallback does not work on this layout: `/var` is not
/// visible when PID 1 establishes the machine ID, so the boot partition
/// carries the value as a kernel argument.
pub fn inject_machine_id_karg(
    tree: &mut Tree,
    machine_id: &str,
    bls_path: &str,
) -> Result<(), SeedError> {
    // One fetch: the metadata of the entry is captured before the
    // write below replaces it.
    let (content, mode, uid, gid, xattrs, object_hash) = {
        let bls = tree.node(bls_path).ok_or_else(|| SeedError::BlsMissing {
            path: bls_path.to_string(),
        })?;
        if bls.kind != NodeKind::File {
            return Err(SeedError::BlsMissing {
                path: bls_path.to_string(),
            });
        }
        let content = std::str::from_utf8(&bls.content)
            .map_err(|_| SeedError::BlsNotUtf8 {
                path: bls_path.to_string(),
            })?
            .to_string();
        (
            content,
            bls.mode,
            bls.uid,
            bls.gid,
            bls.xattrs.clone(),
            bls.object_hash.clone(),
        )
    };
    let mut new_content =
        String::with_capacity(content.len() + " systemd.machine_id=".len() + machine_id.len());
    let mut found = false;
    for (i, line) in content.split('\n').enumerate() {
        if i > 0 {
            new_content.push('\n');
        }
        if line.starts_with("options ") {
            new_content.push_str(line);
            new_content.push_str(" systemd.machine_id=");
            new_content.push_str(machine_id);
            found = true;
        } else {
            new_content.push_str(line);
        }
    }
    if !found {
        return Err(SeedError::BlsNoOptions {
            path: bls_path.to_string(),
        });
    }
    tree.upsert_file(
        bls_path,
        Arc::from(new_content.into_bytes()),
        mode,
        uid,
        gid,
        xattrs,
        object_hash,
    )
    .map_err(|e| SeedError::WriteFile {
        path: bls_path.to_string(),
        reason: e.to_string(),
    })?;
    Ok(())
}

/// Reports whether `conf` declares a transient `/etc`.
///
/// Only the `transient` key under the `[etc]` section counts.
/// Returns an error when `conf` is not valid UTF-8.
pub fn etc_is_transient(conf: &[u8]) -> Result<bool, SeedError> {
    let text = std::str::from_utf8(conf).map_err(|_| SeedError::PrepareRootNotUtf8 {
        path: "prepare-root.conf".to_string(),
    })?;
    let mut in_etc = false;
    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if let Some(section) = section_name(line) {
            in_etc = section == "etc";
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if !in_etc {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if key != "transient" {
            continue;
        }
        if val.eq_ignore_ascii_case("true") || val == "1" {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns the section name of an INI section header line.
fn section_name(line: &str) -> Option<&str> {
    Some(line.strip_prefix('[')?.strip_suffix(']')?.trim())
}

/// Reports whether the deployment ships an SELinux policy.
pub fn tree_has_file_contexts(tree: &Tree) -> bool {
    tree.paths()
        .iter()
        .any(|p| p.contains("/selinux/") && p.ends_with("/contexts/files/file_contexts"))
}

/// Maps a booted-machine path to its tree location.
///
/// `/var` and `/etc` map to their subtree roots so a seeded build never
/// creates `/var` or `/etc` directories at the disk root.
///
/// For the composefs-native backend the tree is assembled at the disk
/// root (the running system's view under /sysroot is a mount), so the
/// deploy prefix is `/state/deploy/<id>` and the shared var lives at
/// `/state/os/default/var` (the running `/sysroot/state/os/default/var`,
/// see `composefs_consts::SHARED_VAR_PATH`). The `/ostree` path is the
/// legacy ostree stateroot.
pub fn booted_to_tree(target: &str, deploy_etc: &str) -> String {
    if target == "/var" || target.starts_with("/var/") {
        let stateroot_var = if deploy_etc.starts_with("/state/deploy/") {
            "/state/os/default/var"
        } else {
            STATEROOT_VAR
        };
        return format!(
            "{}{}",
            stateroot_var,
            target.strip_prefix("/var").unwrap_or("")
        );
    }
    if target == "/etc" || target.starts_with("/etc/") {
        return format!(
            "{}{}",
            deploy_etc,
            target.strip_prefix("/etc").unwrap_or("")
        );
    }
    target.to_string()
}

/// Returns a fresh machine ID: a UUID v4 rendered as 32 lowercase hex
/// characters.
///
/// Divergence from Go: Go drew 16 raw random bytes; a UUID v4 fixes the
/// version and variant fields, leaving 122 random bits. Machine IDs are
/// not security tokens, so the entropy difference is acceptable.
pub fn generate_machine_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// One file the seed writes: the machine-id primitive or one stanza.
struct SeedEntry {
    /// Booted-machine path.
    path: String,
    /// File mode.
    mode: u32,
    /// File content.
    content: Vec<u8>,
    /// Explicit label from the manifest; empty when absent.
    label: String,
    /// Label after resolution.
    resolved_label: String,
    /// Whether a fallback label logs a warning.
    warn_on_fallback: bool,
}

/// Fails when the deployment declares a transient `/etc` and a stanza
/// targets it: the booted system never reads the deployment copy, so an
/// `/etc` stanza would silently do nothing.
fn ensure_not_transient(
    tree: &Tree,
    deploy_prefix: &str,
    native_etc_transient: bool,
    files: &[FileStanza],
) -> Result<(), SeedError> {
    for f in files {
        if f.path.starts_with("/etc/") {
            // The native backend declares transience in the image's
            // setup-root-conf.toml, which never lands in the staged
            // tree; the caller parses it. The ostree backend keeps
            // reading prepare-root.conf from the deployment.
            let conf_path = format!("{deploy_prefix}/usr/lib/ostree/prepare-root.conf");
            let ostree_transient = match tree.node(&conf_path) {
                Some(node) => node.kind == NodeKind::File && etc_is_transient(&node.content)?,
                None => false,
            };
            if native_etc_transient || ostree_transient {
                return Err(SeedError::TransientEtc {
                    path: f.path.clone(),
                });
            }
            break;
        }
    }
    Ok(())
}

/// Collects the entries to write: the machine-id primitive first, then
/// the manifest stanzas in order.
fn seed_entries(machine: &Machine, id: &str) -> Vec<SeedEntry> {
    let mut entries = vec![SeedEntry {
        path: "/var/lib/dbus/machine-id".to_string(),
        mode: 0o600,
        content: format!("{id}\n").into_bytes(),
        label: String::new(),
        resolved_label: String::new(),
        warn_on_fallback: false,
    }];
    for f in &machine.files {
        entries.push(SeedEntry {
            path: f.path.clone(),
            mode: f.mode,
            content: f.content.clone(),
            label: f.label.clone(),
            resolved_label: String::new(),
            warn_on_fallback: true,
        });
    }
    entries
}

/// Resolves every label before the first write, so a directory the seed
/// creates cannot supply a label to the next lookup. Also collects the
/// label of every missing parent directory.
fn resolve_labels(
    tree: &Tree,
    deploy_usr_etc: &str,
    entries: &mut [SeedEntry],
    policy: Option<&Policy>,
    selinux_enabled: bool,
    log: &mut impl FnMut(String),
) -> BTreeMap<String, String> {
    let mut dir_labels: BTreeMap<String, String> = BTreeMap::new();
    for entry in entries.iter_mut() {
        if !entry.label.is_empty() {
            entry.resolved_label = entry.label.clone();
        } else {
            let (label, fell_back) =
                resolve_label(tree, &entry.path, deploy_usr_etc, policy, false);
            if fell_back && entry.warn_on_fallback && selinux_enabled {
                log(format!(
                    "seed: label for {} fell back to {}; set label= in the manifest when the booted label is wrong",
                    entry.path, label
                ));
            }
            entry.resolved_label = label;
        }
        for dir in ancestors_of(&entry.path) {
            if dir_labels.contains_key(&dir) {
                continue;
            }
            let (label, _) = resolve_label(tree, &dir, deploy_usr_etc, policy, true);
            dir_labels.insert(dir, label);
        }
    }
    dir_labels
}

/// Creates the missing parent directories, outermost first.
fn ensure_dirs(
    tree: &mut Tree,
    dir_labels: &BTreeMap<String, String>,
    deploy_etc: &str,
) -> Result<(), SeedError> {
    let mut dirs: Vec<String> = dir_labels.keys().cloned().collect();
    dirs.sort_by_key(|d| d.matches('/').count());
    for d in &dirs {
        let tp = booted_to_tree(d, deploy_etc);
        if tree.has(&tp) {
            continue;
        }
        let Some(label) = dir_labels.get(d) else {
            continue;
        };
        tree.add_directory(&tp, 0o755, 0, 0, selinux_xattr(label))
            .map_err(|e| SeedError::CreateDirectory {
                path: d.clone(),
                reason: e.to_string(),
            })?;
    }
    Ok(())
}

/// Writes the files: `/var` adds (collision is a mistake), `/etc` upserts.
fn write_entries(
    tree: &mut Tree,
    entries: &[SeedEntry],
    deploy_etc: &str,
) -> Result<(), SeedError> {
    for entry in entries {
        let tp = booted_to_tree(&entry.path, deploy_etc);
        let xattrs = selinux_xattr(&entry.resolved_label);
        if entry.path.starts_with("/var/") {
            tree.add_file(
                &tp,
                Arc::from(entry.content.clone()),
                entry.mode,
                0,
                0,
                xattrs,
                None,
            )
            .map_err(|e| SeedError::WriteFile {
                path: entry.path.clone(),
                reason: e.to_string(),
            })?;
        } else {
            tree.upsert_file(
                &tp,
                Arc::from(entry.content.clone()),
                entry.mode,
                0,
                0,
                xattrs,
                None,
            )
            .map_err(|e| SeedError::WriteFile {
                path: entry.path.clone(),
                reason: e.to_string(),
            })?;
        }
    }
    Ok(())
}

/// Writes the machine identity of one machine into the tree.
///
/// The booted-machine path of every stanza picks the destination:
/// `/var` lands in the stateroot var and fails on collision;
/// `/etc` lands in the deployment etc and replaces the image copy.
/// Returns the machine ID (pinned or generated).
pub fn seed(
    tree: &mut Tree,
    machine: &Machine,
    deploy_prefix: &str,
    native_etc_transient: bool,
    log: &mut impl FnMut(String),
) -> Result<String, SeedError> {
    let deploy_etc = format!("{deploy_prefix}/etc");
    let deploy_usr_etc = format!("{deploy_prefix}/usr/etc");

    ensure_not_transient(tree, deploy_prefix, native_etc_transient, &machine.files)?;

    // The machine-id primitive: the file in the stateroot var.
    let id = if machine.machine_id.is_empty() {
        generate_machine_id()
    } else {
        machine.machine_id.clone()
    };

    let mut entries = seed_entries(machine, &id);

    let policy = load_policy(tree, &deploy_usr_etc)?;
    let selinux_enabled = tree_has_file_contexts(tree);
    let dir_labels = resolve_labels(
        tree,
        &deploy_usr_etc,
        &mut entries,
        policy.as_ref(),
        selinux_enabled,
        log,
    );

    ensure_dirs(tree, &dir_labels, &deploy_etc)?;
    write_entries(tree, &entries, &deploy_etc)?;

    Ok(id)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::manifest::{FileStanza, Machine};
    use std::collections::BTreeMap;

    const DEPLOY_PREFIX: &str = "/ostree/deploy/default/deploy/abc.0";

    fn new_deploy_tree() -> Tree {
        let mut tree = Tree::new();
        for d in [
            DEPLOY_PREFIX,
            &format!("{DEPLOY_PREFIX}/etc"),
            &format!("{DEPLOY_PREFIX}/usr/etc"),
        ] {
            tree.add_directory(d, 0o755, 0, 0, BTreeMap::new()).unwrap();
        }
        tree
    }

    fn node_label(tree: &Tree, path: &str) -> String {
        let n = tree
            .node(path)
            .unwrap_or_else(|| panic!("no node at {path}"));
        let v = n
            .xattrs
            .get("security.selinux")
            .unwrap_or_else(|| panic!("no selinux label on {path}"));
        crate::label::selinux_type_from_xattr(v)
            .unwrap_or_else(|| panic!("no selinux type on {path}"))
    }

    #[test]
    fn ancestors_of_cases() {
        // Pin the contract the seed and the label walk rely on.
        assert_eq!(
            ancestors_of("/var/lib/dbus/machine-id"),
            vec![
                "/var".to_string(),
                "/var/lib".to_string(),
                "/var/lib/dbus".to_string()
            ]
        );
        assert_eq!(ancestors_of("/a/b"), vec!["/a".to_string()]);
        assert!(ancestors_of("/var").is_empty());
        assert!(ancestors_of("bare").is_empty());
    }

    #[test]
    fn inject_machine_id_karg_ok() {
        let mut tree = Tree::new();
        let content =
            b"title ucore\nlinux /boot/vmlinuz\noptions root=UUID=x rw ostree=/ostree/boot.0/default/c/0\n";
        let mut xa = BTreeMap::new();
        xa.insert(
            "security.selinux".to_string(),
            b"system_u:object_r:boot_t:s0\0".to_vec(),
        );
        tree.add_file(
            "/boot/loader.0/entries/ostree-0.conf",
            Arc::from(content.as_slice()),
            0o644,
            0,
            0,
            xa,
            None,
        )
        .unwrap();
        crate::inject::inject_machine_id_karg(
            &mut tree,
            "0123456789abcdef0123456789abcdef",
            "/boot/loader.0/entries/ostree-0.conf",
        )
        .unwrap();
        let n = tree.node("/boot/loader.0/entries/ostree-0.conf").unwrap();
        let text = String::from_utf8_lossy(&n.content);
        assert!(
            text.contains(
                "options root=UUID=x rw ostree=/ostree/boot.0/default/c/0 systemd.machine_id=0123456789abcdef0123456789abcdef\n"
            ),
            "BLS content = {text:?}"
        );
        assert_eq!(
            n.xattrs.get("security.selinux").unwrap().as_slice(),
            b"system_u:object_r:boot_t:s0\0"
        );
    }

    #[test]
    fn inject_machine_id_karg_no_options_line() {
        let mut tree = Tree::new();
        tree.add_file(
            "/boot/loader.0/entries/ostree-0.conf",
            Arc::from(b"title ucore\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let err = crate::inject::inject_machine_id_karg(
            &mut tree,
            "x",
            "/boot/loader.0/entries/ostree-0.conf",
        )
        .expect_err("InjectMachineIDKarg must fail when the entry has no options line");
        assert!(
            err.to_string().contains("has no options line"),
            "error = {err:?}"
        );
    }

    #[test]
    fn seed_maps_root_ancestors_into_subtrees() {
        let mut tree = new_deploy_tree();
        let m = Machine {
            name: "hci-01".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            files: vec![
                FileStanza {
                    path: "/var/lib/ucore/hostname".to_string(),
                    mode: 0o600,
                    content: b"hci-01\n".to_vec(),
                    label: "var_lib_t".to_string(),
                },
                FileStanza {
                    path: "/etc/hosts".to_string(),
                    mode: 0o644,
                    content: b"127.0.0.1 localhost\n".to_vec(),
                    label: "net_conf_t".to_string(),
                },
            ],
        };
        let mut noop = |_: String| {};
        seed(&mut tree, &m, DEPLOY_PREFIX, false, &mut noop).unwrap();
        for stray in ["/var", "/etc"] {
            assert!(
                !tree.has(stray),
                "seed created a stray {stray} directory at the disk root"
            );
        }
        assert!(tree.has(STATEROOT_VAR), "the stateroot var root is missing");
    }

    #[test]
    fn seed_var_stanza_native_prefix() {
        // The native pipeline passes the disk-root deploy prefix; the
        // stateroot var lands under /state/os/default/var and no
        // alien /ostree skeleton may appear.
        let mut tree = Tree::new();
        tree.add_directory("/state/deploy/abc", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        let m = Machine {
            name: "native-seed".to_string(),
            machine_id: String::new(),
            files: vec![FileStanza {
                path: "/var/lib/ucore/hostname".to_string(),
                mode: 0o600,
                content: b"native\n".to_vec(),
                label: String::new(),
            }],
        };
        let mut noop = |_m: String| {};
        seed(&mut tree, &m, "/state/deploy/abc", false, &mut noop).unwrap();
        assert!(
            tree.has("/state/os/default/var/lib/ucore/hostname"),
            "native var stanza must land in the shared state var"
        );
        assert!(
            !tree.has("/ostree"),
            "native seeding must not resurrect the ostree skeleton"
        );
    }

    #[test]
    fn seed_etc_stanza_refused_on_native_transient() {
        let mut tree = Tree::new();
        tree.add_directory("/state/deploy/abc", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        tree.add_directory("/state/deploy/abc/etc", 0o755, 0, 0, BTreeMap::new())
            .unwrap();
        let m = Machine {
            name: "t".to_string(),
            machine_id: String::new(),
            files: vec![FileStanza {
                path: "/etc/hostname".to_string(),
                mode: 0o644,
                content: b"x\n".to_vec(),
                label: String::new(),
            }],
        };
        let mut noop = |_m: String| {};
        let err = seed(&mut tree, &m, "/state/deploy/abc", true, &mut noop);
        assert!(err.is_err(), "transient etc must refuse /etc stanzas");
    }

    #[test]
    fn seed_var_stanza() {
        let mut tree = new_deploy_tree();
        let m = Machine {
            name: "hci-01".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            files: vec![FileStanza {
                path: "/var/lib/ucore/hostname".to_string(),
                mode: 0o600,
                content: b"hci-01\n".to_vec(),
                label: "var_lib_t".to_string(),
            }],
        };
        let mut noop = |_: String| {};
        seed(&mut tree, &m, DEPLOY_PREFIX, false, &mut noop).unwrap();
        let n = tree
            .node(&format!("{STATEROOT_VAR}/lib/ucore/hostname"))
            .expect("hostname file missing in the stateroot var");
        assert_eq!(n.kind, NodeKind::File);
        assert_eq!(&*n.content, b"hci-01\n");
        assert_eq!(n.mode, 0o600);
        assert_eq!(
            node_label(&tree, &format!("{STATEROOT_VAR}/lib/ucore/hostname")),
            "var_lib_t"
        );
        // Missing parents are directories with mode 0755 and a resolved label.
        let dir = tree
            .node(&format!("{STATEROOT_VAR}/lib/ucore"))
            .expect("parent directory missing");
        assert_eq!(dir.kind, NodeKind::Directory);
        assert_eq!(dir.mode, 0o755);
        assert_eq!(
            node_label(&tree, &format!("{STATEROOT_VAR}/lib/ucore")),
            "var_t"
        );
    }

    #[test]
    fn seed_var_stanza_is_add_only() {
        let mut tree = new_deploy_tree();
        tree.add_file(
            &format!("{STATEROOT_VAR}/lib/ucore/hostname"),
            Arc::from(b"image file\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let m = Machine {
            name: "hci-01".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            files: vec![FileStanza {
                path: "/var/lib/ucore/hostname".to_string(),
                mode: 0o600,
                content: b"seeded\n".to_vec(),
                label: String::new(),
            }],
        };
        let mut noop = |_: String| {};
        let err = seed(&mut tree, &m, DEPLOY_PREFIX, false, &mut noop)
            .expect_err("Seed must fail when a /var stanza collides with image content");
        assert!(
            err.to_string().contains("write"),
            "error = {err:?}, want it to mention write"
        );
    }

    #[test]
    fn seed_etc_stanza_upserts() {
        let mut tree = new_deploy_tree();
        tree.add_file(
            &format!("{DEPLOY_PREFIX}/etc/hosts"),
            Arc::from(b"image hosts\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let m = Machine {
            name: "hci-01".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            files: vec![FileStanza {
                path: "/etc/hosts".to_string(),
                mode: 0o644,
                content: b"seeded hosts\n".to_vec(),
                label: "net_conf_t".to_string(),
            }],
        };
        let mut noop = |_: String| {};
        seed(&mut tree, &m, DEPLOY_PREFIX, false, &mut noop).unwrap();
        let n = tree.node(&format!("{DEPLOY_PREFIX}/etc/hosts")).unwrap();
        assert_eq!(&*n.content, b"seeded hosts\n");
        assert_eq!(n.mode, 0o644);
        assert_eq!(
            node_label(&tree, &format!("{DEPLOY_PREFIX}/etc/hosts")),
            "net_conf_t"
        );
    }

    #[test]
    fn seed_generates_machine_id() {
        let mut tree = new_deploy_tree();
        let m = Machine {
            name: "hci-01".to_string(),
            machine_id: String::new(),
            files: vec![],
        };
        let mut noop = |_: String| {};
        let id = seed(&mut tree, &m, DEPLOY_PREFIX, false, &mut noop).unwrap();
        // Must be 32 lowercase hex characters.
        assert_eq!(id.len(), 32);
        assert!(
            id.chars()
                .all(|c| c.is_ascii_hexdigit() && (c.is_ascii_digit() || c.is_ascii_lowercase())),
            "generated machine id {id:?} is not 32 lowercase hex characters"
        );
        let n = tree
            .node(&format!("{STATEROOT_VAR}/lib/dbus/machine-id"))
            .expect("machine-id file missing");
        assert_eq!(n.kind, NodeKind::File);
        assert_eq!(&*n.content, format!("{id}\n").as_bytes());
        assert_eq!(n.mode, 0o600);
        assert_eq!(
            node_label(&tree, &format!("{STATEROOT_VAR}/lib/dbus/machine-id")),
            "system_dbusd_var_lib_t"
        );
        assert_eq!(
            node_label(&tree, &format!("{STATEROOT_VAR}/lib/dbus")),
            "system_dbusd_var_lib_t"
        );
    }

    #[test]
    fn seed_pinned_machine_id() {
        let mut tree = new_deploy_tree();
        let m = Machine {
            name: "hci-01".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            files: vec![],
        };
        let mut noop = |_: String| {};
        let id = seed(&mut tree, &m, DEPLOY_PREFIX, false, &mut noop).unwrap();
        assert_eq!(id, m.machine_id);
        let n = tree
            .node(&format!("{STATEROOT_VAR}/lib/dbus/machine-id"))
            .unwrap();
        assert_eq!(&*n.content, format!("{}\n", m.machine_id).as_bytes());
    }

    #[test]
    fn etc_is_transient_cases() {
        let cases: Vec<(&str, &str, bool)> = vec![
            ("etc section", "[etc]\ntransient = true\n", true),
            ("etc section no spaces", "[etc]\ntransient=true\n", true),
            (
                "root section does not count",
                "[root]\ntransient = true\n",
                false,
            ),
            ("bare key without a section", "transient = true\n", false),
            ("comment only", "# transient = true\n", false),
            ("persistent", "[etc]\ntransient = false\n", false),
            ("absent", "[sysroot]\nreadonly = true\n", false),
            ("empty", "", false),
            (
                "the ucore file",
                "[composefs]\nenabled = yes\n[sysroot]\nreadonly = true\n\n[etc]\ntransient = true\n",
                true,
            ),
        ];
        for (name, conf, want) in cases {
            let got = etc_is_transient(conf.as_bytes()).expect("utf8");
            assert_eq!(
                got, want,
                "case {name:?}: etc_is_transient({conf:?}) = {got}, want {want}"
            );
        }
    }

    #[test]
    fn seed_rejects_etc_stanza_on_transient_etc() {
        let mut tree = new_deploy_tree();
        tree.add_file(
            &format!("{DEPLOY_PREFIX}/usr/lib/ostree/prepare-root.conf"),
            Arc::from(b"[composefs]\nenabled = yes\n\n[etc]\ntransient = true\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let m = Machine {
            name: "hci-01".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            files: vec![FileStanza {
                path: "/etc/hosts".to_string(),
                mode: 0o644,
                content: b"x\n".to_vec(),
                label: String::new(),
            }],
        };
        let mut noop = |_: String| {};
        let err = seed(&mut tree, &m, DEPLOY_PREFIX, false, &mut noop)
            .expect_err("Seed accepted an /etc stanza on a transient-/etc deployment");
        let msg = err.to_string();
        for want in ["transient", "/var"] {
            assert!(
                msg.contains(want),
                "error = {msg:?}, want it to mention {want:?}"
            );
        }
    }

    #[test]
    fn seed_warns_on_default_label_fallback() {
        let new_tree = |policy: &str| -> Tree {
            let mut tree = new_deploy_tree();
            if !policy.is_empty() {
                tree.add_file(
                    &format!(
                        "{DEPLOY_PREFIX}/usr/etc/selinux/targeted/contexts/files/file_contexts"
                    ),
                    Arc::from(policy.as_bytes()),
                    0o644,
                    0,
                    0,
                    BTreeMap::new(),
                    None,
                )
                .unwrap();
            }
            tree
        };

        let m = Machine {
            name: "hci-01".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            files: vec![FileStanza {
                path: "/var/lib/ucore/hostname".to_string(),
                mode: 0o600,
                content: b"hci-01\n".to_vec(),
                label: String::new(),
            }],
        };

        // A policy with no rule for the path: the fallback warns.
        let mut tree = new_tree("/etc/.*  system_u:object_r:etc_t:s0\n");
        let mut logged = String::new();
        {
            let mut log = |msg: String| {
                logged.push_str(&msg);
                logged.push('\n');
            };
            seed(&mut tree, &m, DEPLOY_PREFIX, false, &mut log).unwrap();
        }
        assert!(
            logged.contains("/var/lib/ucore/hostname"),
            "warning = {logged:?}, want it to name the path"
        );
        assert!(
            logged.contains("label="),
            "warning = {logged:?}, want it to name the label field"
        );

        // A policy rule that answers: no warning.
        let mut tree2 = new_tree("/var/lib/ucore(/.*)?  system_u:object_r:var_lib_t:s0\n");
        let mut warned = false;
        {
            let mut log = |_: String| {
                warned = true;
            };
            seed(&mut tree2, &m, DEPLOY_PREFIX, false, &mut log).unwrap();
        }
        assert!(!warned, "warning fired when policy answered");

        // Without a policy in the image, the fallback stays silent.
        let mut tree3 = new_tree("");
        let mut logged2 = String::new();
        {
            let mut log = |msg: String| {
                logged2.push_str(&msg);
                logged2.push('\n');
            };
            seed(&mut tree3, &m, DEPLOY_PREFIX, false, &mut log).unwrap();
        }
        assert!(
            logged2.is_empty(),
            "warning fired without a policy in the image: {logged2:?}"
        );
    }

    #[test]
    fn inject_rejects_invalid_utf8_bls() {
        let mut tree = Tree::new();
        tree.add_file(
            "/boot/loader.0/entries/ostree-0.conf",
            Arc::from([0xff, 0xfe].as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let err = crate::inject::inject_machine_id_karg(
            &mut tree,
            "0123456789abcdef0123456789abcdef",
            "/boot/loader.0/entries/ostree-0.conf",
        )
        .unwrap_err();
        assert!(matches!(err, SeedError::BlsNotUtf8 { .. }));
    }

    #[test]
    fn etc_is_transient_rejects_invalid_utf8() {
        let err = etc_is_transient(&[0xff, 0xfe]).unwrap_err();
        assert!(matches!(err, SeedError::PrepareRootNotUtf8 { .. }));
    }
}
