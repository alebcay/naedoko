//! Label resolution for the seed.
//!
//! An explicit label on a stanza always wins; this module resolves the
//! label when the stanza has none. The image is the source of truth: a
//! node that already exists there, or a parent of it, supplies the type.
//! Only when the image holds nothing does the build fall back to a
//! default.

use naedoko_stage::Tree;

use crate::SELINUX_TYPE_RE;
use crate::STATEROOT_VAR;
use crate::policy::Policy;

/// Machine-id primitive label for `/var/lib/dbus` and everything below it.
const MACHINE_ID_LABEL: &str = "system_dbusd_var_lib_t";

/// Default type when nothing in the image or the policy answers under `/etc`.
const DEFAULT_ETC_LABEL: &str = "etc_t";

/// Default type when nothing in the image or the policy answers under `/var`.
const DEFAULT_VAR_LABEL: &str = "var_t";

/// Extracts the SELinux type from a `security.selinux` xattr value.
///
/// The value has the form `system_u:object_r:<type>:<level>` with a
/// trailing NUL, as libselinux writes it. The level may carry MLS
/// categories like `s0:c0.c1023`. The value is parsed byte-wise like
/// the anchor (`label.go:23-43`): only the type segment must be valid
/// UTF-8 and match the label regex, so a non-UTF-8 MLS level leaves
/// the node labeled instead of cascading to a weaker answer.
pub fn selinux_type_from_xattr(value: &[u8]) -> Option<String> {
    const PREFIX: &[u8] = b"system_u:object_r:";
    let rest = value.strip_suffix(b"\0")?.strip_prefix(PREFIX)?;
    let idx = rest.iter().position(|&b| b == b':')?;
    let typ = std::str::from_utf8(&rest[..idx]).ok()?;
    if !SELINUX_TYPE_RE.is_match(typ) {
        return None;
    }
    Some(typ.to_string())
}

/// Resolves the SELinux type for a booted-machine path.
///
/// `deploy_usr_etc` is the tree path of the deployment's `/usr/etc`.
/// The lookup order is: the file itself in the image tree, then a
/// specific rule of the image's SELinux policy, then the parent chain
/// mapped into the image, then the policy's subtree-root catch-all
/// rules, then the defaults. A `<<none>>` rule that wins the policy
/// contest skips the catch-alls and the lookup continues at the parent
/// chain. The second return value reports whether the type is a
/// fallback: nothing specific answered, or only the blanket label of the
/// subtree root.
///
/// The machine-id primitive owns the `/var/lib/dbus` subtree: the parent
/// walk stops at the subtree root, so a label on a directory outside the
/// subtree never decides the type of the files inside it.
pub fn resolve_label(
    tree: &Tree,
    target: &str,
    deploy_usr_etc: &str,
    policy: Option<&Policy>,
    is_dir: bool,
) -> (String, bool) {
    let Some((root, suffix, floor)) = classify_target(target, deploy_usr_etc) else {
        return (DEFAULT_VAR_LABEL.to_string(), true);
    };

    // 1. The exact node in the image tree.
    {
        let tp = tree_path(&root, &suffix);
        if let Some(node) = tree.node(&tp)
            && let Some(xattr) = node.xattrs.get("security.selinux")
            && let Some(typ) = selinux_type_from_xattr(xattr)
        {
            return (typ, false);
        }
    }

    // 2. A specific policy rule.
    let mut policy_none = false;
    if let Some(pol) = policy {
        let (typ_opt, specific) = pol.match_with_specific(target, is_dir);
        if specific && let Some(typ) = typ_opt {
            return (typ, false);
        } else if specific {
            // <<none>> won: no lower-priority policy answer may label it.
            policy_none = true;
        }
    }

    // 3. The parent chain: nearest labeled ancestor in the image.
    {
        // Walk suffix upward, stopping at the floor.
        let mut s = suffix.clone();
        while !s.is_empty() && s != floor {
            // Move to parent: strip last component.
            if let Some(idx) = s.rfind('/') {
                if idx == 0 {
                    s = String::new();
                } else {
                    s = s[..idx].to_string();
                }
            } else {
                s = String::new();
            }
            let tp = tree_path(&root, &s);
            if let Some(node) = tree.node(&tp)
                && let Some(xattr) = node.xattrs.get("security.selinux")
                && let Some(typ) = selinux_type_from_xattr(xattr)
            {
                // A type from the subtree root is the blanket label.
                let fell_back = s.is_empty();
                return (typ, fell_back);
            }
        }
    }

    // The machine-id primitive never consults the catch-alls.
    if !floor.is_empty() {
        return (MACHINE_ID_LABEL.to_string(), true);
    }

    // 4. The policy's catch-all rules.
    if !policy_none
        && let Some(pol) = policy
        && let Some(typ) = pol.match_path(target, is_dir)
    {
        return (typ, true);
    }

    // Nothing answered: defaults.
    if target == "/etc" || target.starts_with("/etc/") {
        return (DEFAULT_ETC_LABEL.to_string(), true);
    }
    (DEFAULT_VAR_LABEL.to_string(), true)
}

/// Maps a booted-machine path to its subtree.
///
/// Returns the tree root, the path suffix below it, and the
/// parent-walk floor (empty when there is none). Paths outside `/etc`
/// and `/var` map to nothing; `Load` rejects them, and the caller
/// answers with the default.
fn classify_target(target: &str, deploy_usr_etc: &str) -> Option<(String, String, String)> {
    if target == "/etc" || target.starts_with("/etc/") {
        return Some((
            deploy_usr_etc.to_string(),
            target.strip_prefix("/etc").unwrap_or("").to_string(),
            String::new(),
        ));
    }
    if target == "/var" || target.starts_with("/var/") {
        let floor = if target == "/var/lib/dbus" || target.starts_with("/var/lib/dbus/") {
            "/lib/dbus".to_string()
        } else {
            String::new()
        };
        return Some((
            STATEROOT_VAR.to_string(),
            target.strip_prefix("/var").unwrap_or("").to_string(),
            floor,
        ));
    }
    None
}

/// Joins a subtree root and the suffix below it.
fn tree_path(root: &str, suffix: &str) -> String {
    format!("{root}{suffix}")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use naedoko_stage::Tree;
    use std::collections::BTreeMap;

    const DEPLOY_USR_ETC: &str = "/ostree/deploy/default/deploy/abc.0/usr/etc";

    fn add_labeled(tree: &mut Tree, path: &str, label: &str) {
        let mut xa = BTreeMap::new();
        if !label.is_empty() {
            xa.insert(
                "security.selinux".to_string(),
                format!("system_u:object_r:{label}:s0\0").into_bytes(),
            );
        }
        tree.add_file(
            path,
            std::sync::Arc::from(b"x".as_slice()),
            0o644,
            0,
            0,
            xa,
            None,
        )
        .unwrap();
    }

    fn add_labeled_dir(tree: &mut Tree, path: &str, label: &str) {
        let mut xa = BTreeMap::new();
        if !label.is_empty() {
            xa.insert(
                "security.selinux".to_string(),
                format!("system_u:object_r:{label}:s0\0").into_bytes(),
            );
        }
        tree.add_directory(path, 0o755, 0, 0, xa).unwrap();
    }

    #[test]
    fn selinux_type_from_xattr_cases() {
        let cases: Vec<(&str, &str, Option<&str>)> = vec![
            (
                "valid",
                "system_u:object_r:net_conf_t:s0\0",
                Some("net_conf_t"),
            ),
            (
                "with categories",
                "system_u:object_r:var_lib_t:s0:c0.c1023\0",
                Some("var_lib_t"),
            ),
            (
                "wrong user prefix",
                "unconfined_u:object_r:etc_t:s0\0",
                None,
            ),
            ("missing NUL", "system_u:object_r:etc_t:s0", None),
            ("no level", "system_u:object_r:etc_t\0", None),
            ("empty", "", None),
        ];
        for (name, value, want) in cases {
            let got = selinux_type_from_xattr(value.as_bytes());
            assert_eq!(
                got.as_deref(),
                want,
                "case {name:?}: selinux_type_from_xattr({value:?}) = {got:?}, want {want:?}"
            );
        }
    }

    #[test]
    fn selinux_type_from_xattr_non_utf8_bytes() {
        // The anchor works byte-wise and only the type segment is
        // validated, so a non-UTF-8 MLS level must not leave the node
        // unlabeled.
        let mut level = b"system_u:object_r:etc_t:s0:c".to_vec();
        level.push(0xff);
        level.push(b'\0');
        assert_eq!(
            selinux_type_from_xattr(&level).as_deref(),
            Some("etc_t"),
            "a non-UTF-8 level byte must not fail the whole value"
        );
        // A non-UTF-8 type segment fails the type charset, as in Go.
        let mut typ = b"system_u:object_r:etc".to_vec();
        typ.push(0xff);
        typ.extend_from_slice(b":s0\0");
        assert_eq!(selinux_type_from_xattr(&typ), None);
    }

    #[test]
    fn resolve_label_cases() {
        struct Case {
            name: &'static str,
            build: fn() -> Tree,
            target: &'static str,
            want: &'static str,
            fallback: bool,
        }

        fn build_etc_hosts() -> Tree {
            let mut tree = Tree::new();
            add_labeled(&mut tree, &format!("{DEPLOY_USR_ETC}/hosts"), "net_conf_t");
            tree
        }
        fn build_etc_nm() -> Tree {
            let mut tree = Tree::new();
            add_labeled(
                &mut tree,
                &format!("{DEPLOY_USR_ETC}/NetworkManager"),
                "NetworkManager_etc_t",
            );
            tree
        }
        fn build_var_k3s() -> Tree {
            let mut tree = Tree::new();
            add_labeled(&mut tree, &format!("{STATEROOT_VAR}/lib/k3s"), "var_lib_t");
            tree
        }
        fn build_empty() -> Tree {
            Tree::new()
        }
        fn build_var_root_labels() -> Tree {
            let mut tree = Tree::new();
            add_labeled_dir(&mut tree, STATEROOT_VAR, "var_t");
            add_labeled_dir(&mut tree, &format!("{STATEROOT_VAR}/lib"), "var_lib_t");
            tree
        }
        fn build_etc_root_label() -> Tree {
            let mut tree = Tree::new();
            add_labeled_dir(&mut tree, DEPLOY_USR_ETC, "etc_t");
            tree
        }
        fn build_var_root_only() -> Tree {
            let mut tree = Tree::new();
            add_labeled_dir(&mut tree, STATEROOT_VAR, "var_t");
            tree
        }

        let cases = vec![
            Case {
                name: "etc file inherits its own type",
                build: build_etc_hosts,
                target: "/etc/hosts",
                want: "net_conf_t",
                fallback: false,
            },
            Case {
                name: "etc file inherits the parent type",
                build: build_etc_nm,
                target: "/etc/NetworkManager/system-connections/mgmt.nmconnection",
                want: "NetworkManager_etc_t",
                fallback: false,
            },
            Case {
                name: "var file inherits the skeleton type",
                build: build_var_k3s,
                target: "/var/lib/k3s/config.yaml",
                want: "var_lib_t",
                fallback: false,
            },
            Case {
                name: "etc default",
                build: build_empty,
                target: "/etc/motd",
                want: "etc_t",
                fallback: true,
            },
            Case {
                name: "var default",
                build: build_empty,
                target: "/var/lib/ucore/hostname",
                want: "var_t",
                fallback: true,
            },
            Case {
                name: "machine id fallback",
                build: build_empty,
                target: "/var/lib/dbus/machine-id",
                want: "system_dbusd_var_lib_t",
                fallback: true,
            },
            Case {
                name: "machine id parent fallback",
                build: build_empty,
                target: "/var/lib/dbus",
                want: "system_dbusd_var_lib_t",
                fallback: true,
            },
            Case {
                name: "dbus-broker is not the machine-id subtree",
                build: build_empty,
                target: "/var/lib/dbus-broker/machine-id",
                want: "var_t",
                fallback: true,
            },
            Case {
                name: "machine id ignores labels outside the subtree",
                build: build_var_root_labels,
                target: "/var/lib/dbus/machine-id",
                want: "system_dbusd_var_lib_t",
                fallback: true,
            },
            Case {
                name: "etc subtree-root inheritance counts as fallback",
                build: build_etc_root_label,
                target: "/etc/motd",
                want: "etc_t",
                fallback: true,
            },
            Case {
                name: "var subtree-root inheritance counts as fallback",
                build: build_var_root_only,
                target: "/var/lib/ucore/hostname",
                want: "var_t",
                fallback: true,
            },
        ];

        for tc in cases {
            let tree = (tc.build)();
            let (got, fell_back) = resolve_label(&tree, tc.target, DEPLOY_USR_ETC, None, false);
            assert_eq!(
                got, tc.want,
                "case {:?}: resolve_label({:?}) = {:?}, want {:?}",
                tc.name, tc.target, got, tc.want
            );
            assert_eq!(
                fell_back, tc.fallback,
                "case {:?}: resolve_label({:?}) fallback={fell_back}, want {}",
                tc.name, tc.target, tc.fallback
            );
        }
    }

    #[test]
    fn resolve_label_policy_order() {
        let pol = Policy::new(
            concat!(
                "/etc/.*                 system_u:object_r:etc_t:s0\n",
                "/etc/hostname           system_u:object_r:hostname_policy_t:s0\n",
                "/var/.*                 system_u:object_r:var_t:s0\n",
                "/var/lib/data(/.*)?     system_u:object_r:data_policy_t:s0\n",
            )
            .as_bytes(),
            b"",
            b"",
            b"",
        )
        .unwrap();

        // Exact node beats the policy.
        let mut tree = Tree::new();
        add_labeled(
            &mut tree,
            &format!("{DEPLOY_USR_ETC}/hostname"),
            "hostname_image_t",
        );
        let (got, fell_back) =
            resolve_label(&tree, "/etc/hostname", DEPLOY_USR_ETC, Some(&pol), false);
        assert_eq!(got, "hostname_image_t");
        assert!(
            !fell_back,
            "exact node lost: got {got:?}, fallback={fell_back}"
        );

        // A specific rule beats the parent chain.
        let mut tree = Tree::new();
        add_labeled_dir(&mut tree, &format!("{STATEROOT_VAR}/lib"), "var_lib_t");
        let (got, fell_back) =
            resolve_label(&tree, "/var/lib/data/x", DEPLOY_USR_ETC, Some(&pol), false);
        assert_eq!(got, "data_policy_t");
        assert!(
            !fell_back,
            "specific rule lost: got {got:?}, fallback={fell_back}"
        );

        // A specific labeled ancestor beats the catch-all.
        let (got, fell_back) =
            resolve_label(&tree, "/var/lib/other", DEPLOY_USR_ETC, Some(&pol), false);
        assert_eq!(got, "var_lib_t");
        assert!(
            !fell_back,
            "parent chain lost to the catch-all: got {got:?}, fallback={fell_back}"
        );

        // Only the catch-all answers: the label comes with the fallback flag.
        let (got, fell_back) =
            resolve_label(&tree, "/etc/unknown", DEPLOY_USR_ETC, Some(&pol), false);
        assert_eq!(got, "etc_t");
        assert!(
            fell_back,
            "catch-all missing: got {got:?}, fallback={fell_back}"
        );

        // No policy at all: the defaults.
        let (got, fell_back) = resolve_label(&tree, "/etc/unknown", DEPLOY_USR_ETC, None, false);
        assert_eq!(got, "etc_t");
        assert!(
            fell_back,
            "default missing: got {got:?}, fallback={fell_back}"
        );
    }

    #[test]
    fn resolve_label_none() {
        let pol = Policy::new(
            concat!(
                "/var/lib/excluded(/.*)?  <<none>>\n",
                "/var/lib(/.*)?          system_u:object_r:var_lib_t:s0\n",
            )
            .as_bytes(),
            b"",
            b"",
            b"",
        )
        .unwrap();

        // A shorter-stem specific rule must not answer a <<none>> path.
        let tree = Tree::new();
        let (got, fell_back) = resolve_label(
            &tree,
            "/var/lib/excluded/x",
            DEPLOY_USR_ETC,
            Some(&pol),
            false,
        );
        assert_eq!(got, "var_t");
        assert!(
            fell_back,
            "specific rule answered a <<none>> path: got {got:?}, fallback={fell_back}; want var_t, true"
        );

        // The image's parent chain still answers.
        let mut tree = Tree::new();
        add_labeled_dir(
            &mut tree,
            &format!("{STATEROOT_VAR}/lib/excluded"),
            "excl_t",
        );
        let (got, fell_back) = resolve_label(
            &tree,
            "/var/lib/excluded/x",
            DEPLOY_USR_ETC,
            Some(&pol),
            false,
        );
        assert_eq!(got, "excl_t");
        assert!(
            !fell_back,
            "parent chain lost to <<none>>: got {got:?}, fallback={fell_back}; want excl_t, false"
        );

        // The catch-alls are the policy's own lower-priority answers.
        let pol_catch = Policy::new(
            concat!(
                "/var/lib/excluded(/.*)?  <<none>>\n",
                "/var/.*                 system_u:object_r:blank_t:s0\n",
            )
            .as_bytes(),
            b"",
            b"",
            b"",
        )
        .unwrap();
        let (got, fell_back) = resolve_label(
            &Tree::new(),
            "/var/lib/excluded/x",
            DEPLOY_USR_ETC,
            Some(&pol_catch),
            false,
        );
        assert_eq!(got, "var_t");
        assert!(
            fell_back,
            "catch-all answered a <<none>> path: got {got:?}, fallback={fell_back}; want var_t, true"
        );
    }
}
