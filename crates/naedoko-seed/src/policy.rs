//! Seed-side file-contexts matcher.
//!
//! This matcher is deliberately separate from the `naedoko-selinux` crate's
//! `selabel_file` port. It ranks matches by longest stem then rank then last
//! order.
//! Divergence from Go: a line that is not valid UTF-8 is dropped whole.
//! Go parses fields from raw bytes, so it keeps a line whose context
//! field holds invalid bytes and drops only a line whose pattern fails
//! to compile. Rules here carry `String`s, so the whole line goes. This
//! is a recorded divergence under the session UTF-8 ruling, not
//! anchor-faithfulness.
//!
//! Divergence from `naedoko-selinux`: a file_contexts line whose pattern
//! fails to compile as a regex is dropped silently here. The selinux crate
//! fails the whole load as `SelinuxError::InvalidRegex`; Go shares the
//! drop, and this crate is a library with no logging channel, so the drop
//! is kept and documented here.

use regex::Regex;

/// One file_contexts rule.
#[derive(Debug, Clone)]
struct FcEntry {
    /// Anchored pattern, compiled as `^(?:pattern)$`.
    re: Regex,
    /// Literal prefix before the first metacharacter.
    stem: String,
    /// SELinux type; `None` marks a `<<none>>` rule.
    typ: Option<String>,
    /// Filetype constraint from the optional flag column.
    constraint: Constraint,
    /// Whether the stem alone names a seeded subtree root.
    catch_all: bool,
    /// Pattern carries no metacharacter at all.
    literal: bool,
    /// Line order; the last entry wins ties.
    order: usize,
}

/// Filetype constraint of a rule, from the optional flag column.
///
/// This tool looks up files and directories only, so every other kind
/// never matches. One enum replaces the mutually exclusive booleans of
/// the anchor's `dirOnly`/`fileOnly`/`never` triple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Constraint {
    /// `-d`: directories only.
    DirOnly,
    /// `--`: regular files only.
    FileOnly,
    /// `-b`, `-c`, `-p`, `-l`, `-s` or unknown: never matches.
    Never,
    /// No flag: any kind.
    Any,
}

impl Constraint {
    /// Reports whether a rule with this constraint applies to the kind.
    fn matches(self, is_dir: bool) -> bool {
        match self {
            Self::Never => false,
            Self::DirOnly => is_dir,
            Self::FileOnly => !is_dir,
            Self::Any => true,
        }
    }

    /// Rank at equal stem length: a constraint that matches the known
    /// mode outranks an unconstrained rule.
    fn rank(self) -> i32 {
        match self {
            Self::DirOnly | Self::FileOnly => 2,
            Self::Never | Self::Any => 1,
        }
    }
}

/// One substitution: aliased prefix to actual prefix.
#[derive(Debug, Clone)]
struct SubRule {
    /// Path prefix presented by lookups.
    alias: String,
    /// Path as named in file_contexts.
    actual: String,
    /// Whether `alias` contains a whole-component `*` wildcard.
    has_wild: bool,
    /// Literal prefix before the `*` when `has_wild` is true.
    prefix: String,
}

/// Parsed SELinux labeling policy of the image.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Main file plus `file_contexts.local`.
    entries: Vec<FcEntry>,
    /// Longest alias first (stable).
    subs: Vec<SubRule>,
}

// ---------------------------------------------------------------------------
// Helpers mirroring policy.go.

/// Reports whether a rule can only blanket a subtree.
fn rule_is_catch_all(pattern: &str, stem: &str) -> bool {
    pattern == stem || pattern.strip_prefix(stem) == Some(".*")
}

/// Reports whether a rule stem names the root of a seeded subtree.
fn stem_is_subtree_root(stem: &str) -> bool {
    matches!(stem, "/" | "/etc" | "/etc/" | "/var" | "/var/")
}

/// Returns the length of the literal prefix before the first metacharacter.
fn stem_end(pattern: &str) -> usize {
    for (i, ch) in pattern.bytes().enumerate() {
        match ch {
            b'.' | b'*' | b'+' | b'?' | b'[' | b']' | b'(' | b')' | b'{' | b'}' | b'|' | b'^'
            | b'$' | b'\\' => return i,
            _ => {}
        }
    }
    pattern.len()
}

/// Parses the optional filetype constraint.
fn parse_fc_flags(flag: &str) -> Constraint {
    match flag {
        "-d" => Constraint::DirOnly,
        "--" => Constraint::FileOnly,
        // -b -c -p -l -s and anything unknown
        _ => Constraint::Never,
    }
}

/// Yields the trimmed non-blank, non-comment lines of `data`.
///
/// Lines that are not valid UTF-8 are dropped whole; see the module
/// rustdoc for the divergence from the anchor. The comment check stays
/// a `starts_with` on the trimmed line, matching the anchor.
fn tolerant_lines(data: &[u8]) -> impl Iterator<Item = &str> {
    data.split(|b| *b == b'\n')
        .filter_map(|b| std::str::from_utf8(b).ok())
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// Parses file_contexts lines into `entries` starting at `start_order`.
///
/// Comment and blank lines are skipped; unparsable lines are skipped without
/// error, except a line whose SELinux type fails the charset check, which
/// returns an error. Returns the next order value.
fn parse_file_contexts_lines(
    data: &[u8],
    entries: &mut Vec<FcEntry>,
    start_order: usize,
) -> Result<usize, crate::manifest::SeedError> {
    let mut order = start_order;
    for line in tolerant_lines(data) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let pattern = fields[0];
        // Rest is everything after the first occurrence of pattern, trimmed.
        let rest = match line.find(pattern) {
            Some(idx) => line[idx + pattern.len()..].trim().to_string(),
            None => continue,
        };
        let mut rest_owned = rest;
        let mut constraint = Constraint::Any;
        if rest_owned.starts_with('-') {
            let flag = rest_owned
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            constraint = parse_fc_flags(&flag);
            // Trim the flag prefix.
            if let Some(stripped) = rest_owned.strip_prefix(&flag) {
                rest_owned = stripped.trim().to_string();
            } else {
                rest_owned = String::new();
            }
        }
        let context_fields: Vec<&str> = rest_owned.split_whitespace().collect();
        if context_fields.is_empty() {
            continue;
        }
        let last = context_fields[context_fields.len() - 1];
        let typ = if last == "<<none>>" {
            None
        } else {
            let ctx_fields: Vec<&str> = last.split(':').collect();
            if ctx_fields.len() < 3 || ctx_fields[2].is_empty() {
                continue;
            }
            let t = ctx_fields[2].to_string();
            if !crate::SELINUX_TYPE_RE.is_match(&t) {
                return Err(crate::manifest::SeedError::InvalidPolicyType { typ: t });
            }
            Some(t)
        };
        let anchored = format!("^(?:{pattern})$");
        // Go compiles RE2 octal escapes; without the flag the regex
        // crate rejects them as backreferences and the rule would be
        // silently dropped.
        let re = match regex::RegexBuilder::new(&anchored).octal(true).build() {
            Ok(r) => r,
            Err(_) => continue,
        };
        let stem = pattern[..stem_end(pattern)].to_string();
        let catch_all = rule_is_catch_all(pattern, &stem) && stem_is_subtree_root(&stem);
        let literal = pattern == stem;
        entries.push(FcEntry {
            re,
            stem,
            typ,
            constraint,
            catch_all,
            literal,
            order,
        });
        order += 1;
    }
    Ok(order)
}

/// Parses a substitution file: one `alias actual` pair per line.
fn parse_subs(data: &[u8], subs: &mut Vec<SubRule>) {
    for line in tolerant_lines(data) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 2 {
            continue;
        }
        let alias_raw = fields[0].to_string();
        let actual = fields[1].to_string();
        let mut has_wild = false;
        let mut prefix = String::new();
        let mut star_idx = None;
        if let Some(star) = alias_raw.find('*') {
            let bytes = alias_raw.as_bytes();
            // `*` must be a whole path component, mirroring libselinux's selabel_subs_init.
            if (star > 0 && bytes[star - 1] != b'/')
                || (star + 1 < bytes.len() && bytes[star + 1] != b'/')
            {
                continue;
            }
            has_wild = true;
            prefix = alias_raw[..star].to_string();
            star_idx = Some(star);
        }
        let alias = if has_wild {
            // star_idx is Some when has_wild is true.
            let idx = star_idx.unwrap_or(alias_raw.len());
            alias_raw[..idx].to_string()
        } else {
            alias_raw.clone()
        };
        subs.push(SubRule {
            alias,
            actual,
            has_wild,
            prefix,
        });
    }
}

// ---------------------------------------------------------------------------
// Public policy API.

impl Policy {
    /// Builds the policy from the main `file_contexts` and companions.
    ///
    /// `main` is the required `file_contexts` content; `local` is
    /// `file_contexts.local`; `subs_dist` is `file_contexts.subs_dist`;
    /// `subs` is `file_contexts.subs`. Empty slices mean the file is absent.
    /// A nil return in Go (empty `main`) is an empty policy that never
    /// matches.
    pub fn new(
        main: &[u8],
        local: &[u8],
        subs_dist: &[u8],
        subs_bytes: &[u8],
    ) -> Result<Self, crate::manifest::SeedError> {
        if main.is_empty() {
            return Ok(Self {
                entries: Vec::new(),
                subs: Vec::new(),
            });
        }
        let mut entries = Vec::new();
        let mut subs = Vec::new();
        let order = parse_file_contexts_lines(main, &mut entries, 0)?;
        if !local.is_empty() {
            parse_file_contexts_lines(local, &mut entries, order)?;
        }
        if !subs_dist.is_empty() {
            parse_subs(subs_dist, &mut subs);
        }
        if !subs_bytes.is_empty() {
            parse_subs(subs_bytes, &mut subs);
        }
        // Longest alias first, like libselinux. Reverse is a zero-cost
        // wrapper; clippy's unnecessary_sort_by enforces the key form.
        subs.sort_by_key(|s| std::cmp::Reverse(s.alias.len()));
        Ok(Self { entries, subs })
    }

    /// Applies the longest matching alias.
    ///
    /// Divergence from Go (`internal/seed/policy.go:200-206`): Go uses a bare
    /// `strings.HasPrefix` without a path-component boundary, so alias
    /// `/var/roothome /root` also rewrites `/var/roothomework/x`. This
    /// implementation enforces the component boundary (`rest.is_empty() ||
    /// rest.starts_with('/')`) and supports the `*` wildcard-component form
    /// that libselinux's `selabel_sub` has, matching `naedoko-selinux`
    /// `apply_subs` (the workspace-internal fix for M7).
    fn substitute(&self, path: &str) -> String {
        for s in &self.subs {
            let consumed = if !s.has_wild {
                if !path.starts_with(s.alias.as_str()) {
                    continue;
                }
                let rest = &path[s.alias.len()..];
                if !rest.is_empty() && !rest.starts_with('/') {
                    continue;
                }
                s.alias.len()
            } else {
                let Some(n) = Self::match_wild(s, path) else {
                    continue;
                };
                n
            };
            let rest = &path[consumed..];
            let rest = if !rest.is_empty() && rest.starts_with('/') && s.actual == "/" {
                &rest[1..]
            } else {
                rest
            };
            return format!("{}{}", s.actual, rest);
        }
        path.to_string()
    }

    /// Matches a wildcard substitution source: a literal prefix plus a `*`
    /// that consumes exactly one non-empty path component.
    fn match_wild(s: &SubRule, path: &str) -> Option<usize> {
        if !path.starts_with(s.prefix.as_str()) {
            return None;
        }
        let after = &path[s.prefix.len()..];
        if after.is_empty() || after.starts_with('/') {
            return None;
        }
        if let Some(idx) = after.find('/') {
            Some(s.prefix.len() + idx)
        } else {
            Some(path.len())
        }
    }

    /// Returns the SELinux type for `path`, or `None` when no rule matches.
    ///
    /// A `<<none>>` rule that wins the contest suppresses lower-priority
    /// answers and also returns `None`.
    pub fn match_path(&self, path: &str, is_dir: bool) -> Option<String> {
        let (typ, _) = self.match_with_specific(path, is_dir);
        typ
    }

    /// Returns the SELinux type and whether the winning rule is specific.
    ///
    /// `Some(type)` with `true` means a specific (non-catch-all) rule
    /// answered; `Some(type)` with `false` means only a subtree-root
    /// catch-all answered; `None` with `true` is a `<<none>>` suppression;
    /// `None` with `false` is no match.
    pub(crate) fn match_with_specific(&self, path: &str, is_dir: bool) -> (Option<String>, bool) {
        if self.entries.is_empty() {
            return (None, false);
        }
        let key = self.substitute(path);
        let matches: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.constraint.matches(is_dir) && e.re.is_match(&key))
            .map(|(idx, _)| idx)
            .collect();
        // Best match: longest stem, then rank, then literal, then last
        // order; orders are unique, so the comparator is a total order.
        let Some(best) = matches.into_iter().max_by(|&a, &b| {
            let (ea, eb) = (&self.entries[a], &self.entries[b]);
            ea.stem
                .len()
                .cmp(&eb.stem.len())
                .then_with(|| ea.constraint.rank().cmp(&eb.constraint.rank()))
                .then_with(|| ea.literal.cmp(&eb.literal))
                .then_with(|| ea.order.cmp(&eb.order))
        }) else {
            return (None, false);
        };
        let best = &self.entries[best];
        (best.typ.clone(), !best.catch_all)
    }

    /// Returns the number of parsed entries.
    ///
    /// Only available in tests; used to verify parsing counts.
    #[cfg(test)]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

/// Loads the image's SELinux policy from the tree.
///
/// Reads the policy selected by `SELINUXTYPE` in
/// `deploy_usr_etc/selinux/config`, or falls back to the first policy
/// directory in the tree preferring `targeted`. Returns `None` when no
/// policy is present. The companions `file_contexts.local`,
/// `file_contexts.subs_dist` and `file_contexts.subs` are loaded
/// alongside the main file.
pub fn load_policy(
    tree: &naedoko_stage::Tree,
    deploy_usr_etc: &str,
) -> Result<Option<Policy>, crate::manifest::SeedError> {
    let read = |p: &str| -> Vec<u8> {
        if let Some(n) = tree.node(p)
            && n.kind == naedoko_stage::NodeKind::File
        {
            return n.content.to_vec();
        }
        Vec::new()
    };

    let mut policy_dir = String::new();

    let cfg = read(&format!("{deploy_usr_etc}/selinux/config"));
    if !cfg.is_empty() {
        for raw_bytes in cfg.split(|b| *b == b'\n') {
            // Anchor-faithful tolerance: skip lines that are not valid UTF-8.
            let Ok(line) = std::str::from_utf8(raw_bytes) else {
                continue;
            };
            if let Some(v) = line.trim().strip_prefix("SELINUXTYPE=") {
                policy_dir = format!("{deploy_usr_etc}/selinux/{}", v.trim());
                break;
            }
        }
    }

    if policy_dir.is_empty() {
        // No config: fall back to a policy directory in the tree.
        // Prefer targeted, the Fedora-family default. Tree paths are
        // sorted, so the first candidate is the fallback unless a
        // targeted policy appears.
        let marker = "/contexts/files/file_contexts";
        let candidates: Vec<String> = tree
            .paths()
            .iter()
            .filter_map(|p| {
                let idx = p.rfind(marker)?;
                if idx == 0 || !p[..idx].contains("/selinux/") {
                    return None;
                }
                Some(p[..idx].to_string())
            })
            .collect();
        policy_dir = candidates
            .iter()
            .find(|d| d.ends_with("/targeted"))
            .or_else(|| candidates.first())
            .cloned()
            .unwrap_or_default();
    }

    if policy_dir.is_empty() {
        return Ok(None);
    }

    let files = format!("{policy_dir}/contexts/files/");
    let main = read(&format!("{files}file_contexts"));
    if main.is_empty() {
        return Ok(None);
    }
    let local = read(&format!("{files}file_contexts.local"));
    let subs_dist = read(&format!("{files}file_contexts.subs_dist"));
    let subs = read(&format!("{files}file_contexts.subs"));

    Ok(Some(Policy::new(&main, &local, &subs_dist, &subs)?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use naedoko_stage::Tree;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    const SEED_TEST_DEPLOY_PREFIX: &str = "/ostree/deploy/default/deploy/abc.0";

    fn new_deploy_tree() -> Tree {
        let mut tree = Tree::new();
        for d in [
            SEED_TEST_DEPLOY_PREFIX,
            &format!("{SEED_TEST_DEPLOY_PREFIX}/etc"),
            &format!("{SEED_TEST_DEPLOY_PREFIX}/usr/etc"),
        ] {
            tree.add_directory(d, 0o755, 0, 0, BTreeMap::new()).unwrap();
        }
        tree
    }

    fn add_file_contexts(tree: &mut Tree, policy_name: &str, typ: &str) {
        let path = format!(
            "{SEED_TEST_DEPLOY_PREFIX}/usr/etc/selinux/{policy_name}/contexts/files/file_contexts"
        );
        let rule = format!("/etc/motd  system_u:object_r:{typ}:s0\n");
        tree.add_file(
            &path,
            Arc::from(rule.into_bytes().into_boxed_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
    }

    // Realistic Fedora-shaped policy (mirrors fcRealistic in policy_test.go).
    const FC_REALISTIC: &str = r#"# comment
/.*                     system_u:object_r:default_t:s0
/etc/.*hostname.*       -- system_u:object_r:hostname_etc_t:s0
/etc/.*                 system_u:object_r:etc_t:s0
/etc/hostname           system_u:object_r:hostname_etc_t:s0
/etc/hosts              -- system_u:object_r:net_conf_t:s0
/etc/(bar|baz)          system_u:object_r:bar_etc_t:s0
/var/.*                 system_u:object_r:var_t:s0
/var/lib/ucore(/.*)?    system_u:object_r:ucore_var_lib_t:s0
/var/lib/data           -d system_u:object_r:data_dir_t:s0
/var/lib/data           system_u:object_r:data_file_t:s0
/var/lib/excluded(/.*)? <<none>>
/var/log/pipe           -p system_u:object_r:pipe_t:s0
/etc/tie                system_u:object_r:literal_t:s0
/etc/tie.*              system_u:object_r:regex_t:s0
"#;

    fn load_realistic(local: &str, subs: &str) -> Policy {
        Policy::new(
            FC_REALISTIC.as_bytes(),
            local.as_bytes(),
            subs.as_bytes(),
            b"",
        )
        .unwrap()
    }

    #[test]
    fn parse_file_contexts() {
        let p = load_realistic("", "");
        assert_eq!(
            p.entry_count(),
            14,
            "entries = {}, want 14 (comment and blank skipped)",
            p.entry_count()
        );
        // Every expected type must answer through a known path, the way
        // the Go test verifies the parsed entries.
        let reps: Vec<(&str, bool, &str)> = vec![
            ("/srv/unknown", false, "default_t"),
            ("/etc/unknown", false, "etc_t"),
            ("/etc/hostname", false, "hostname_etc_t"),
            ("/etc/hosts", false, "net_conf_t"),
            ("/etc/bar", false, "bar_etc_t"),
            ("/var/unknown", false, "var_t"),
            ("/var/lib/ucore/x", false, "ucore_var_lib_t"),
            ("/var/lib/data", true, "data_dir_t"),
            ("/var/lib/data", false, "data_file_t"),
        ];
        for (path, is_dir, want) in reps {
            let got = p.match_path(path, is_dir);
            assert_eq!(
                got.as_deref(),
                Some(want),
                "match({path:?}, dir={is_dir}) = {got:?}, want {want}"
            );
        }
        // Ensure <<none>> produced an empty typ entry but counted.
        assert_eq!(p.match_path("/var/lib/excluded", true), None);
    }

    #[test]
    fn match_realistic() {
        let p = load_realistic("", "");
        let cases: Vec<(&str, bool, Option<&str>)> = vec![
            ("/etc/hostname", false, Some("hostname_etc_t")),
            ("/etc/hosts", false, Some("net_conf_t")),
            ("/etc/unknown", false, Some("etc_t")),
            ("/var/unknown", false, Some("var_t")),
            ("/srv/unknown", false, Some("default_t")),
            ("/var/lib/data", true, Some("data_dir_t")),
            ("/var/lib/data", false, Some("data_file_t")),
            ("/var/log/pipe", false, Some("var_t")),
            ("/etc/hosts2", false, Some("etc_t")),
            ("/etc/hostname2", false, Some("hostname_etc_t")),
            ("/etc/tie", false, Some("literal_t")),
            ("/etc/tie2", false, Some("regex_t")),
            ("/var/lib/excluded", true, None),
            ("/var/lib/excluded/x", false, None),
        ];
        for (path, is_dir, want) in cases {
            let got = p.match_path(path, is_dir);
            assert_eq!(
                got.as_deref(),
                want,
                "match({path:?}, dir={is_dir}) = {got:?}, want {want:?}"
            );
        }
    }

    #[test]
    fn match_subs_aliases() {
        let p = Policy::new(
            b"/root/\\.ssh(/.*)?  system_u:object_r:ssh_home_t:s0\n/var/.*             system_u:object_r:var_t:s0\n",
            b"",
            b"/var/roothome /root\n",
            b"",
        )
        .unwrap();
        assert_eq!(
            p.match_path("/var/roothome/.ssh/authorized_keys", false)
                .as_deref(),
            Some("ssh_home_t")
        );
        assert_eq!(
            p.match_path("/var/lib/other", false).as_deref(),
            Some("var_t")
        );
    }

    #[test]
    fn subs_component_boundary() {
        let p = Policy::new(
            b"/root(/.*)?  system_u:object_r:root_t:s0\n/var/.*  system_u:object_r:var_t:s0\n",
            b"",
            b"/var/roothome /root\n",
            b"",
        )
        .unwrap();
        // Exact alias match still rewrites.
        assert_eq!(
            p.match_path("/var/roothome", false).as_deref(),
            Some("root_t")
        );
        // Component-boundary match rewrites.
        assert_eq!(
            p.match_path("/var/roothome/test", false).as_deref(),
            Some("root_t")
        );
        assert_eq!(
            p.match_path("/var/roothome/sub/file", false).as_deref(),
            Some("root_t")
        );
    }

    #[test]
    fn subs_no_false_prefix() {
        let p = Policy::new(
            b"/root/\\.ssh(/.*)?  system_u:object_r:ssh_home_t:s0\n/var/.*  system_u:object_r:var_t:s0\n",
            b"",
            b"/var/roothome /root\n",
            b"",
        )
        .unwrap();
        // Bare prefix without boundary must not rewrite.
        assert_eq!(
            p.match_path("/var/roothomework/x", false).as_deref(),
            Some("var_t")
        );
        assert_eq!(
            p.match_path("/var/roothomework", false).as_deref(),
            Some("var_t")
        );
    }

    #[test]
    fn subs_wildcard() {
        let p = Policy::new(
            b"/export/home/\\.ssh(/.*)?  system_u:object_r:ssh_home_t:s0\n/.*  system_u:object_r:var_t:s0\n",
            b"",
            b"/home/* /export/home\n",
            b"",
        )
        .unwrap();
        // Wildcard consumes one component: /home/bob/.ssh -> /export/home/.ssh
        assert_eq!(
            p.match_path("/home/bob/.ssh/authorized_keys", false)
                .as_deref(),
            Some("ssh_home_t")
        );
        // Wildcard must consume a non-empty component: /home/ alone does not match.
        assert_eq!(
            p.match_path("/home/.ssh/authorized_keys", false).as_deref(),
            Some("var_t")
        );
        // Wildcard stops before the next slash: only one component is consumed.
        assert_eq!(
            p.match_path("/home/bob/other/file", false).as_deref(),
            Some("var_t")
        );
    }

    #[test]
    fn octal_escape_rule_is_kept() {
        // Go compiles RE2 octal escapes; the rule must stay in the
        // policy instead of being dropped for a compile failure.
        let p = Policy::new(b"/dev/\\0123 system_u:object_r:dev_t:s0\n", b"", b"", b"").unwrap();
        assert_eq!(p.entry_count(), 1, "the octal-escape rule was dropped");
        assert_eq!(p.match_path("/dev/\n3", false).as_deref(), Some("dev_t"));
    }

    #[test]
    fn match_local_overrides() {
        let p = Policy::new(
            b"/etc/motd  system_u:object_r:etc_t:s0\n",
            b"/etc/motd  system_u:object_r:local_motd_t:s0\n",
            b"",
            b"",
        )
        .unwrap();
        assert_eq!(
            p.match_path("/etc/motd", false).as_deref(),
            Some("local_motd_t")
        );
    }

    #[test]
    fn match_mls_levels() {
        let p = Policy::new(
            b"/etc/mls system_u:object_r:mls_t:s0:c0.c255\n",
            b"",
            b"",
            b"",
        )
        .unwrap();
        assert_eq!(p.match_path("/etc/mls", false).as_deref(), Some("mls_t"));
    }

    #[test]
    fn literal_beats_regex_at_equal_stem() {
        let orders = [
            "/etc/tie    system_u:object_r:literal_t:s0\n/etc/tie.*  system_u:object_r:regex_t:s0\n",
            "/etc/tie.*  system_u:object_r:regex_t:s0\n/etc/tie    system_u:object_r:literal_t:s0\n",
        ];
        for fc in orders {
            let p = Policy::new(fc.as_bytes(), b"", b"", b"").unwrap();
            assert_eq!(
                p.match_path("/etc/tie", false).as_deref(),
                Some("literal_t"),
                "file order {fc:?}: match(/etc/tie)"
            );
            assert_eq!(
                p.match_path("/etc/tie2", false).as_deref(),
                Some("regex_t"),
                "file order {fc:?}: match(/etc/tie2)"
            );
        }
    }

    #[test]
    fn match_no_policy() {
        let p = Policy::new(b"", b"", b"", b"").unwrap();
        assert_eq!(p.match_path("/etc/hostname", false), None);
    }

    // Additional coverage ported from Go test intent.

    #[test]
    fn catch_all_subtree_root_detection() {
        // Verify catchAll only for /, /etc, /var roots.
        let p = Policy::new(
            b"/.*     system_u:object_r:default_t:s0\n/etc/.* system_u:object_r:etc_t:s0\n/var/.* system_u:object_r:var_t:s0\n/var/lib/ucore(/.*)? system_u:object_r:ucore_t:s0\n",
            b"",
            b"",
            b"",
        )
        .unwrap();
        // Catch-alls return Some but are not specific; match_with_specific distinguishes.
        let (typ, specific) = p.match_with_specific("/etc/unknown", false);
        assert_eq!(typ.as_deref(), Some("etc_t"));
        assert!(!specific, "/etc/.* should be catch-all (not specific)");
        let (typ, specific) = p.match_with_specific("/var/lib/ucore/x", false);
        assert_eq!(typ.as_deref(), Some("ucore_t"));
        assert!(specific, "ucore rule should be specific");
        let (typ, specific) = p.match_with_specific("/srv/unknown", false);
        assert_eq!(typ.as_deref(), Some("default_t"));
        assert!(!specific, "/.* should be catch-all");
    }

    #[test]
    fn stem_ranking() {
        // Longer stem wins over shorter, regardless of file order.
        let p = Policy::new(
            b"/var/.* system_u:object_r:var_t:s0\n/var/lib/ucore(/.*)? system_u:object_r:ucore_t:s0\n",
            b"",
            b"",
            b"",
        )
        .unwrap();
        assert_eq!(
            p.match_path("/var/lib/ucore/foo", false).as_deref(),
            Some("ucore_t")
        );
        assert_eq!(p.match_path("/var/other", false).as_deref(), Some("var_t"));
    }

    #[test]
    fn rank_constrained_beats_unconstrained() {
        let p = Policy::new(
            b"/var/lib/data -d system_u:object_r:data_dir_t:s0\n/var/lib/data system_u:object_r:data_file_t:s0\n",
            b"",
            b"",
            b"",
        )
        .unwrap();
        assert_eq!(
            p.match_path("/var/lib/data", true).as_deref(),
            Some("data_dir_t")
        );
        assert_eq!(
            p.match_path("/var/lib/data", false).as_deref(),
            Some("data_file_t")
        );
    }

    #[test]
    fn never_rules_skipped() {
        let p = Policy::new(
            b"/var/log/pipe -p system_u:object_r:pipe_t:s0\n/var/.* system_u:object_r:var_t:s0\n",
            b"",
            b"",
            b"",
        )
        .unwrap();
        // -p never matches file or dir lookup, so var_t wins.
        assert_eq!(
            p.match_path("/var/log/pipe", false).as_deref(),
            Some("var_t")
        );
        assert_eq!(
            p.match_path("/var/log/pipe", true).as_deref(),
            Some("var_t")
        );
    }

    #[test]
    fn subs_longest_alias_first() {
        // Longest alias wins (stable sort).
        let p = Policy::new(
            b"/root/\\.ssh(/.*)? system_u:object_r:ssh_t:s0\n/var/.* system_u:object_r:var_t:s0\n",
            b"",
            b"/var/roothome /root\n/var /other\n",
            b"",
        )
        .unwrap();
        // /var/roothome should map to /root, not /other via /var prefix.
        assert_eq!(
            p.match_path("/var/roothome/.ssh/a", false).as_deref(),
            Some("ssh_t")
        );
    }

    #[test]
    fn parse_flags() {
        assert_eq!(parse_fc_flags("-d"), Constraint::DirOnly);
        assert_eq!(parse_fc_flags("--"), Constraint::FileOnly);
        assert_eq!(parse_fc_flags("-p"), Constraint::Never);
        assert_eq!(parse_fc_flags("-b"), Constraint::Never);
        assert_eq!(parse_fc_flags("unknown"), Constraint::Never);
    }

    #[test]
    fn constraint_truth_table() {
        // Pin the enum against the boolean blob it replaces: never
        // matches either kind; dir-only matches directories;
        // file-only matches files; unconstrained matches both.
        assert!(!Constraint::Never.matches(true));
        assert!(!Constraint::Never.matches(false));
        assert!(Constraint::DirOnly.matches(true));
        assert!(!Constraint::DirOnly.matches(false));
        assert!(!Constraint::FileOnly.matches(true));
        assert!(Constraint::FileOnly.matches(false));
        assert!(Constraint::Any.matches(true));
        assert!(Constraint::Any.matches(false));
        // A constraint that matches the known mode outranks an
        // unconstrained rule; never-ranked rules never reach the
        // contest, so they carry the unconstrained rank.
        assert_eq!(Constraint::DirOnly.rank(), 2);
        assert_eq!(Constraint::FileOnly.rank(), 2);
        assert_eq!(Constraint::Never.rank(), 1);
        assert_eq!(Constraint::Any.rank(), 1);
    }

    #[test]
    fn stem_extraction() {
        assert_eq!(stem_end("/etc/hostname"), "/etc/hostname".len());
        assert_eq!(stem_end("/etc/.*hostname.*"), 5);
        assert_eq!(stem_end("/var/lib/ucore(/.*)?"), "/var/lib/ucore".len());
        assert_eq!(stem_end("/etc/tie.*"), "/etc/tie".len());
        assert_eq!(
            stem_end("/var/lib/excluded(/.*)?"),
            "/var/lib/excluded".len()
        );
        assert_eq!(stem_end("/.*"), 1);
    }

    #[test]
    fn none_suppresses_lower_priority() {
        // <<none>> with longer stem must suppress shorter-stem specific rule.
        let p = Policy::new(
            b"/var/lib/excluded(/.*)? <<none>>\n/var/lib(/.*)? system_u:object_r:var_lib_t:s0\n/var/.* system_u:object_r:var_t:s0\n",
            b"",
            b"",
            b"",
        )
        .unwrap();
        assert_eq!(p.match_path("/var/lib/excluded/x", false), None);
        // Ensure shorter rule does NOT answer when longer <<none>> wins.
        let (typ, specific) = p.match_with_specific("/var/lib/excluded/x", false);
        assert_eq!(typ, None);
        assert!(specific, "<<none>> should be specific");
        // But a path outside excluded should still match var_lib_t.
        assert_eq!(
            p.match_path("/var/lib/other", false).as_deref(),
            Some("var_lib_t")
        );
    }

    #[test]
    fn anchoring() {
        // Pattern must match whole path.
        let p = Policy::new(
            b"/etc/hostname system_u:object_r:hostname_t:s0\n/etc/.* system_u:object_r:etc_t:s0\n",
            b"",
            b"",
            b"",
        )
        .unwrap();
        // Exact literal should not match longer path without regex.
        assert_eq!(
            p.match_path("/etc/hostname2", false).as_deref(),
            Some("etc_t")
        );
        assert_eq!(
            p.match_path("/etc/hostname", false).as_deref(),
            Some("hostname_t")
        );
    }

    #[test]
    fn comment_and_blank_skipped() {
        let p = Policy::new(
            b"# comment\n\n/etc/hostname system_u:object_r:a_t:s0\n\n# another\n",
            b"",
            b"",
            b"",
        )
        .unwrap();
        assert_eq!(p.entry_count(), 1);
        assert_eq!(p.match_path("/etc/hostname", false).as_deref(), Some("a_t"));
    }

    #[test]
    fn last_order_tie_break() {
        // Same stem, same rank, same literal -> last order wins.
        let p = Policy::new(
            b"/etc/motd system_u:object_r:first_t:s0\n/etc/motd system_u:object_r:second_t:s0\n",
            b"",
            b"",
            b"",
        )
        .unwrap();
        assert_eq!(
            p.match_path("/etc/motd", false).as_deref(),
            Some("second_t")
        );
    }

    #[test]
    fn load_policy_fallback_prefers_targeted() {
        let mut tree = new_deploy_tree();
        add_file_contexts(&mut tree, "mls", "mls_motd_t");
        add_file_contexts(&mut tree, "targeted", "targeted_motd_t");
        let p = load_policy(&tree, &format!("{SEED_TEST_DEPLOY_PREFIX}/usr/etc"))
            .unwrap()
            .expect("load_policy found no policy");
        let (got, specific) = p.match_with_specific("/etc/motd", false);
        assert_eq!(
            got.as_deref(),
            Some("targeted_motd_t"),
            "the config-less fallback resolved {got:?}, specific={specific}"
        );
        assert!(specific, "expected specific=true for targeted fallback");
    }

    #[test]
    fn load_policy_config_selects_policy() {
        let mut tree = new_deploy_tree();
        add_file_contexts(&mut tree, "mls", "mls_motd_t");
        add_file_contexts(&mut tree, "targeted", "targeted_motd_t");
        let cfg = format!("{SEED_TEST_DEPLOY_PREFIX}/usr/etc/selinux/config");
        tree.add_file(
            &cfg,
            Arc::from(b"SELINUXTYPE=mls\n".as_slice()),
            0o644,
            0,
            0,
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let p = load_policy(&tree, &format!("{SEED_TEST_DEPLOY_PREFIX}/usr/etc"))
            .unwrap()
            .expect("load_policy found no policy");
        let got = p.match_path("/etc/motd", false);
        assert_eq!(
            got.as_deref(),
            Some("mls_motd_t"),
            "the config-selected policy lost: got {got:?}, want mls_motd_t"
        );
    }

    #[test]
    fn malformed_selinux_type_fails_load() {
        let err = Policy::new(
            b"/etc/hostname  system_u:object_r:bad-type!:s0\n",
            b"",
            b"",
            b"",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("bad-type!"),
            "error {err:?} should mention the bad type"
        );
    }
}
