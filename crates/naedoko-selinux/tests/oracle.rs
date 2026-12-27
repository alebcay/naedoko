#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(missing_docs)]

use std::collections::BTreeMap;
use std::env;
use std::fs;

use naedoko_selinux::{Kind, Labeler};

/// Env-gated oracle test ported from `internal/selinux/oracle_test.go`.
///
/// Runs only when `SELINUX_FCONTEXTS`, `SELINUX_ORACLE` and
/// `SELINUX_PATHS` are all set and non-empty; absent or empty variables
/// cause a skip, not a failure. The test builds a `Labeler` from the
/// named `file_contexts` file and compares lookup results for each path
/// in `SELINUX_PATHS` against the recorded `matchpathcon` output in
/// `SELINUX_ORACLE`.
///
/// Optional files `SELINUX_HOMEDIRS`, `SELINUX_LOCAL`,
/// `SELINUX_SUBS` and `SELINUX_SUBS_DIST` are read when set and
/// non-empty, mirroring the Go test.
///
/// Oracle format: `path<TAB>context` per line.
/// Paths format: `D|F|L<TAB>path` per line, where `D` is directory,
/// `F` is regular file and `L` is symlink, matching the Go `kindOf` map.
#[test]
fn labeler_matches_matchpathcon() {
    let fc_path = env::var("SELINUX_FCONTEXTS").unwrap_or_default();
    let oracle_path = env::var("SELINUX_ORACLE").unwrap_or_default();
    let paths_path = env::var("SELINUX_PATHS").unwrap_or_default();

    if fc_path.is_empty() || oracle_path.is_empty() || paths_path.is_empty() {
        eprintln!(
            "SKIP: set SELINUX_FCONTEXTS, SELINUX_ORACLE and SELINUX_PATHS (see oracle_test.go)"
        );
        return;
    }

    // Helper to read optional env-gated files.
    let read_optional = |env_name: &str| -> Vec<u8> {
        if let Ok(p) = env::var(env_name)
            && !p.is_empty()
        {
            return fs::read(&p).unwrap_or_else(|e| panic!("read {} ({}): {e}", env_name, p));
        }
        Vec::new()
    };

    let fc_data =
        fs::read(&fc_path).unwrap_or_else(|e| panic!("read SELINUX_FCONTEXTS ({}): {e}", fc_path));
    let homedirs_data = read_optional("SELINUX_HOMEDIRS");
    let local_data = read_optional("SELINUX_LOCAL");
    let subs_data = read_optional("SELINUX_SUBS");
    let subs_dist_data = read_optional("SELINUX_SUBS_DIST");

    let labeler = Labeler::new(
        &fc_data,
        &homedirs_data,
        &local_data,
        &subs_data,
        &subs_dist_data,
    )
    .unwrap_or_else(|e| panic!("Labeler::new: {e}"));

    // Oracle: path -> expected context
    let oracle_raw = fs::read_to_string(&oracle_path)
        .unwrap_or_else(|e| panic!("read SELINUX_ORACLE ({}): {e}", oracle_path));
    let mut want: BTreeMap<String, String> = BTreeMap::new();
    for (lineno, line) in oracle_raw.lines().enumerate() {
        // Allow empty lines? Go does not; we skip them to be tolerant.
        if line.is_empty() {
            continue;
        }
        let (path, ctx) = line
            .split_once('\t')
            .unwrap_or_else(|| panic!("oracle line {} without a tab: {:?}", lineno + 1, line));
        want.insert(path.to_string(), ctx.to_string());
    }

    // Paths file.
    let paths_raw = fs::read_to_string(&paths_path)
        .unwrap_or_else(|e| panic!("read SELINUX_PATHS ({}): {e}", paths_path));

    let mut mismatches: Vec<String> = Vec::new();
    let mut n = 0usize;

    for (lineno, line) in paths_raw.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let (kind_ch, path) = line
            .split_once('\t')
            .unwrap_or_else(|| panic!("paths line {} malformed: {:?}", lineno + 1, line));
        if kind_ch.len() != 1 {
            panic!("paths line {} malformed: {:?}", lineno + 1, line);
        }
        let kind = match kind_ch.as_bytes()[0] {
            b'D' => Kind::Dir,
            b'F' => Kind::Reg,
            b'L' => Kind::Lnk,
            other => panic!(
                "unknown kind {:?} in paths line {}: {:?}",
                other as char,
                lineno + 1,
                line
            ),
        };
        let expected = match want.get(path) {
            Some(v) => v,
            None => {
                mismatches.push(format!("{path}: no oracle entry"));
                continue;
            }
        };

        let got = labeler
            .lookup(path, kind)
            .unwrap_or_else(|e| panic!("lookup({path:?}, {kind:?}): {e}"));

        match got {
            None => {
                // Treat <<none>> in oracle as expecting no match.
                if expected != "<<none>>" {
                    mismatches.push(format!("{path} ({kind:?}): got <none>, want {expected}"));
                }
            }
            Some(ctx) => {
                if expected == "<<none>>" {
                    mismatches.push(format!("{path} ({kind:?}): got {ctx}, want <<none>>"));
                } else if ctx != *expected {
                    mismatches.push(format!("{path} ({kind:?}): got {ctx}, want {expected}"));
                }
            }
        }
        n += 1;
        if mismatches.len() >= 25 {
            break;
        }
    }

    for m in &mismatches {
        eprintln!("mismatch: {m}");
    }
    if !mismatches.is_empty() {
        panic!(
            "oracle: {} mismatches (showing first 25) out of {n} paths",
            mismatches.len()
        );
    }
    // Success log mirrors Go's t.Logf.
    eprintln!("oracle: {n}/{n} paths match matchpathcon exactly");
}
