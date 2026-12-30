#!/bin/sh
# check-fuzz-builds.sh — fail if any fuzz workspace does not compile.
#
# Compile check gate. Each crate's fuzz harnesses live in their own
# cargo workspace (crates/*/fuzz). The harnesses are separate crates
# and can only see pub items, so visibility regressions break them
# before the main workspace does. This gate runs cargo check on the
# stable toolchain in each fuzz workspace and fails on any compile
# error.
#
# Skips a fuzz directory that does not exist or has no targets.
# Prints one line per workspace: PASS/FAIL + target count.
#
# Exits non-zero on any FAIL.
set -eu

failed=0
checked=0

for fuzz_dir in crates/*/fuzz; do
	if [ ! -d "$fuzz_dir" ]; then
		echo "check-fuzz-builds: SKIP $fuzz_dir (no directory)"
		continue
	fi
	if [ ! -f "$fuzz_dir/Cargo.toml" ]; then
		echo "check-fuzz-builds: SKIP $fuzz_dir (no Cargo.toml)"
		continue
	fi
	target_count=$(find "$fuzz_dir/fuzz_targets" -maxdepth 1 -name '*.rs' 2>/dev/null | wc -l | tr -d ' ')
	if [ "$target_count" -eq 0 ]; then
		echo "check-fuzz-builds: SKIP $fuzz_dir (no targets)"
		continue
	fi

	set +e
	cargo check --manifest-path "$fuzz_dir/Cargo.toml" 2>&1
	rc=$?
	set -e

	checked=$((checked + 1))
	if [ "$rc" -ne 0 ]; then
		echo "check-fuzz-builds: FAIL $fuzz_dir ($target_count target(s))"
		failed=$((failed + 1))
	else
		echo "check-fuzz-builds: PASS $fuzz_dir ($target_count target(s))"
	fi
done

if [ "$checked" -eq 0 ]; then
	echo "check-fuzz-builds: no fuzz workspaces found"
	exit 0
fi

if [ "$failed" -ne 0 ]; then
	echo "check-fuzz-builds: $failed of $checked workspace(s) failed" >&2
	exit 1
fi

echo "check-fuzz-builds: OK ($checked workspace(s))"
