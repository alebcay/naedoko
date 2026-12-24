#!/bin/sh
# check-ordered-collections.sh — fail if HashMap or HashSet appears
# under crates/*/src.
#
# Determinism gate. Emitted disk bytes must not depend on hash
# iteration order, so the crates use BTreeMap, BTreeSet and Vec only.
# The scan covers every *.rs file under crates/*/src, comments
# included: a stray mention fails the gate too.
#
# Exits non-zero and prints every offending line.
set -eu

bad=$(grep -rnE '\b(HashMap|HashSet)\b' --include='*.rs' crates/*/src \
	|| true)

if [ -n "$bad" ]; then
	echo "check-ordered-collections: banned unordered collection(s):" >&2
	printf '%s\n' "$bad" | sed 's/^/  /' >&2
	echo "use BTreeMap, BTreeSet or Vec. If a crate needs an exception, record the reason and add the site to the allowlist in hack/check-ordered-collections.sh." >&2
	exit 1
fi
echo "check-ordered-collections: OK"
