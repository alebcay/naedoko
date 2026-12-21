#!/bin/sh
# check-exec-command.sh — fail if exec.Command appears outside the
# documented allowlist.
#
# Phase 7 hardening gate. The tool is pure Go: no external processes are
# spawned at runtime, except the documented podman/docker "save"
# invocation used to pull registry images (internal/image/extract.go).
# Tests that feature-gate optional host tools must be listed here
# explicitly; every entry must carry a comment explaining why it exists.
# internal/pipeline/synth_e2e_test.go: env-gated (UCORE_IMAGE) Phase 8c
# gate; runs the image's own ostree binary via podman, LookPath-guarded,
# skipped without podman.
#
# Exits non-zero and prints every offending call site.
set -eu

bad=$(grep -rnE 'exec\.Command(Context)?\(' --include='*.go' . \
	| grep -v '^\./third_party/' \
	| grep -v -e '^\./internal/image/extract\.go:' \
	          -e '^\./internal/esp/fat32_test\.go:' \
	          -e '^\./internal/pipeline/synth_e2e_test\.go:' \
	|| true)

if [ -n "$bad" ]; then
	echo "check-exec-command: unexpected exec.Command call site(s):" >&2
	printf '  %s\n' $bad >&2
	echo "the tool must stay pure Go. If a call is intentional, add the file to the allowlist in hack/check-exec-command.sh with a comment." >&2
	exit 1
fi
echo "check-exec-command: OK"
