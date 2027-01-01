# cfs-dumpfile-oracle oracle image: composefs 0.10.0 mkfs with SHA-512 ids.
#
# Build: podman build -f hack/cfs-dumpfile-oracle.Containerfile -t localhost/composefs-ctl:0.10.0 .
# The tag must match PARITY_ORACLE_IMAGE in crates/naedoko/tests/pipeline_native.rs.
# Test: cargo test -p naedoko --test pipeline_native native_composefs_byte_parity_fixture
# (skip-if-absent when the oracle image is not in the local store).

FROM rust:1.82-bookworm AS builder
RUN cargo install composefs-ctl --version 0.10.0
RUN cargo install composefs --version 0.10.0
COPY <<'EOS' /usr/local/bin/cfs-dumpfile-oracle
#!/bin/sh
# cfs-dumpfile-oracle: build an EROFS image from a composefs dumpfile with SHA-512 object ids.
# Usage: cfs-dumpfile-oracle <dumpfile> <output.erofs>
# Prints the fs-verity SHA-512 digest (128 hex chars) to stdout.
set -eu
DUMPFILE="$1"
OUTPUT="$2"
composefs-ctl mkfs --from-file --format v1 --digest-algo sha512 "$DUMPFILE" "$OUTPUT"
composefs-ctl digest --format v1 "$OUTPUT"
EOS
RUN chmod +x /usr/local/bin/cfs-dumpfile-oracle

FROM debian:bookworm-slim
COPY --from=builder /usr/local/cargo/bin/composefs-ctl /usr/local/bin/composefs-ctl
COPY --from=builder /usr/local/bin/cfs-dumpfile-oracle /usr/local/bin/cfs-dumpfile-oracle
ENTRYPOINT ["/usr/local/bin/cfs-dumpfile-oracle"]
