# Oracle image for the composefs digest parity wave: composefs 0.10.0
# (crates.io tarball sha256 4d7e1513…, matching bootc's pins; see
# docs/composefs-parity.md Provenance) plus a dumpfile helper that
# replicates mkcomposefs --from-file with SHA-512 object ids (bootc's
# digest configuration; the CLI hardcodes SHA-256, which is why the
# helper exists instead of a composefs-ctl wrapper script).
#
# Build (the context is hack/, so the helper source is in place):
#   podman build -f hack/cfs-dumpfile-oracle.Containerfile -t localhost/composefs-ctl:0.10.0 hack/
# The tag must match PARITY_ORACLE_IMAGE in crates/naedoko/tests/pipeline_native.rs.
# Test (skip-if-absent when the image is not in the local store):
#   cargo test -p naedoko --test pipeline_native native_composefs_byte_parity
#
# composefs-ctl 0.10.0 requires rustc 1.88 or newer; the rust:1 tag tracks
# current stable and satisfies the floor.
FROM docker.io/library/rust:1
RUN cargo install composefs-ctl --version 0.10.0 --locked --root /usr/local \
 && rm -rf "${CARGO_HOME:-/usr/local/cargo}/registry"
COPY cfs-dumpfile-oracle.rs /tmp/cfs-dumpfile-oracle.rs
RUN mkdir -p /tmp/oracle-helper/src \
 && printf '[package]\nname = "cfs-dumpfile-oracle"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\ncomposefs = { version = "=0.10.0", default-features = false }\nanyhow = { version = "1", default-features = false, features = ["std"] }\n' > /tmp/oracle-helper/Cargo.toml \
 && cp /tmp/cfs-dumpfile-oracle.rs /tmp/oracle-helper/src/main.rs \
 && cd /tmp/oracle-helper && cargo build --release \
 && cp target/release/cfs-dumpfile-oracle /usr/local/bin/ \
 && rm -rf /tmp/oracle-helper "${CARGO_HOME:-/usr/local/cargo}/registry"
ENTRYPOINT ["/usr/local/bin/cfsctl"]
