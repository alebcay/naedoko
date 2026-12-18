# bin/

This directory is deprecated.

`bootc-qcow2-builder` was originally a shell script. It is now a pure-Go tool
built from [`cmd/bootc-qcow2-builder/`](../cmd/bootc-qcow2-builder) at the
repository root:

```bash
go build -o bootc-qcow2-builder ./cmd/bootc-qcow2-builder
```

There is no longer a `bin/bootc-qcow2-builder` script. This README exists
only to explain the deprecated layout; it will be removed once the
shell-era tests are fully retired.
