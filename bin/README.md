# bin/

This directory is deprecated.

`naedoko` was originally a shell script. It is now a pure-Go tool
built from [`cmd/naedoko/`](../cmd/naedoko) at the
repository root:

```bash
go build -o naedoko ./cmd/naedoko
```

A `bin/naedoko` script never existed. The shell script was
`bin/bootc-qcow2-builder`. This README exists
only to explain the deprecated layout; it will be removed once the
shell-era tests are fully retired.
