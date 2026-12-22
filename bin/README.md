# bin/

This directory is deprecated.

`naedoko` was originally a shell script. It is now a pure-Go tool
built from [`cmd/naedoko/`](../cmd/naedoko) at the
repository root:

```bash
go build -o naedoko ./cmd/naedoko
```

There is no longer a `bin/naedoko` script. This README exists
only to explain the deprecated layout; it will be removed once the
shell-era tests are fully retired.
