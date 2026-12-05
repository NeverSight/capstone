<!--
Copyright © 2024 Rot127 <unisono@quyllur.org>
SPDX-License-Identifier: BSD-3
-->

## Testing cstest

Files to test `cstest` itself are located in `suite/cstest/test`.

CTest runs the YAML suites with `--enabled-archs-only` in partial builds.
The runner counts cases for disabled architectures as skipped. Unknown architecture
names and failing cases for enabled backends still fail the run. An explicit
file or directory passed to `cstest` uses strict mode by default.
