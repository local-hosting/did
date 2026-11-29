# CI

| Workflow | Role |
| --- | --- |
| [`ci.yml`](workflows/ci.yml) | `yarn check` (+ Swift fixtures on macOS) |
| [`guard-main.yml`](workflows/guard-main.yml) | reject direct pushes to `main` |

Toolchain: [`toolchain.json`](../toolchain.json) — `yarn verify:toolchain` (first step of `yarn check`).