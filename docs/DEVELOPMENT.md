# Development workflow

Backwrap uses the locally installed Agent Workflow Coordinator. The SQLite
database under `/srv/data/projects/backwrap-state/.runtime` is authoritative;
its Markdown task and status files are generated projections, not writable task
records. The state directory is local only and must not be published to GitHub.
Read its README and `docs/agent-workflow-coordinator.md` for the upstream
contract. Coordinator v0.7.11 requires `PYTHONDONTWRITEBYTECODE=1` on every
invocation until an upstream release fixes its bytecode size scan.

## Task loop

1. Read this guide and `docs/DESIGN.md`. From the state directory, run
   `PYTHONDONTWRITEBYTECODE=1 tools/handoffctl snapshot` and `doctor`, then read
   the full selected task, its plan, dependencies, revision and any checkpoint.
2. Select one open, dependency-ready, unowned task per worker. Claim it with a
   unique owner and a sufficient lease. Use separate branches and worktrees;
   never overlap active work. Heartbeat before expiration and record material
   progress, failures and exact next actions through the coordinator.
3. Use `PYTHONDONTWRITEBYTECODE=1 tools/handoffctl run --owner OWNER AR-NNNN --
   env -C /absolute/product/worktree COMMAND ...` from the state directory for
   every product, Git, review and publication mutation. Verify the explicit
   worktree and branch before every command: unbound execution does not fence
   them. Inspect the task and tool help for current syntax. Never edit task or
   generated status projections directly.
4. Before claiming completion, independently review the complete change and run
   focused tests plus `cargo fmt --all -- --check`,
   `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`,
   `python3 scripts/check_license_headers.py`, and
   `python3 -m unittest discover -s scripts -p 'test_*.py'`. Run guest-only and
   adversarial tests when applicable and report prerequisites and omissions.
5. Publish a clean exact-head PR, obtain independent technical review and green
   applicable branch CI, merge, and verify the merged result. Do not wait for
   main CI before starting unrelated work; investigate and repair failures.
   Bind and accept a valid task specification with reproducible evidence, or
   use the supported best-effort acceptance for a task without a bound spec.
   Release it via `handoffctl`, reconcile, and run doctor. No external signing
   authority is required for development.

## Boundaries

Use Rust and established open-source tools. Source files carry the Huawei
copyright and MIT SPDX header enforced in CI; the project uses the MIT license.
Keep credentials, sensitive output and private user data out of source, logs and
coordination records. Never make system-wide changes without explicit approval.
The local coordination backup and offline recovery procedure is documented in
[`COORDINATION_RECOVERY.md`](COORDINATION_RECOVERY.md).
Use disposable guests for hostile execution and preserve user data. Do not claim
rollback of external network effects, charges, disclosure or unsupported
operations; report actual enforced guarantees and fail closed when required.

The current coordinator version only supports direct-child worktree paths for
optional execution envelopes, while this environment uses Git-created worktrees
under `/home/martin/.codex/worktrees/<name>/backwrap`. Until upstream supports
that layout, use unbound `handoffctl run` from the state root as above and
verify branch/worktree identity manually. This does not provide the stronger
envelope sandbox or worktree fence. Do not pretend otherwise.
