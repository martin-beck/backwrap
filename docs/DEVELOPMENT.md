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
   For host checks, `BACKWRAP_DEV_SCRATCH_ROOT=/private/directory python3
   scripts/dev-check.py` creates a unique disposable Cargo target below an
   existing directory owned by the invoking user with mode 0700 or stricter.
   The caller must prevent all other processes of the same user from changing
   that parent and its ancestors while checks run. Cleanup removes only the
   invocation-created build tree after the check process and its descendants
   have terminated; it preserves the tree on uncertain termination, changed
   identity or cleanup failure. It never removes test evidence, guest images,
   logs, recordings, results or shared targets. Do not put retained evidence
   in the disposable target. SIGKILL or host failure may leave it behind;
   inspect and confirm no process is using it before any manual cleanup.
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

## Local CI runners

The public repository keeps pull-request checks on GitHub-hosted runners.
The separate trusted-main workflow targets two dedicated, individually labelled
local Linux runners, `backwrap-local-01` and `backwrap-local-02`, only after a
push to `main` or a manual dispatch of `main`. It does not execute pull-request
code on the local host. Each runner has its own unprivileged account and
project-local work directory, with the systemd restrictions in
`.github/local-runner-hardening.conf`. The runner account must not have sudo
access. These local checks supplement, rather than replace, the hosted Rust
checks. A compromised trusted branch can still execute code as the runner user;
service hardening is not a security sandbox.

On the designated host, inspect the services with `systemctl status
actions.runner.martin-beck-backwrap.backwrap-local-01.service` and the
corresponding `-02` service. Keep the runner software updated and leave enough
project-volume space for both working directories and the other development
workers. Stop a runner before maintenance and never delete its workspace while
a job is active. Registration tokens and runner credentials must not be copied
into this repository or logs.

## Image qualification guest

`scripts/image-guest-test.sh` takes a kernel image and requires
`BACKWRAP_OVERLAY_MODULE` and `BACKWRAP_BTRFS_MODULE_DIR` to identify the
corresponding compressed modules from the same kernel build. An unreadable
kernel or module fails before the guest is constructed. Module existence does
not establish that a module matches: select and verify the build yourself.
`BACKWRAP_GUEST_MEMORY_MIB` selects guest memory in MiB (default 1024); use a
larger value, such as 2048, if a large initramfs fails to unpack. Set
`BACKWRAP_GUEST_ACCEL=kvm` only when KVM is available. Guest images and logs
are retained under `BACKWRAP_GUEST_TMPDIR`, or `/srv/data/projects` by default.

One comparison of an image fixture on Ubuntu `7.0.0-44-generic` observed
Btrfs extent-buffer warnings during final unmount; the same fixture on Proxmox
`7.0.14-29-pve` with matching modules completed without those warnings. This
is a limited comparison, not a universal kernel requirement or proof that any
warning is harmless. The guest log checker continues to reject these warnings
even when the test result is successful. Preserve the console and investigate
any failure rather than suppressing it. For this observed Ubuntu build, use a
trusted supported kernel and its matching modules that pass the same guest
checks; the Proxmox build above is one tested comparison, not a blanket
recommendation or guarantee for other distributions or versions.

A separate, small same-kernel control exercised a Btrfs loop image, snapshot,
overlay mount, unmount and read-only payload reopen on `7.0.0-44-generic`.
Two runs each of an externally built original module and a module differing by
a Btrfs teardown-ordering change produced extent-buffer warnings only with the
original module. The experimental modules were unsigned and tainted the
disposable guest; their provenance was not independently established from the
distribution binary. This observation is limited to that fixture and does not
establish general durability, kernel compatibility or warning harmlessness. Use
a kernel and matching modules from a trusted supported build, retain the full
guest console and images, and investigate any warnings. Do not substitute an
experimental module or accept a warning as a qualification workaround. The
standalone `scripts/btrfs-teardown-control.sh` applies the same warning gate:
its internal result marker alone is not a successful qualification.

The current coordinator version only supports direct-child worktree paths for
optional execution envelopes, while this environment uses Git-created worktrees
under `/home/martin/.codex/worktrees/<name>/backwrap`. Until upstream supports
that layout, use unbound `handoffctl run` from the state root as above and
verify branch/worktree identity manually. This does not provide the stronger
envelope sandbox or worktree fence. Do not pretend otherwise.
