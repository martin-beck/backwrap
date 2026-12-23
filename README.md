# backwrap

backwrap is an experimental Rust framework for running processes in
rollback-aware execution environments. The design and its current limits are
described in [docs/DESIGN.md](docs/DESIGN.md).

The initial CLI provides `backwrap doctor` and `backwrap doctor --json` to
inspect local prerequisites. It does **not** yet execute commands, enforce a
sandbox, or guarantee that any operation can be rolled back.

Build and test with `cargo build --locked` and `cargo test --locked`.

`backwrap config template` prints a versioned TOML configuration;
`backwrap config check PATH` validates one. Invalid configurations report the
line and Unicode-character column when available without printing source values.
Configuration files must be regular files on Linux and at most 1 MiB in size;
non-Linux configuration-file reading is not yet supported.
The `auto` Unix-socket strategy
will require Landlock pathname isolation when supported and otherwise a more
restrictive syscall-filter fallback. `landlock` and `seccomp` request one
mechanism explicitly. These are configuration choices for future work, not
implemented enforcement: checking a file does not run or isolate a process.
The current Landlock plan requires both pathname and abstract socket controls;
inherited descriptors and other IPC require separate isolation controls.

`backwrap socket-plan` previews which socket mechanism the current kernel and
default configuration would select for an offline workload. Add `--live` to
check live-provider selection or `--config PATH` to use a configuration file.
It does not apply or verify a policy, launch a process, or establish rollback.
The seccomp fallback is deliberately offline-only and blocks outbound sockets.

`backwrap lifecycle-plan` previews transaction handling. State retention is the
default; the configuration can request automatic rollback and select `all` or
`filesystem`. `--rollback all` or `--rollback filesystem` previews an explicit
request, and `--export-result PATH` previews an independent filesystem result
destination. By default a future run will generate a unique independent result
destination and export all filesystem changes; `--export-selection all`
selects that scope explicitly. These are plans only: this build cannot execute, export, or roll
back a transaction, and no path is created or checked. External effects such as
network messages or charges cannot be undone by this plan.

`backwrap rollback-request RECORD --request-file NEW_FILE` records a request
for a record marked quiescent, without deleting anything. Records and request
directories must be trusted. A recorded state is not proof of quiescence, and
no backend currently consumes the request or performs a rollback.
Record input must be a regular file on Linux and at most 16 KiB; non-Linux
record-file reading is not yet supported. Nonblocking acquisition avoids
waiting for FIFO writers, but cannot guarantee device or remote filesystem
operations never stall.

## Experimental adversarial tests

Linux integration tests for the future `backwrap run -- ...` interface are
explicitly ignored until an execution backend exists. Run them manually on a
disposable test host with `cargo test --locked --test adversarial -- --ignored
--test-threads=1`. They currently **fail**, because there is no `run` command;
an ignored test is not evidence that any isolation is enforced.

These tests execute untrusted test processes and probe temporary host files,
Unix sockets and inherited descriptors. Run them only in a dedicated VM or
other disposable environment. The descendant test currently requires the
payload to share the host PID namespace so it can observe the reported PID;
private PID namespaces need a future host-PID lifecycle interface before that
test is meaningful. It also intentionally passes a controlled inherited socket,
so it must be adapted to a test-only IPC channel if the backend closes all
inherited descriptors. The namespace case also requires the `unshare` executable and a
host where unprivileged user namespaces actually work. The initial cases do
not establish a comprehensive security or rollback guarantee. A future backend
may need test-specific configuration to expose the controlled host paths while
keeping them isolated, and must preserve the test payload's environment and
standard output so that execution can be verified.

The host pathname socket cases use a temporary directory under `HOME` (outside
`/run`). Positive local IPC, external datagram `sendmsg`, abstract sockets and
inherited descriptors are exercised separately. The io_uring case tests only a
policy that explicitly denies `io_uring_setup`; it first requires the host to
allow setup and does not establish that every io_uring operation is mediated.
A backend that permits io_uring needs operation-level tests for its actual
policy instead of treating this test as a required design choice.
The descriptor-transfer and descendant probes are **proposals**, not tests that
the normal default runtime is expected to pass. The former needs a future
test-only broker injected inside the transaction that can pass a deliberately
controlled host descriptor without opening general host IPC. The latter needs
a test-only child lifecycle observation channel (or pidfd) that does not
require forwarding an arbitrary inherited descriptor or sharing the host PID
namespace. Neither test-only facility is implemented or should weaken normal
policy. Until then, these ignored fixtures express desired adversarial scenarios
but do not validate them.

For a separate Linux kernel capability probe, run
`python3 tests/landlock_socket_probe.py` in a disposable environment. It
requires Landlock ABI 9 or newer and tests host and domain-local Unix sockets.
It probes the kernel directly; it does not test backwrap enforcement.
Other active security modules may also affect probe results; the checks do not
prove that Landlock alone caused a denial.
