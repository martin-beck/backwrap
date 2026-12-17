# backwrap

backwrap is an experimental Rust framework for running processes in
rollback-aware execution environments. The design and its current limits are
described in [docs/DESIGN.md](docs/DESIGN.md).

The initial CLI provides `backwrap doctor` and `backwrap doctor --json` to
inspect local prerequisites. It does **not** yet execute commands, enforce a
sandbox, or guarantee that any operation can be rolled back.

Build and test with `cargo build --locked` and `cargo test --locked`.

## Experimental adversarial tests

Linux integration tests for the future `backwrap run -- ...` interface are
explicitly ignored until an execution backend exists. Run them manually on a
disposable test host with `cargo test --locked --test adversarial -- --ignored
--test-threads=1`. They currently **fail**, because there is no `run` command;
an ignored test is not evidence that any isolation is enforced.

These tests execute untrusted test processes and probe temporary host files,
Unix sockets and inherited descriptors. Run them only in a dedicated VM or
other disposable environment, with permission to inspect same-user processes
in `/proc`. The namespace case also requires the `unshare` executable and a
host where unprivileged user namespaces actually work. The initial cases do
not establish a comprehensive security or rollback guarantee. A future backend
may need test-specific configuration to expose the controlled host paths while
keeping them isolated, and must preserve the test payload's environment and
standard output so that execution can be verified.
