# backwrap

backwrap is an experimental Rust framework for running processes in
rollback-aware execution environments. The design and its current limits are
described in [docs/DESIGN.md](docs/DESIGN.md).

The initial CLI provides `backwrap doctor` and `backwrap doctor --json` to
inspect local prerequisites. It does **not** yet execute commands, enforce a
sandbox, or guarantee that any operation can be rolled back.

Build and test with `cargo build --locked` and `cargo test --locked`.

`backwrap config template` prints a versioned TOML configuration;
`backwrap config check PATH` validates one. The `auto` Unix-socket strategy
will require Landlock pathname isolation when supported and otherwise a more
restrictive syscall-filter fallback. `landlock` and `seccomp` request one
mechanism explicitly. These are configuration choices for future work, not
implemented enforcement: checking a file does not run or isolate a process.
This setting only selects pathname socket enforcement; abstract sockets,
inherited descriptors and other IPC require separate isolation controls.
