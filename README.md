# backwrap

backwrap is an experimental Rust framework for running processes in
rollback-aware execution environments. The design and its current limits are
described in [docs/DESIGN.md](docs/DESIGN.md).

The initial CLI provides `backwrap doctor` and `backwrap doctor --json` to
inspect local prerequisites. It does **not** yet execute commands, enforce a
sandbox, or guarantee that any operation can be rolled back.

Build and test with `cargo build --locked` and `cargo test --locked`.
