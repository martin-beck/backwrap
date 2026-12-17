# Design

## Objective

Run arbitrary processes in a transaction-owned environment, using existing
operating-system mechanisms where practical. The framework should make it easy
to create an environment while retaining explicit, extensible controls for
storage, process isolation, policy and external services.

## Guarantee boundary

An operation is rollbackable only when every state change it makes is owned by
the transaction or by an adapter with an appropriate transactional contract.
Rollback cannot retract information, network messages, charges or other
effects already observed outside the transaction. Arbitrary host reads can
disclose sensitive data and can have side effects for special files, devices,
and remote filesystems. Consequently, unrestricted reads and an unconditional
rollback guarantee cannot both be promised for every possible host object.

The runtime must report its actual enforcement and any exceptions, and must
fail closed when a required isolation mechanism is unavailable. Initial work
will prioritize a narrow, honestly documented Linux execution boundary over
claiming a complete general-purpose rollback system.

## Intended components

- A CLI and configuration layer with explicit defaults and actionable errors.
- A transaction lifecycle coordinating storage, processes and checkpoints.
- Pluggable storage and isolation backends using established tools.
- Policy generation and enforcement appropriate to the active backend.
- Optional mediated services for live and replayed external interactions.
- Machine-readable evidence distinguishing supported, unavailable and
  unverified guarantees.

## Validation

Each supported guarantee requires positive and adversarial tests. Tests should
check process descendants, host writes, inherited descriptors, network and IPC,
special files, rollback behavior, failures, and interrupted runs. Live AI-agent
tests and their offline replays are additional integration tests, not a
substitute for these checks.
