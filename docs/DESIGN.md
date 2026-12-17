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

## Overlay layer prototype

The Linux storage API can prepare private upper and work directories and
discard their contents. It does not mount OverlayFS, start or stop processes,
create snapshots, enforce policy, or prove that a rollback has happened. The
caller must use a trusted parent directory, keep the transaction directory
inaccessible to the workload, terminate all users, and unmount every associated
mount before discard. Concurrent modification by a same-user process is outside
this prototype's trust boundary. Cleanup must run in the owning user namespace
or with equivalent access to kernel-created overlay work directories; otherwise
it can fail with permission denied. Cleanup rejects mount traversal using openat2
and reports failures; systems lacking openat2 cannot discard through this API.
An unsuccessful discard may have already deleted some entries. It retains the
transaction handle so the caller can fix the cause and retry; it is not an
atomic rollback or an evidence-preservation mechanism.
There is deliberately no command-line exposure or full-sandbox guarantee yet.

## Pathname Unix-socket primitive

On Linux with Landlock ABI 9 or later, the pathname primitive denies connection
and addressed datagram delivery to socket servers created outside its domain,
while permitting servers created inside the domain. It installs no host path
allow-rules. Apply it only in a dedicated single-threaded launcher after closing
untrusted descriptors. It neither revokes preexisting connections nor limits
abstract sockets, other IPC, network access, devices, or filesystem writes.
It is not a sandbox and does not provide rollback. The selected backend must
actually be installed before launching a process.

## Socket policy planning

The standalone selector consumes a caller-supplied Landlock ABI probe, fallback
availability and offline/live requirement. Auto chooses Landlock at ABI 9 or
newer; on an unsupported host it can choose seccomp only for offline execution.
A failed or invalid probe is an error, not permission to fall back. Explicit
Landlock never falls back, and explicit seccomp rejects live execution. A
launcher must report the choice and abort if the chosen policy cannot be applied;
this selector does not implement policy application, launching or rollback.
