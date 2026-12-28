# Design

The diagnostic storage-manager parent retains the transferred mounted root and
observes the manager mount namespace through one verified procfs descriptor.
It checks the unreaped child pidfd around each observation and compares the
observed target with the transferred root, including mount identity. Received
handles remain available on a later failure or after manager death. These are
sequential observations, not an atomic snapshot, authenticated mount, launch
authorization, or proof of quiescence. The caller must protect procfs, paths,
namespace and exclusive wait ownership. The namespace handle does not retain
the manager journal lock; independent recovery remains required after death.

A separate managed diagnostic mode can adopt an outer-held journal lock over a
private channel, acknowledge adoption and wait for a separate preparation gate.
The caller must first arrange independent guardian custody of the same lock,
manager identity and cgroup, exclude all other journal writers and fence them
before reconciliation. A duplicate flock description does not serialize its
holders. A failed transfer or acknowledgement is ambiguous and never retried;
the caller retains authority and must fence the manager. This preliminary mode
does not itself establish guardian custody, authenticate its channel, authorize
execution or implement crash recovery.

A separate initialized-manager mode accepts an already initialized preparing
journal only at the expected initial sequence and rejects any unresolved
transition. It adopts the transferred lock without publishing another initial
record. The launcher must establish durable initialization and cgroup binding,
guardian custody and exclusive writer fencing before handoff; observations of
the journal do not prove these obligations. This mode does not connect the
guardian or independently establish recovery authority.

The retained guarded manager exposes a single gated workspace preparation
operation for future runtime composition. It checks retained guardian and
watchdog observations before and after the existing manager preparation;
the checks are sequential and do not prove continuous custody. Errors retain
the manager, journal and cgroup, and even a premature call consumes the
single attempt. This operation does not authorize an owner intent, payload,
recovery or cleanup. Protected paths, exclusive writers and independent
failure recovery remain caller obligations.

A guarded diagnostic can retain a private responder for a no-journal owner,
connect it to the prepared manager and attempt one bounded intent exchange.
It requires successful preparation and point-in-time watchdog and custodian
observations, retains process identities on failure, and refuses a retry. A
partial transfer or missing response is unresolved even if publication may
already have occurred. An absolute deadline bounds the individual protocol
waits, not arbitrary kernel scheduling or filesystem operations. The caller
must authenticate every peer, protect journal aliases and all inherited
descriptors, exclude and fence every writer, and retain independent recovery.
Neither a successful reply nor any of these observations authorizes payload
execution, proves continuous custody, or establishes a recovery protocol.

A guarded manager may retain a trusted worker placed in its retained cgroup
with the manager namespace and root descriptors inherited. Both the worker
setup channel and helper execution gate remain closed; this stage never starts
a helper or payload. The worker has not entered or verified the mount while
blocked, and its setup timeout may cause it to exit. Spawn precedes cgroup
placement and requires an authenticated worker that obeys the setup protocol.
An after-spawn error retains even an unidentified worker for bounded fencing;
launcher death and independent custodian coverage are not yet solved.
The gated manager worker can forward a byte-preserving argument vector to its
restricted helper without shell expansion. A disposable guest observes the
helper command line while its execution gate is closed; this does not prove
payload execution, full isolation, durable custody or crash recovery. Invalid
NUL-containing and oversized arguments fail before a worker is started.

A guarded manager can make one caller-protected release attempt after observing
the exact nested helper stopped at its gate and confirming the active journal
publication. A disposable guest exercises a real restricted payload in the
retained workspace. Release is not execution evidence, and liveness checks do
not establish continuous custody; a write failure or participant death is
ambiguous and requires independent fencing and recovery. The caller must
authenticate participants and protect all paths, descriptors and wait ownership.
This internal step does not implement a production execution command, restart
recovery, result export or a complete rollback guarantee.

After a confirmed gate write, a one-shot exec observer can check the retained
custodian, watchdog, manager, owner and worker while awaiting the nested
helper’s kernel exec event. The tracee remains stopped for explicit detach.
Errors leave the trace and manager with the caller for reconciliation; a
failed release write cannot be treated as confirmation. The observations are
sequential, can race later death, and do not authenticate the executable or
establish initialization, continuous custody, cleanup or full recovery.

A caller-protected composition combines gate observation, one release attempt
and exec observation under a shared deadline. It reports the failed stage and
leaves the trace stopped on success or retained for recovery on failure. A
release error remains ambiguous even when the write might have taken effect.
The caller still owns authentication, tracing, independent recovery and all
cleanup; this is not a production command or a complete isolation guarantee.

The caller-protected real owner launch can now retain its launch authority
while observing a payload outcome, and on observed guardian death transfer the
same authority to `GuardianOwnerRecovery` and fence the exact owner. A timeout,
owner death, malformed reply or failed handoff returns retained launch state;
both individual fencing outcomes must be inspected. This continuation does
not reconcile interrupted journal writes, prove mount quiescence, clean up, or
provide authenticated management or restart recovery. Its caller must protect
all handles, exclude competing waiters and preserve independent recovery.

The internal owner launcher asks its guardian to retain a pidfd for the outer
launcher as well as the owner, including while its journal handoff is pending.
If either exits, the guardian attempts to kill
the exact owner, terminate the protected payload cgroup and retain the journal
without publishing a result. An interrupted owner may have left an
ambiguous journal write; separate reconciliation, storage and mount quiescence,
and recovery if the guardian dies are still required. This is not restart
recovery, automatic rollback, or a production isolation guarantee.

A caller can optionally prebind and protect a Unix listener and pass it through
the gated owner handoff to that guardian. After a monitored owner or launcher
exit, the guardian attempts fencing, retains its journal, cgroup and owner
handles, and serves a bounded version-one read-only status snapshot to clients.
It reports the observed journal head, cgroup population at fencing, fencing result and
`recovery_authorized: false`; an incomplete observation reports unavailable.
The caller must protect the path and authenticate clients and the guardian: the
socket itself provides no authority. A status cannot establish that publication
was durable, the namespace is unmounted, or any cleanup or rollback is safe.
Failed handoffs and monitoring errors may still retain authority without a
status service. The listener does not transfer a lock or survive guardian death.

A disposable guest exercises launcher death after a real nested payload has
started and the journal reached Active. Its independent custodian fences the
known writers and cgroup before transferring retained journal handles; the
fixture then records ExecutionUnknown. This covers one protected fixture, not
authentication, unknown writers, restart recovery, or storage quiescence.
The optional credential-observing handoff receives kernel-reported sender
credentials on the same datagram as the descriptor bundle. Credentials must be
enabled before sending and rejected bundles retain all installed descriptors.
A privileged sender may supply credentials: matching them does not establish
sender authenticity, writer exclusion, or authority to recover.

A retained recovery owner can bind the adopted journal to a cgroup and five
individually retained writer identities. Its single recovery attempt checks the
journal association, observes all identities exited and requires an empty
cgroup before recording ExecutionUnknown. Observation failures retain the
handles and may be rechecked; a journal publication attempt cannot be retried.
This does not authenticate the handles, establish
that the writer list is complete, prevent migration, establish mount quiescence
or survive failure of the outer recovery owner. Those remain independent caller
obligations; this is not production recovery or permission to clean up.
The custodian now sends the journal, retained cgroup and known writer pidfds
together in one versioned datagram after its fencing attempt succeeds. The
receiver retains every installed descriptor on malformed or mismatched input.
The custodian status reports whether this datagram was not attempted, sent,
or failed. Sent means only that the local socket accepted the datagram, not
that the recipient received or adopted it; a failed send retains custody and
is not retried automatically. The launcher can still be alive when the bundle
arrives, so the recovery owner checks every retained identity before its one
publication attempt and may recheck a transient liveness observation.
The transfer is not authentication, proof that all writers are represented,
or a restart-safe recovery service; sender and path protection remain required.
An experimental separate receiver can compare sender credentials to a retained
live pidfd, inspect journal/cgroup association and retain the whole bundle even
when validation fails. Its observation status is not a gate grant. Privileged
senders can forge credentials and same-user host processes remain trusted; the
receiver has no independent death supervision, exclusive writer protocol,
restart recovery or mount-quiescence guarantee. It is not a production owner.

The internal transaction-owner launcher now retains a dedicated owner process,
sole preparation gate, journal, cgroup and guardian handles. It permits its
one-shot gate release only after both journal handoffs acknowledge and the
guardian is observed alive. Its internal owner retains the adopted journal but
does not yet prepare storage or launch a payload. Trusted executable identity,
protected paths, exclusive wait ownership, independent recovery, process and
mount quiescence remain caller obligations; guardian liveness is only a
point-in-time observation. This is not a production sandbox or rollback guarantee.

The gated helper also provides a `trusted-copy` launch mode for a trusted
tool and protected paths. This mode installs no sandbox policy and requires a
gate; it is not an isolation boundary. The dedicated worker can reuse the
watchdog and cgroup lifecycle, but callers must independently protect placement
and migration, retain recovery authority, and confirm complete cleanup before
syncing or unmounting storage. The mode does not bind a mount to an image and
does not provide crash-safe recovery or image-copy integration.

The internal `backwrap-copy-supervisor` executable supplies dedicated watchdog
and worker processes for this existing protocol. It requires a trusted outer
owner, an independently retained recovery authority, protected cgroup and
paths, exclusive child waits and private channels. It performs no isolation or
mount-to-image verification; its result does not authorize storage cleanup.
The owner must keep image and mount state alive and independently establish
quiescence. It is not yet wired into the result image owner or the run command.

The internal `backwrap-fixture-supervisor` also has an explicit
`restricted-watchdog` mode that uses the existing gated worker with mandatory
capability reduction and the experimental offline-restricted syscall filter.
It fails if that setup fails and does not fall back to the less restrictive
fixture mode. This is only a controlled-fixture building block: it does not
establish filesystem, namespace, process or network containment, and must not
be treated as a production sandbox or rollback guarantee.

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

## Lifecycle requests and future export

### Trusted-source image exporter contract

The first usable image exporter is a trusted-caller component, not a sandbox
or a recovery authority. Its input is a protected, stable, quiescent merged
directory and a distinct protected destination. The initial result format is an
ext4 image containing the complete supported merged tree; an OverlayFS upper
directory alone is not a result. The caller must prevent new writers, mount
changes, aliases and replacement of paths or descriptors throughout export.
Automatic export after an arbitrary process requires the runtime to establish
those conditions and retain independent recovery authority first.

The initial supported tree consists of regular files and directories whose
content, ownership, permissions, nanosecond modification times, hard links,
sparse extents and visible extended attributes can be compared completely.
Symlinks and special objects are rejected as incomplete by the descriptor-based
comparator; ACL semantics and invisible attributes are not generally proven.
Unsupported or unobservable properties, comparison limits, missing privileges,
and mismatches must fail export rather than be represented as a successful
complete result. Limits and required host tools must be explicit inputs.

The initial retained export owner can format a stage, bind it to a loop
device and retain a mount path, returning the device on rejected attachment
and retaining mount or device state after a failed cleanup operation. These
are explicit trusted-caller operations, not
proof of quiescence or completed kernel autoclear. Dropping the owner can
request loop autoclear and does not unmount. The owner also retains a trusted
copy supervisor and prevents unmount while that handle remains attached; it
does not prove source or destination path association, quiescence or recovery
after owner death. It can compare a caller-protected read-only loop view against
the retained source, then publish the same inspected image without replacement;
uncertain directory sync prevents an automatic retry. The caller must establish
quiescence, view identity and protected paths independently. Inspection also
requires a successful supervised copy observation; each new copy attempt
invalidates the previous observation. A successful observation does not prove
correct copy paths, complete metadata fidelity, quiescence or crash recovery.
Before a copy starts, the owner compares the source and destination paths to
its retained directory handles using live mount and inode observations. The
trusted-copy protocol passes those directory handles across the watchdog,
worker and exec helper, and rsync addresses them through trusted procfs. This
pins the selected directories even if their names are replaced after launch;
it does not protect their contents, prevent mount changes, authenticate the
executable or cgroup path, or establish quiescence. The caller must protect
procfs, the mount namespace, the directories and all aliases throughout use.
The requested copy cgroup path is also compared to the retained cgroup handle
before spawning; this does not protect it from replacement or migration.
This is not yet a complete runtime exporter or crash-recovery mechanism.
For controlled fixtures, a borrowed adapter checks that the export source is
the retained fixture merged root and keeps the teardown owner borrowed
through inspection and publication. This observation does not establish
quiescence, prevent owner death or authenticate the copy command paths.

One retained owner must carry the source, stage, formatter, loop device, mount,
copy supervisor and recovery handles across create, format, attach, copy,
quiesce, unmount, sync, read-only reopen, comparison and no-replace publication.
Each failure must preserve the stage and relevant authority for diagnosis; an
indeterminate publication is not a definite failure or permission to retry.
The read-only view must correspond to the same staged image subsequently
published, and writable aliases must remain excluded. Dropping an owner must
not be presented as successful cleanup. No automatic rollback or transaction
discard may follow a failed or incomplete export.

Qualification must exercise the actual owner on a disposable filesystem,
including a successful reopened image and failure paths for formatter and copy
timeouts, unsupported or mismatched data, nested mounts, sparse files, name
collisions, sync errors, busy unmount and interruption. Evidence must distinguish
the tested environment and observed behavior from crash or power-loss safety.

The versioned configuration defaults to retention and can request automatic
rollback, select all supported transaction-owned state classes or filesystem
state, and specify a result-export destination and selection. Export is requested
by default, includes all filesystem changes, and uses a newly generated unique
independent destination if none was specified. `lifecycle-plan` only displays
these requests; no transaction store, export, rollback execution, or execution
backend exists. The destination is neither checked nor created by preview.
The standalone `rollback-request` command can write a new durable request from
a trusted record marked quiescent, but the record is not proof of quiescence
and no consumer or destructive operation exists yet. The caller must protect
record and request directories against untrusted writers. Requests are staged
and synced before atomic no-replace publication; a failed parent-directory sync
after publication is reported as ambiguous and must be inspected before retry.

A future backend must make transitions explicit: active, quiescing, quiescent,
exporting, retained or rollback-in-progress, and rolled-back or failed. It must
confirm the launched process and all owned descendants have exited and mounts
are quiescent before inspecting or removing state; the initial process exit alone
is not sufficient. It must durably complete export before automatic rollback;
failed cleanup is not a successful rollback. An exported filesystem result must
be independently retained outside transaction-owned storage, fully materialized
and verified before rollback starts, and never silently overwritten. A failed
or partial export must not trigger automatic deletion. The default export
includes all transaction filesystem changes; narrowing the selection is an
explicit future option. A backend must reject
unsupported classes, unsafe or overlapping destinations, and unverified state
rather than expanding scope or guessing. None of this reverses information
disclosure, network effects, external services, or other non-owned changes.

## Validation

The Linux result-image publication primitive accepts a caller-verified,
quiescent regular file in a protected directory and atomically renames it to a
new name without replacement. It syncs the file and then the directory; a
post-rename sync error is reported as ambiguous and requires inspection. The
caller must protect paths and exclude aliases, independently construct and
verify the image, and keep it outside transaction-owned state. The primitive
does not create or validate images, prove ownership or quiescence, authorize
rollback, or establish power-loss durability.
An independent staging primitive creates a unique file with mode at most 0600 in a
caller-protected, disjoint directory and deliberately leaves it on drop. It
does not populate, verify or publish an image, or prove that its directory is
disjoint from transaction storage. A restrictive process umask may prevent
later reopening; callers must report that failure rather than publish blindly.
The separate sync and read-only reopen helpers do not themselves verify an
image or bind a later publication to the verified bytes; callers must close
the writable handle and prevent writes and path replacement throughout.
An empty ext4 formatting step can initialize a protected staged file using a
caller-supplied trusted `mke2fs` executable and a best-effort deadline. The
caller owns the file and path throughout, preserves incomplete stages, and must
independently copy and verify data before publication. This does not create a
complete result, protect against a daemonizing formatter, or provide a strict
deadline for an uninterruptible kernel operation.
An image inspection primitive retains the reopened image handle only when the
bounded tree comparator reports no differences or unsupported features. The
caller must bind the supplied read-only view to that image and prevent writes;
an optional Linux loop-status observation checks the backing file identity,
read-only flag, zero offset and unlimited size on a supplied open loop device.
It does not prove that the candidate mount uses that device or exclude writable
aliases, replacement of the loop configuration, or changes after observation.
Another point-in-time check compares an open directory device with the loop
block device and observes read-only mount flags. It still requires protected
paths, a stable mount and loop configuration, and absence of writable aliases.
It does not distinguish the filesystem root from another directory or bind
mounted subtree on the same filesystem.
An opt-in inspection composition requires this observation before running the
existing tree comparator. It retains the image on failed checks, but still
relies on the caller to bind the compared path to the observed descriptor and
to protect the image and namespace throughout.
Neither this association nor complete filesystem fidelity is established.
An alternate comparator anchors both roots to open directory handles through a
caller-protected genuine procfs view. Renaming a root path does not substitute
the retained directory, but traversal remains path-based beneath those roots;
it does not reject nested mounts, bind subtrees or concurrent mutation.
An optional inspected-image publication path compares the staged file identity
with the retained inspection handle before no-replace publication. This does
not detect writes through aliases, authenticate the mounted view, or establish
full fidelity; the caller must protect and quiesce the data throughout.

An opt-in disposable x86-64 guest qualification runs `mke2fs -d`, mounts its
image read-only and compares it with a controlled source tree. With e2fsprogs
1.47.0 and Linux 7.0.14, the fixture observed mtime differences and an extra
`lost+found` entry. Ordinary contents, numeric ownership, modes, hard links,
symlink targets and one user xattr matched in that run; this is not a general
preservation guarantee. Symlink xattrs remain unverified, and sparse-extent
queries may be unsupported. A different-tree negative control confirms entry
differences are detected. The script retains its scratch image and guest log;
it is a test harness, not a result exporter or rollback mechanism.

A separate candidate creates an empty ext4 image and copies the source into a
payload directory with `rsync -aHAXS` before reopening the image read-only. In
one Linux 7.0.14 guest with rsync 3.2.8 and e2fsprogs 1.47.0, the controlled
fixture had no comparator findings except unverified symlink xattrs. A probe
to set a user xattr on the source symlink returned EPERM, so preservation of
symlink xattrs was not tested by that probe. A separate privileged disposable
guest test creates a `trusted.backwrap.fixture` attribute on an ext4 source
symlink and checks its exact value after read-only reopen of images populated
independently with rsync and `mke2fs -d`. Both preserved the value in that guest;
missing and differing attribute controls were distinguishable. This is a
single-attribute experiment, not coverage of other namespaces or values, and
the general comparator compares visible symlink xattrs without following the
final symlink, but still reports the complete namespace as unsupported because
permissions or security policy can hide attribute names. These
observations do not qualify the backend,
ACL semantics, arbitrary metadata, hostile trees, or export publication.

A separate privileged ext4 guest probe uses `setfacl` and `getfacl` to compare
one named-user access ACL after rsync image population and read-only reopen.
It also runs reads as that numeric user after clearing supplementary groups;
matching, changed and missing ACL controls produce the expected access results.
That access-ACL fixture does not test default ACL inheritance, ACL masks beyond
the tested entries, other identities or filesystems, or export publication.

A separate controlled guest probe also compares one named-user default ACL
after a read-only reopen, then remounts the disposable image writable and
creates files to test inherited ACLs and actual access. Changed and absent
default ACL controls deny the access granted by the matching fixture. This
does not cover all ACL entries, masks, identities, or filesystem policies.

A disposable guest special-object probe observed rsync preserving FIFO and
socket inode types in one ext4 image; the comparator flags both unsupported
without opening them. A copied socket inode is not a restored live endpoint.
Another guest test observed two character/block device inode types and their
major/minor numbers after rsync copy; both image mounts use `nodev` and no device
is opened. The comparator still marks them unsupported. Device behavior, socket
behavior and arbitrary special-object semantics remain unqualified.

The Linux `export_fidelity` qualification helper compares two caller-protected,
quiescent local directory trees without selecting an image format. It reports
entry types, regular-file contents, nanosecond mtime, modes, numeric ownership,
hard-link relationships, symlink targets, sparse extents and xattrs. A finding
marked unsupported is not a successful match. Symlink xattrs are currently
always unverified; special objects are not opened. Resource limits apply to
entries, depth, file bytes, extent count and individual xattr values. The test
fixtures use temporary trees; the helper itself does not create, delete or
clean them. Opening files and directories requires `O_NOATIME` permission, and
reading a symlink can still update its access time. Filesystem extent semantics,
permissions, xattr availability and privilege constraints vary by host.
Caller-controlled paths and mounts must remain stable and contain no nested
mounts; this path-based helper is not a sandbox or race-resistant inspector.
It does not verify ACL meaning, device contents, prior deletions, security
policies, rollback or any actual exporter. A matching synthetic comparison is
not evidence of an image backend preserving those properties.

For a future image verifier, a detected difference takes precedence over an
incomplete observation, and either result prevents a verified match. A match
only means that this comparator found no differences or unsupported entries
within its documented scope; it is not proof of ACL meaning, complete xattr
visibility or safe publication. In particular, even identical visible symlink
attributes leave the verdict incomplete. The verifier must report unsupported
or denied inspection rather than treating missing visibility as absence, keep
the source quiescent and the reopened candidate read-only, and preserve the
staged image and transaction state on any failure. A broader guarantee requires
separate evidence for every claimed namespace, filesystem and privilege context.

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

## Overlay mount primitive

The Linux mount primitive creates a new mount namespace, marks propagation
recursively private, and uses the fd-based OverlayFS mount API with prepared
upper and work directories. It requires kernel support for fd-based overlay
layers (Linux 6.13 or newer), trusted stable inputs and a dedicated helper.
It does not validate lower filesystem objects or nested mounts, hide the lower
tree, launch or stop processes, or establish a rollback guarantee. Callers must
stop all users and explicitly unmount before discarding layers; unmount errors
leave the handle available for retry. Dropping an active handle does not
unmount and leaves the layer marked active, preventing discard; recovery of an
abandoned handle is not implemented. Target and ancestor paths must remain
trusted and stable, including during the pre-mount emptiness check.

## Workspace inspection primitive

The Linux workspace inspection API walks a trusted, stable directory with
bounded depth and entry count. It rejects nested mounts and special filesystem
objects without opening them, and counts but does not follow symlinks. The
caller must preserve tree and mount stability during inspection and subsequent
use, and confine symlink resolution separately. The API does not create a
snapshot, identify remote or otherwise effectful filesystems, inspect hard-link
semantics, or prevent mutations after inspection. It therefore is not a
rollback guarantee and is not integrated into a launcher.

## Trusted workspace copy prototype

The Linux `workspace_snapshot` module copies a caller-stabilized, trusted local
tree into a new private destination with entry, depth and byte limits. This is
not an atomic snapshot: the caller must quiesce source writers and mount changes
throughout copying and protect the destination for its entire lifetime, including
from existing writable descriptors and privileged processes. The module does not
enforce those conditions or identify remote or effectful filesystems. Its ancestry
checks do not detect all bind-mount aliases; the caller must establish disjoint
source and destination mounts even through aliases. It rejects nested mounts,
symlinks and special objects, and duplicates hard-linked files. Source reads
require `O_NOATIME` without fallback; symlinks are rejected because reading their
targets can update atime despite an `O_PATH|O_NOATIME` descriptor. Ownership, timestamps, ACLs, xattrs, special
mode bits and sparse layout are not retained, so this is not a faithful archive.
Same-size concurrent modifications may remain undetected. It does not integrate with a launcher, or guarantee
rollback. Failed copies may leave partial private directories; no recovery or
cleanup API is supplied.

## Btrfs baseline snapshot primitive

The Linux `storage_snapshot` module can use the Btrfs snapshot ioctl to create a
read-only baseline of a caller-quiesced Btrfs subvolume. Before the
snapshot it rejects nested mounts, nested subvolumes and special files. It
accepts symlinks without following them and retains native Btrfs metadata and
hard links; the snapshot is not a portable result image. The source and
destination must be protected from concurrent modification and mount changes,
and the caller must establish disjointness including bind-mount aliases. The
ioctl uses retained directory descriptors and does not enumerate the source.
A failed operation can leave a destination and must not trigger blind deletion.
The ioctl can block in the kernel; it has no hard execution deadline.
This primitive neither establishes quiescence nor implements recovery, final
snapshots, export, storage ownership, runtime isolation or rollback. The
baseline snapshot backend is Btrfs-only; other filesystems are not silently
treated as faithful snapshots.

A separate observation primitive reads the filesystem ID, tree ID and UUID of a
Btrfs subvolume root using its opened descriptor. The caller must protect paths
and select the intended filesystem; clones may duplicate identifiers. These
values are not authentication, durable ownership or rollback authorization.
A protected journal can publish a bounded, versioned Btrfs identity sidecar
without replacement, and reopen a matching retained subvolume under a trusted
parent while retaining the journal lock. The caller must bind the sidecar to
the actual subvolume, select the intended filesystem, protect paths, establish
quiescence and resolve ambiguous syncs. This is non-destructive identification,
not an authenticated ownership proof, export, rollback or crash recovery.
After an indeterminate sidecar publication, a protected-journal operation can
validate the complete expected association and re-sync its parent and staging
directories. The caller must independently identify the association and protect
the paths; this neither verifies the actual subvolume nor authorizes recovery.
A disposable two-boot KVM fixture verifies reopening after a clean unmount and
guest shutdown on the same Btrfs image, and rejects a substituted subvolume. It
does not simulate power loss or establish a production transaction boundary.

A separate failed-overlay inspection view accepts a PreparingFailed, ActiveFailed
or FailedRetained Btrfs overlay journal and checks the recorded container identity
before bounded reads. It rejects unfinished FailedFinalizing records. A separate
explicitly unsafe inspection path accepts unresolved finalization states after
the caller independently establishes quiescence. It preserves the journal and
does not infer unmount completion or authorize recovery, retry, or deletion.
It leaves the failure state unchanged and requires the caller to establish
quiescence, protect the filesystem and procfs, and resolve ambiguous writes.
It does not interpret overlay metadata or authorize cleanup, retry or rollback.

Source-directory inspection requires `O_NOATIME` permission and fails if it is
unavailable; filesystems with read side effects are not supported.

## Transaction inventory primitive

The strict `transaction_record` format can durably publish a bounded initial
inventory without overwriting an existing name. It distinguishes publication
failure from a visible record whose directory sync failed. The caller must
protect the parent and record; this inventory does not identify a filesystem
object, verify ownership or quiescence, recover a transaction, or authorize
cleanup. A pure transition validator rejects
invalid stage changes but does not attest or persist any operation. Failure
states retain the failed phase; resuming a phase requires a trusted caller to
revalidate its prerequisites. Actual evidence verification and runtime recovery
remain unimplemented. A trusted single writer can publish validated successive
records without overwriting prior entries, but must verify the latest entry and
actual operation itself. A separate advisory lock can coordinate cooperating
writers on a trusted stable lock file and exposes guarded publication methods;
it does not fence uncooperative writers or independently verify the supplied
journal head when publishing. A separate bounded discovery operation validates
contiguous numbered records and their structural transitions while holding the
caller-selected lock. It assumes a stable trusted directory and the correct
lock, and does not establish operation evidence or resolve ambiguous syncs.

A read-only interrupted-overlay inspection can reopen both recorded Btrfs
layers while the journal is still preparing or active, including after an owner
is lost. It requires independently established process and mount quiescence,
protected paths and resolved ambiguous publications. Missing or mismatched
identities fail inspection; the operation preserves the journal and does not
authorize recovery, mounting, deletion or infer what the lost owner completed.
When gate release or the execution result cannot be established, a trusted
caller may record `execution-unknown` from either `preparing` or `active`,
after resolving publication ambiguities. A payload can execute before its
exec observation is published, so `preparing` alone does not establish that
no effects occurred. This terminal inventory state is not a failed payload result and
has no transition to cleanup or retry; its recorded layers remain inspectable
under the same independently established quiescence and protection obligations.
The record itself cannot determine whether processes or mount users stopped.

For a controlled mounted fixture, a failed execution can be finalized through
`failed-finalizing` and `failed-retained`, preserving the failed outcome rather
than recording an ordinary successful retention. These are additional version-1
state values; older readers that do not recognize them fail closed. The caller
must establish quiescence and protect the mount, layer and journal. An unmount
or publication failure is not automatically retried. A live fixture owner may
retry a definite unmount error only after the caller re-establishes the stated
quiescence and excludes intervening changes; ambiguous publications and lost
owners are not retryable through this path. The fixture does not provide crash
recovery, production ownership or evidence of process exit.
For successful fixture finalization only, the same live owner can also retry
a retained journal entry after it observed a successful unmount and a definite
failure before that entry was published. It verifies the current finalizing
head and does not repeat unmount. The caller must keep the layer, journal and
namespace protected and independently maintain quiescence. A visible but
unsynced entry, lost owner, crash, or ambiguous filesystem outcome does not
authorize this retry; this is not general recovery or proof of durability.
The corresponding failed-output path records `failed-retained`, never an
ordinary successful result. Its live-owner retry has the same pre-publication,
quiescence and protected-state prerequisites and excludes ambiguous outcomes.
The launch-bound fixture can retain its watchdog observations while recording
and finalizing a completed failed payload. It checks exchange, watchdog wait,
cgroup cleanup and failed payload observations, but the caller must establish
their association with the protected fixture and independently establish
quiescence; these observations are not authentication or recovery authority.
An experimental fixture teardown owner retains the original launch, watchdog,
channels and mount while recording process-recovery observations. It refuses
unmount without a reaped watchdog, successful cgroup cleanup and no termination
error; the caller must still independently establish quiescence and protect
the namespace. It does not update the journal, discard storage, or provide
durable or crash recovery. Failed unmount keeps the same owner for inspection.
The same teardown owner can invoke the existing successful-fixture journal
finalization only after complete process-recovery observations and separately
validated successful launch evidence. Definite unmount and pre-publication
failures retain the owner for the corresponding checked retry. Ambiguous
publication, lost owners and crash recovery remain outside this path.
The failed-payload path similarly retains the teardown owner through failure
recording, failed-output retention and definite live-owner retries. It does
not convert a failed outcome to success, prove quiescence, or resolve an
ambiguous publication or lost owner.
For a failed or unwound exchange, the launch owner can record a failed
preparing or active phase according to the visible head without releasing its
watchdog and fixture handles. The caller must independently resolve ambiguous
publication, establish the launch failure and protect all side effects; a
preparing head does not establish that the payload never executed.
Entry sizes and counts are bounded; filesystem calls have no time bound.
Append helpers discover the numbered head under the lock before publishing
normal or recovery transitions; correct lock binding, operation evidence and
recovery prerequisites remain caller obligations.
A protected-journal handle pairs a fixed lock and entries directory under one
absolute caller-protected root. It rejects final-component symlinks but relies on the
caller to keep ancestors and the root stable and private; it is not an
filesystem ownership or quiescence proof.
It rejects root, entries and staging directories with matching device and inode
at construction, including direct bind aliases. This is a point-in-time check;
it does not protect against subsequent replacement or prove path ownership.
It can initialize an empty journal without replacing existing entries; the
caller must verify transaction identity and resolve ambiguous prior syncs.
Protected-journal writes stage outside the entries directory on the same
filesystem, so leftover temporary files do not masquerade as journal entries.
Stale staging files are preserved for inspection; no automatic cleanup or
crash-durability inference is provided. Publication syncs both entries and
staging directories; a failure after publication remains an ambiguous outcome.

While the original overlay transaction handle remains live, a trusted caller
can inspect bounded regular-file contents from its upper layer while holding a
protected journal whose head names a retained overlay. The caller must bind the
journal to the actual storage, establish quiescence, and protect paths and procfs;
the record does not prove any of these. This is not a faithful overlay view,
does not interpret whiteouts, and cannot reopen or recover after owner exit.

## Pathname Unix-socket primitive

On Linux with Landlock ABI 9 or later, the pathname primitive denies connection
and addressed datagram delivery to socket servers created outside its domain,
while permitting servers created inside the domain. It installs no host path
allow-rules. Apply it only in a dedicated single-threaded launcher after closing
untrusted descriptors. It neither revokes preexisting connections nor limits
abstract sockets, other IPC, network access, devices, or filesystem writes.
It is not a sandbox and does not provide rollback. The selected backend must
actually be installed before launching a process.

## Teardown coordinator prototype

The Linux transaction lifecycle module prepares an overlay layer and sequences
caller-supplied process-stop and unmount adapters before discarding it. It does
not start processes, mount filesystems, or independently verify adapter claims.
The caller must prevent new users or mounts from appearing once teardown begins.
An error retains the current stage and storage handle for retry; cleanup may be
partial. Dropping the coordinator does not perform cleanup. This ordering is not
an enforcement or rollback guarantee.

A separate Btrfs overlay preparation primitive creates a named dedicated
subvolume containing upper and work directories. It does not journal or mount
the layer and refuses discard entirely; errors can leave partial subvolumes
that must be preserved. It is not ownership, durability or rollback proof.
An explicit Btrfs-overlay journal binding can associate a preparing record with
the identity observed from the actual prepared container. It requires trusted,
stable paths and distinguishes an ambiguous publication sync failure. This
association does not authenticate ownership, prove quiescence, or authorize
inspection, recovery, deletion or rollback. The mounted check reflects the
transaction handle state, not an independent kernel mount inventory.
A separate read-only reopen can compare that identity with a retained journal
and provide bounded regular-file reads while holding the journal lock. It does
not interpret overlay metadata or establish a faithful exported result; callers
must independently ensure quiescence and protect the paths and filesystem.

## Socket policy planning

The standalone Linux abstract-socket primitive uses a hard-required Landlock
scope and verifies full enforcement. It must run in a dedicated single-threaded
launcher after untrusted descriptors are closed. It does not revoke existing
connections, restrict pathname sockets or other IPC, or provide a sandbox. Its
caller must separately enforce every other required policy and abort on failure.
When both pathname and abstract socket restrictions are needed, the combined
primitive applies both rights in one hard-required ruleset and Landlock domain;
do not chain the standalone primitives as a substitute. This remains a socket
primitive, not a launcher or a rollback guarantee.

The standalone selector consumes a caller-supplied Landlock ABI probe, fallback
availability and offline/live requirement. Auto chooses Landlock at ABI 9 or
newer; on an unsupported host it can choose seccomp only for offline execution.
A failed or invalid probe is an error, not permission to fall back. Explicit
Landlock never falls back, and explicit seccomp rejects live execution. A
launcher must report the choice and abort if the chosen policy cannot be applied;
this selector does not implement policy application, launching or rollback.
The Linux ABI probe classifies only `ENOSYS` and `EOPNOTSUPP` as unavailable;
other errors retain their diagnostic and are failures, not permission to fall
back. An ABI version is a capability observation, not proof of enforcement.

## Proposed Linux launcher

This section is an implementation design, not a description of a working
runtime. The first candidate profile is offline and supports one explicitly
designated ordinary-directory workspace; it does not promise arbitrary host
reads or general rollback. It must not be presented as a sandbox until the
implementation and adversarial tests establish its actual boundaries.

### Plan and mount tree

The supervisor validates configuration and paths, obtains capability probe
results, selects one socket policy using `isolation_plan`, and reports the
selection and restrictions before starting the payload. A failed probe is an
error. `auto` may choose offline seccomp only when Landlock ABI 9 is known to be
unavailable; live mode cannot use that fallback. An application failure is
always terminal, never a reason to retry another mechanism.

The proposed first profile constructs a fresh private mount tree, without
propagating mount changes back to the host:

```text
/                  read-only, explicitly assembled runtime files and directories
/workspace         transaction overlay: specified lower + private upper/work
/tmp               private bounded tmpfs
/run               private bounded tmpfs, no host service sockets
/proc              fresh procfs for the private PID namespace
/dev               minimal private device set, no host block or hardware devices
```

The trusted supervisor owns the upper and work directories outside the payload
tree; neither their paths nor the real lower workspace are mounted writable in
the payload. The overlay, its upper and work must reside on a compatible
filesystem, be mounted in the private mount namespace, and fail closed if the
requested setup is unsupported. Read-only runtime inputs are explicitly selected
and mounted with recursive read-only handling verified for nested mount points;
do not bind the host root recursively and assume it is entirely read-only. Do
not expose host `/sys`, `/proc`, `/run`, device trees, cgroups, writable host
mounts, or sensitive sockets by default. A workspace containing nested mounts,
special files or other externally affecting objects needs an explicit supported
policy or must be rejected; an overlay alone does not make such objects safe.
Read-only access can still disclose data or trigger side effects in special and
remote filesystems. Storage setup must not follow untrusted links or traverse
unexpected mounts. The precise allowlist and filesystem checks require their own
implementation and tests; merely creating overlay directories does not provide
this mount tree.

### Launch and policy ordering

The supervisor starts bubblewrap using an argument array and a trusted executable,
not a shell command string. It requires user, mount, PID, IPC, UTS and network
isolation for the offline profile and fails rather than using `*-try` options.
Mount propagation and nested user namespace handling must be explicitly verified;
capabilities are dropped before untrusted execution. A private network namespace
is not a substitute for Unix socket policy or descriptor hygiene.

For `SeccompOffline`, compile the filter before launch and supply its owned,
rewound BPF descriptor to bubblewrap's `--seccomp` option. Failure to compile,
pass or install it aborts setup. For `Landlock`, bubblewrap starts a trusted,
single-threaded backwrap helper inside the prepared tree; the helper sets
`no_new_privs`, applies the required ABI 9 pathname rule and separately required
abstract-socket scope, and only then executes the payload. Any missing right,
partial enforcement or error aborts; neither path retries the other after setup
begins. The current filter and future Landlock primitive address socket access
only and must not be treated as complete process, device or network isolation.

Only explicitly enumerated setup descriptors survive into bubblewrap. Before
payload execution, the helper closes every descriptor except the intended stdio
channels and a close-on-exec setup-status channel; this includes host sockets,
io_uring rings, namespace, directory and privileged descriptors. A future
launcher may use the standalone `descriptors::close_except` primitive in a dedicated
single-threaded process. It fails on unsupported kernels, may partially close
descriptors before an error, and does not provide isolation or prevent later
descriptor acquisition. Callers must uphold its safety preconditions and abort
on failure; the primitive is not yet integrated into a launcher. The launcher
must separately deny or isolate paths for reacquiring external descriptors,
including procfs, descriptor passing and `pidfd_getfd`, and drop inherited
capabilities. Stdio is an explicit exception: supervisor-owned pipes convey
input/output across the boundary, so output and any user-supplied input are
external effects, not rollbackable state. An inherited terminal, socket or
arbitrary file must not be forwarded as stdio by default. Policies with other
external channels, including live providers, need a separately declared contract;
they cannot claim their external actions are rollbackable.

The helper sends a structured `READY` only after mandatory restrictions are
installed, then attempts `exec`. On an `exec` error it sends a structured
`EXEC_ERROR` and exits; on successful exec the close-on-exec status descriptor
closes. `READY` followed by EOF is not proof of successful exec: the helper can
die between those events. The supervisor must observe the helper's termination
status and any available reliable exec-transition signal; absent such evidence,
it must report an ambiguous start rather than assert that the payload ran. Tests
that require proof of payload execution must receive a separate payload-originated
marker. Setup timeout, malformed or missing handshake, unexpected helper exit or
any policy/mount failure aborts and enters teardown. Tests must verify the
ordering against the actual bubblewrap version, including whether the filter
allows every helper operation required after it is installed.

An experimental, opt-in `exec_observation` primitive can trace an exclusively
owned, single-threaded, pre-exec-gated child and observe `PTRACE_EVENT_EXEC`.
The observer owns the child handle until successful detach and consumes it on
terminal exit; the caller must establish that the next exec is the intended
operation and retain exclusive control of all waits and signals. A transition proves neither executable
identity nor successful dynamic loading, payload initialization, policy setup,
or payload work. Tracing is observable, can alter privilege-sensitive exec
semantics, and can fail under kernel security policy or namespace restrictions;
the caller must treat failure as ambiguous and abort. It is not integrated into
the helper or launcher. A future supervisor must decide explicitly whether the
tracing tradeoff is acceptable and handle consumed exit statuses, timeouts,
tracer loss, process lifetime, and teardown independently. Dropping the observer
or recovery handle neither signals nor waits; an independent owner must terminate
and reap the direct child and establish descendant quiescence. Error recovery
retains same-thread ownership of a potentially traced child; termination requires
pidfd support and bounded reap failure must preserve that ownership.
The tests cover loss of wait ownership before signaling and an injected
detach failure. They do not force actual PID reuse; avoiding a stale PID
depends on the documented exclusive wait-ownership contract and pidfd use.

An experimental `backwrap-exec-helper` implements descriptor closure, the selected
socket policy, and a shell-free absolute-path `execve` in an already prepared
single-threaded helper process. Its supervisor must select the policy using the
planner and establish and verify every required namespace, mount, capability,
process-lifetime and environment restriction. The helper neither creates nor
attests those conditions, and by itself is not a sandbox or rollback guarantee.
It must start single-threaded with an exclusive descriptor table and no signal
handlers that open descriptors while closure is in progress. These assumptions
are supervisor obligations, not properties established by the helper.
It inherits the environment; the supervisor must provide safe stdio pipes and a
writable setup-status pipe and control all inherited environment values. The
offline socket filter alone is not network isolation. Setup and policy failures
must abort without retrying another policy. The status pipe communicates
`READY`, `POLICY_ERROR`, and `EXEC_ERROR`; invalid initial arguments or status
descriptors can fail before a status message is possible.

For explicit exec observation the helper accepts `--gate-fd FD` before its
policy argument. The supervisor must provide an exclusive blocking read end of
a separate pipe and retain its write end without writing early. After policy
installation the helper sends `READY`, then blocks until it reads exactly the
release byte `G`; EOF, read failure or a different byte yields `GATE_ERROR` and
no exec. It closes the gate before exec. The observer must attach after READY
and before release, and must abort on attachment or observation failure. The
supervisor owns channel identity, lifecycle and timeout; an inherited writer,
premature release or compromised supervisor invalidates the gate assumption.
READY and status EOF still do not prove an exec transition or payload success.
The standalone `pidfd_lifecycle` primitive retains a kernel identity for an
exclusively owned direct child and offers deadline-bounded polling and explicit
SIGKILL. It is not integrated into a supervisor, does not own the child handle,
and does not establish descendant containment or rollback. The caller must
prevent competing reapers before pidfd acquisition, retain the Child separately,
and handle errors, timeouts and uninterruptible tasks as unconfirmed cleanup.
This primitive alone does not establish an observer-to-watchdog authority-transfer
and reap protocol or a bounded supervisor. In particular, before cgroup placement,
failure cleanup must
signal the independently retained pidfd and confirm direct-child exit; after
placement it must additionally kill the cgroup and confirm `populated 0`.

This opt-in primitive does not provide a launcher, containment or rollback.

### Lifecycle and acceptance tests

#### Gated cgroup supervisor design (not implemented)

##### Supervisor ownership and failure model

The initial supervisor should use a dedicated watchdog process as the only
gate writer. The supervisor requests release over a private control channel;
the watchdog serializes that request against owner death and deadline expiry,
records either `revoked` or `released`, and writes the gate byte only for the
released decision. An acknowledgement lost after the write is ambiguous and
requires full teardown. Neither duplicated writers nor a close of one duplicate
prove revocation. A decision is not durable merely because it was recorded in
memory: crash recovery needs a separately owned durable journal or must treat
the outcome as ambiguous and retain transaction state. The watchdog needs
independent process and cgroup handles;
the direct child remains exclusively wait-owned by the observer thread until
ownership has been explicitly transferred or terminal status consumed. The
watchdog may signal a stable pidfd but cannot reap a child merely because it
holds that pidfd. A complete design needs an actual parent or designated
subreaper that survives observer death and can regain wait ownership after
ptrace tracer loss; pidfd readiness alone is not reaping.

The lifecycle states are `preparing`, `gated`, `placed`, `observing`,
`released`, `quiescing`, `quiescent`, and `cleanup-failed`. Transitions must
carry ownership, rather than only a numeric PID: a failed setup before
placement revokes the gate and terminates and reaps the direct child; after
placement it additionally kills the cgroup and confirms `populated 0`. A
successful direct-child wait alone never establishes descendant quiescence.
Errors retain handles and transaction state until a later verified recovery;
neither a destructor nor an expired deadline authorizes storage deletion.

The containment boundary requires a trusted helper that cannot fork before
placement, a dedicated cgroup with migration excluded, and an independent
process boundary preventing interaction outside the transaction. A cgroup is
not that process boundary. The watchdog must also handle supervisor death
before and after release; abrupt watchdog or host death requires a separate
durable recovery owner and is not solved by an in-process timer. No production
launch or rollback guarantee should be advertised until those conditions and
the following tests are implemented together.

Qualification must use a disposable guest with a delegated cgroup-v2 parent.
Positive tests must prove payload execution only after verified membership and
exec observation. Negative tests must inject setup, placement, observation,
release and teardown failures; supervisor death on both sides of release;
stalled and uninterruptible tasks; and descendants that fork, reparent or
outlive the direct child. Each test must verify retained ownership and actual
kernel state, not just an error code. Host-only unit tests may exercise state
transitions but cannot replace those integration tests.

##### Candidate process topology

Use a long-lived recovery owner as the helper parent and sole gate writer.
It starts a dedicated observer thread in the same process, so a failed
observer thread does not orphan the direct child; only that thread performs
ptrace operations and waits while tracing is active. The recovery owner owns
the cgroup directory, a pidfd opened before any possible reap, and the gate
writer. It never writes the release byte until it has received an explicit
observer-attached acknowledgement and verified placement. The observer
reports detach or terminal status back to the owner before wait ownership
changes. Unexpected observer loss causes gate revocation if still possible,
pidfd signaling, cgroup termination after placement, and a bounded attempt to
reap once tracer loss is established. Ambiguous tracing or wait ownership is
an error retaining transaction state, not permission to signal a numeric PID.

This topology still needs an external recovery process for recovery-owner
death and blocked kernel calls. It must not be reduced to `PDEATHSIG` alone:
that signal can race setup, does not cover descendants, and does not prove a
reap or cgroup quiescence. The external process needs independently held
identity and containment handles, a serialized release protocol, and a
defined parent/subreaper relationship if it is expected to reap. The exact
handoff and crash semantics are not implemented or validated yet.

One possible topology makes the external recovery owner the parent and
subreaper, with the tracing worker as its child and the gated helper spawned by
that worker. The worker must pass a stable pidfd to the owner before allowing
release; if the worker dies, the owner must establish adoption and tracer loss
before it attempts to reap. The owner alone holds the gate writer. If the owner
dies, closing that sole writer prevents an unreleased helper from proceeding;
after release, an independently managed cgroup lifetime and crash recovery
record are still required. This is a design candidate, not an implemented
protocol: descriptor transfer, adoption, thread-level ptrace ownership, races
with worker exit, and blocked kernel calls all require adversarial guest tests.

For this candidate, recovery-owner setup must precede helper spawn: enable
subreaping, create the private control and gate channels, and establish an
owned empty cgroup. The worker starts the gated helper, opens its pidfd while
the child is unreaped, and transfers the descriptor and a unique launch nonce
to the owner. The owner acknowledges receipt before the worker places the
helper, and verifies placement against the retained cgroup handle while the
helper remains gated. The worker then attaches the observer and acknowledges
the stopped state. Only after both acknowledgements may the owner serialize a
release decision against control-channel EOF, worker exit, and deadline. A
lost acknowledgement is not proof of whether the byte was delivered.

After worker death the owner first prevents any future release, signals the
pidfd, kills the owned cgroup if placement may have succeeded, and waits for
adoption and a terminal child status. It separately confirms cgroup
`populated 0`. If adoption, terminal status, or cgroup emptiness cannot be
confirmed, it reports an incomplete cleanup and retains the transaction.
Reaping must not race a live worker or ptrace wait; worker-death and adoption
are checked before the owner becomes the waiter. The owner must not signal a
numeric PID as a fallback if descriptor transfer or identity is ambiguous.
If the worker dies before successful pidfd transfer, the owner cannot identify
and signal the helper safely from a numeric PID. It can close its sole gate
writer, but must retain the transaction and report incomplete cleanup unless
another independently established identity and containment mechanism proves
the helper is gone. Eliminating this window requires changing the spawn
topology or obtaining the identity atomically at creation; it is not resolved
by the proposed descriptor handoff alone.

The current gated-worker prototype verifies the transferred helper PID against
the retained pidfd and checks membership in the held cgroup before acknowledging
the descriptor. This is a fail-closed consistency check under its existing
trusted-worker, live-unreaped-child and protected-cgroup assumptions; it does
not authenticate the sender or establish a general isolation boundary.

The readiness request uses a fixed-size versioned frame containing the PID
previously checked against the retained pidfd and the claimed gate descriptor.
The watchdog rejects a wrong version, wrong PID, invalid descriptor, incomplete
frame or already-buffered extra bytes before releasing the gate. Framing does
not authenticate the sender or protect against later duplicate bytes.

The watchdog configures a timeout for worker setup authorization and uses one
elapsed-time budget for the helper PID frame and pidfd handoff socket operations;
fragmented PID bytes do not restart that budget. This is not a global deadline
for kernel inspection, cleanup or the complete launch, and a blocked kernel call
still requires the independent outer recovery authority.

Before release, the watchdog compares the helper descriptor through procfs to
its own gate pipe identity and requires a blocking read end. This is only a
point-in-time consistency check: it requires trustworthy procfs, an unreaped
helper in the expected PID namespace and a stable, unshared descriptor table.
It does not prove that the helper will read that descriptor, that no other
reader or writer exists, or that a hostile worker cannot substitute it.

In the gated-worker path, the tracing worker stops the helper at a
kernel-reported syscall entry and checks that it is a one-byte read from the
gate descriptor before requesting release. Unexpected stops, unsupported or
short syscall observations and other syscalls fail closed. This requires a
trusted single-threaded helper, stable descriptors and exclusive tracing and
wait ownership; it does not independently authenticate the worker or prove
that tracing remains intact after the acknowledgement.

Before release, the watchdog also reads the helper procfs tracer identifier
and verifies that the reported tracer thread belongs to the retained worker
process. This is a point-in-time consistency check under exclusive unreaped
process ownership and a trustworthy procfs mount; it cannot bind the helper to
the gate, authenticate a channel, establish ptrace options, or prevent tracing
state changes after the check. Failure or inaccessible procfs prevents release.

An alternative removes that transfer window by making the recovery owner the
helper parent and obtaining a pidfd immediately after spawn, while the helper
remains gated. The owner performs the ptrace operations on a dedicated thread
and keeps wait ownership within that process. A separate watchdog receives a
pidfd and cgroup handle before the owner can release the gate; it can kill
the exact helper and cgroup if the owner dies, but must not claim to reap the
helper unless it was established as an eligible subreaper before spawn and
subsequently verifies adoption. The watchdog itself owns the sole gate writer
and decides release in response to an authenticated private-channel request.
No fallback may start a payload if watchdog setup or descriptor transfer fails.
The relationship between gate authority, observer wait ownership, watchdog
adoption, and blocked kernel calls remains subject to proof and guest tests.
The watchdog cannot become an adoptive subreaper merely by being a sibling of
the recovery owner: it must be an ancestor configured as a subreaper before
the helper is spawned. Its own death is outside this two-process recovery
boundary and must leave durable state for an external operator or service.

The ancestor watchdog should create the recovery-owner process itself, set
`PR_SET_CHILD_SUBREAPER` before that process can spawn the helper, and own the
only gate write descriptor. The owner must send the helper pidfd over an
authenticated private Unix socket using descriptor passing and wait for an
acknowledgement before requesting release. Descriptor receipt, control-channel
EOF, owner death, and the release request must be handled by one serialized
decision loop. On owner death before receipt, the closed gate prevents payload
execution but does not prove that the helper exited; the watchdog must retain
the transaction until it has independently identified and reaped adopted
children and confirmed its dedicated cgroup empty. It must not infer that an
arbitrary adopted child belongs to a transaction if it can have unrelated
descendants. This requires a dedicated watchdog process per transaction or an
equivalent independently verified ownership mechanism.

The execution helper also has an opt-in identity transport for a trusted
private Unix datagram channel. Before policy setup it transfers its own pidfd
and waits for acknowledgement, then closes the channel and stays gated. The
transport does not establish sender authenticity, cgroup placement, ptrace
ownership, executable identity or gate-release authority. A missing or invalid
acknowledgement prevents execution; the independent owner must still recover
the process and retain the transaction on uncertain cleanup. The runtime has
not yet integrated this transport or established channel provenance. An owned
direct-child primitive retains the child and pidfd together, including after a
wait timeout; acquisition failure returns the child for recovery. Its unsafe
caller must prevent auto-reaping and competing waiters from before spawn until
reaping. It does not authenticate the transport or contain descendants.

The disposable offline fixture composes that transport with bubblewrap and a
gate owned by the fixture process. Its pre-exec descriptor setup keeps only
the intended sender endpoint available to the trusted fixed helper path; the
fixture assumes bubblewrap and all intermediate code are trusted. This is
not proof that an arbitrary namespace launch has exclusive channel provenance,
and the fixture does not establish ptrace ownership, cgroup containment or
crash-safe teardown.

The gated-worker launcher marks inherited descriptors close-on-exec before
explicitly retaining its three worker channels. This reduces accidental
descriptor leakage, but does not authenticate the trusted worker, prevent
descriptor duplication before exec, or establish
exclusive channel ownership after exec. The launcher fails if close_range is
unavailable; independent descriptor and capability isolation remains required.
It also fails before worker spawn if a newly created channel occupies a closed
standard descriptor. The launcher constructs its own command from an absolute
trusted executable, arguments and explicitly supplied environment entries. It
starts from an empty environment, reserves its channel variables, rejects loader
variables and connects standard streams to the null device. Explicit entries,
the executable and its dependencies remain trusted; earlier watchdog launch
and complete process and filesystem isolation are outside this primitive.
The helper spawn path likewise rejects a status or gate descriptor allocated on
a standard descriptor before spawning; concurrent descriptor-table changes
remain outside the supported ownership contract.
The gated supervisor helper launch explicitly connects all three standard
streams to the null device rather than forwarding worker streams. This prototype
therefore provides no payload input or output; future mediated streams require
an explicit external-effects contract. Other direct helper launch paths do not
inherit this default automatically.
The gated supervisor also starts the helper with an empty environment, before
the helper dynamic loader executes; the helper passes that empty environment
to the payload. This prevents inherited loader variables from affecting this
helper launch, but does not sanitize the earlier watchdog launch or provide a
configurable payload environment. Other direct helper launch paths must select
their own environment explicitly.

For an initial bounded implementation, the owner can start the helper only
after the watchdog has confirmed subreaper setup and exclusive gate ownership.
The worker receives the gate read end, never a writer. The watchdog must close
all unintended writer duplicates before acknowledging readiness. It must not
accept a release request merely because the owner is alive: the request must
bind the exact launch nonce, received pidfd, verified cgroup placement and
observer-attached acknowledgement. A stale or duplicate request is rejected.
All control frames have fixed bounds and a protocol version; malformed,
truncated, reordered, or unexpected frames terminate the launch. The owner
and watchdog each preserve enough information to distinguish pre-release
failure from post-release ambiguity without treating an IPC acknowledgement
as proof that the payload did or did not run.

Even in that topology, a watchdog killed after release cannot perform cleanup.
The initial implementation must therefore expose an explicit external-owner
contract and refuse to claim crash recovery until a durable service or operator
can locate the transaction and verify its cgroup and process identities. A
watchdog process is not itself a durable recovery service.

Before choosing either topology, run a small disposable-guest experiment that
uses the real helper and kernel interfaces. It must observe which thread owns
the ptrace relationship, what happens when that thread or its process exits,
when a configured subreaper actually adopts the helper, and whether the
recovery process can consume its terminal status without racing another
waiter. Repeat at each boundary: before pidfd acquisition, during descriptor
transfer, before gate release, and immediately after release. Record kernel
version and exact terminal states. A successful experiment is evidence for
the tested topology only, not proof of crash recovery or arbitrary-process
containment.

A supervisor must create a dedicated empty delegated cgroup and retain exclusive
control over its parent, migration interfaces and directory lifetime. It starts
only a trusted gated helper, waits for its READY marker, places the still-gated
helper in the cgroup, verifies membership through the kernel and attaches the
exec observer before releasing the gate. The helper is outside the cgroup while
initializing, so it must be trusted, single-threaded, and unable to fork during
that interval. A payload must never run until membership and observation are
established. A private PID namespace or equivalent independent containment is
still needed to prevent host-process interaction; the cgroup is not a sandbox.

Before spawn, the recovery owner must hold the only gate writer and establish
an independently retained pidfd while the child remains an exclusively owned
unreaped child. Every failure before verified cgroup placement must revoke the
gate, signal that exact pidfd, and confirm the direct child was reaped; cgroup
cleanup alone cannot reach a helper that has not entered the cgroup. The owner
must keep a stable cgroup directory handle and bind membership verification to
the pidfd-identified live process. Numeric PID checks without exclusive reaping
and migration exclusion do not establish that binding. Exclude both external
migration and payload access to cgroup management before releasing the gate.

The watchdog and supervisor must use an acknowledged, exclusive transfer of
gate-release authority; the watchdog retains independent pidfd and cgroup
cleanup authority. If transfer, acknowledgement or owner liveness is ambiguous,
the watchdog revokes release and terminates the child. Gate revocation must be
serialized against the release write, with a recorded terminal decision: a
watchdog cannot assume closing its copy revokes another writer or a byte already
in the pipe. A post-release ambiguity requires full cgroup teardown, not a
claim that the payload never ran. No such protocol exists yet.

Each stage uses a single monotonic deadline. The owner retains an independently
usable child identity and cgroup handle throughout every transition; errors,
timeout, cancellation or observer failure kill the cgroup, confirm `populated 0`,
and reap the direct child before reporting clean termination. A kernel wait or
filesystem operation can block past a deadline, so an external watchdog must
own recovery rather than relying on an in-process timer. Drop-based cleanup
that swallows errors is not sufficient. Failed or ambiguous cleanup must retain
the cgroup and storage and must not be reported as a successful run or rollback.
Crash and host-reboot recovery need separate durable ownership. Tests must cover
failed attachment, placement and gate release; stalled and failed exec; killed
observer; surviving and reparented descendants; timeout; and cleanup failures.
The current observer does not itself supervise descendants or guarantee bounded
kernel termination; a production supervisor must retain independent cleanup
authority and resolve those concerns first.

The supervisor tracks the child and private namespace lifetime, forwards signals
deliberately, and waits for termination; exiting the initial payload is
insufficient proof that descendants are gone. It must use a kernel-backed
containment and lifecycle mechanism, such as a private PID namespace with a
supervised reaper and, where available and properly delegated, a dedicated
cgroup, to terminate and reap all descendants. Adapter bookkeeping or a process
tree snapshot alone is insufficient. The exact mechanism must be validated to
handle descendants that reparent or outlive the initial payload, and failure to
establish or confirm complete termination must prevent discard. On normal exit,
setup failure, cancellation or supervisor interruption, it stops all transaction
processes, confirms quiescence, unmounts transaction mounts, then discards the
upper/work layers. A failure at any step is reported and leaves recoverable
transaction state; never discard while processes or mounts may still use it.
Crash and host-reboot recovery require a separate durable ownership and cleanup
protocol and are not solved by this proposal. Partial cleanup must be reported.

The guarded internal transaction owner now attempts retained-output
finalization only after complete watchdog, payload and cgroup observations.
It checks the protected journal and mount association, records finalization,
unmounts, and records retained or failed-retained output. An unknown outcome
or error retains authority without retrying the transition. These observations
do not establish exclusive mount use, authenticated recovery, crash safety,
durability of all filesystem contents, or a runnable rollback guarantee; the
trusted caller must independently establish and maintain those prerequisites.

A guarded owner-result observer waits on the private result channel and the
retained owner and guardian pidfds together, prioritizing a death observed in
the same poll over a ready result. A death after that poll can still race the
result and requires independent reconciliation. An error or timeout is not quiescence and
the launch remains owned for independent recovery. This is an observation API,
not an authenticated manager, a durable handoff, or automatic recovery.

The standalone cgroup-v2 termination primitive writes `cgroup.kill` and waits
for `cgroup.events` to report `populated 0`. It requires an exclusively owned,
properly delegated cgroup established by a trusted caller before any payload
can run, and does not create that boundary or prevent task migration. It does
not reap the launcher's children, so callers must separately wait for them.
It is not integrated into a launcher and does not establish a sandbox or prove
rollback. Failed or timed-out termination must block storage discard.

Disposable-guest tests must cover the exact mount tree and nested mount attempts,
write and metadata isolation, host Unix pathname/abstract sockets and datagrams,
local IPC, inherited descriptors and SCM_RIGHTS, io_uring and process escape
attempts, stdio exceptions, missing capabilities, and each injected setup failure.
Test ABI 8 and ABI 9+ and x86_64/aarch64, require actual payload execution for
positive tests, and assert that no payload runs on setup failure. Exercise
descendants, cancellation, busy mounts, failed cleanup and retry. A live provider
or replay experiment is useful integration coverage but cannot prove rollback of
external effects. Report verified behavior, unsupported cases and residual risks
separately instead of asserting an unconditional guarantee.

## Proposed offline kernel-interface profile

An opt-in disposable-guest Landlock fixture exercises the combined socket
helper with a private bubblewrap network namespace and transaction overlay.
It checks an unconfined pathname positive control, pathname denial under
Landlock, in-domain pathname and abstract IPC, and overlay discard. The host
abstract socket is hidden by the network namespace; this fixture does not
attribute that denial to Landlock. Same-network-namespace abstract isolation
is tested separately. The fixture is not a general launcher or security proof.

The unsafe `offline_fixture` test harness exercises a fixed benign command with
OverlayFS, bubblewrap namespaces, the restricted offline exec helper and cleanup
in a disposable guest. It is not a supervisor for arbitrary commands: it has no
atomic cgroup placement, timeout, interruption recovery, lower-tree inspection,
validated kernel-interface allowlist, complete descriptor audit, or crash recovery. It
does not validate security or rollback and must not run untrusted workloads. It
requires a dedicated single-threaded disposable process with an unshared fs
context. On failure it may retain mounted state without a recovery handle; the
disposable process must exit, its namespace must be destroyed, and retained
files require manual investigation. No retry or crash-recovery path is provided.
The opt-in integration test executes its fixture in the separate, test-only
`offline_fixture_child` executable, not as Rust code after a multithreaded fork.
The test observes only the successful case and an injected spawn failure; it
does not establish descendant cleanup or namespace destruction under failures.
An additional disposable Btrfs guest fixture mounts an overlay backed by the
named subvolume and checks its retained upper data after unmount, while the
baseline remains unchanged. Its spawn-failure case preserves the container and
checks the mount disappears when the disposable child exits. This does not
establish journal binding, ownership, durable recovery, or rollback.
Another controlled fixture binds the actual container before mounting and
verifies its retained upper after a clean guest reboot, including rejection of
a structurally valid substitute. Its journal transitions are synthetic; the
test is not a production lifecycle or power-loss recovery demonstration.
Its baseline preparation stage checks a preparing journal and snapshots a
source that the disposable guest harness has already stopped and protected.
The observed baseline identity is also published in a separate no-clobber
journal sidecar, and a preparing journal can check the same read-only baseline
again. A separate checked-mount path passes the checked baseline descriptor to
OverlayFS while the journal is held through mount construction. The descriptor
must be opened in the mounting namespace; callers still protect the filesystem,
paths, namespace and baseline. The sidecar and mount do not prove snapshot
crash-durability, detect outside writers, or establish baseline ownership.
For controlled fixtures, a separate constructor transfers the checked view
journal to the mount owner, allowing synthetic lifecycle transitions without an
intervening journal release. The caller still establishes handle correspondence,
process quiescence and recovery after ambiguous failures; dropping the owner
does not unmount an active layer.
Another fixture constructor checks that the live unmounted Btrfs upper
container matches the same preparing journal as the checked baseline before
mounting. This binds observed identities only: callers still protect paths,
select the intended filesystem, establish quiescence and resolve ambiguous
publication; cloned filesystems can duplicate identity values.
The live fixture mount retains its mount descriptor and can compare a
candidate directory using its mount ID, device and inode while the journal
and mount owner remain held. A bind-mounted alias is not the same mount.
This observation is not durable identity, ownership, quiescence, or export
authorization. Before an unmount attempt the descriptor is released; if that
attempt fails the owner remains available for retry, but observation fails
closed rather than reopening a possibly replaced pathname.

## Disposable transaction integration target

A future controlled guest runner should retain a protected journal and a
namespace-local overlay mount in a dedicated storage owner. An independent
outer owner retains the target cgroup and watchdog child. The watchdog must
place and verify the gated worker and retain helper identity. Before release,
the source must be stable and quiesced, the baseline and actual Btrfs identity
binding established, the private overlay mounted, independent recovery
authority available, and exclusive gate ownership and placement verified.
The tracing worker must report a versioned, bounded exec-observed event via
the watchdog to the storage owner before Active can be published. Bind that
message to the exact launch and retained identity, reject duplicates or
reordering, and time out safely. A lost acknowledgement after release is
ambiguous and requires cleanup. Existing terminal outcomes do not provide
this event. A kernel exec transition is not executable identity or payload
initialization proof.

A disposable guest test combines the checked Btrfs baseline and upper with
the real launch-bound watchdog exchange. It exercises success, rejected
publication, and lost acknowledgement while checking retained writes and
direct watchdog/cgroup observations. Its dedicated guest assumptions are not
an independent proof of general process or mount quiescence, durable recovery,
or a production transaction runner.
The launch-bound fixture can retain its watchdog observations while retrying a
definite unmount failure. The caller must independently verify quiescence and
exclude intervening changes; the retry does not resolve an ambiguous journal
publication, lost owner, or crash.
The mounted and launch-bound owners also expose checked journal-head resync
without releasing their borrows. This checks only the caller-identified visible
record and directory syncs; it does not establish operation completion or
authorize another lifecycle operation.
The protected journal also exposes a sequence-aware position and resync: both
the full record and its zero-based history position must match independently
retained evidence before directory sync. Identical records can recur after a
failure and recovery, so comparing record contents alone cannot distinguish
those occurrences. Neither comparison authenticates authority or resolves an
unknown operation by itself; failures retain the journal lock.

Protected-journal normal and recovery appends first publish a no-clobber,
synced transition intent recording the exact predecessor and target positions.
Only after the record is published and synced do they remove and sync the
intent. A retained or malformed intent prevents subsequent protected appends.
Competing holders of the inherited lock description must all use these append
methods; path-based journal writers are not fenced. A fenced recovery owner may
compare a retained intent with either exact position and re-sync that position
before removing the intent. The intent does not authenticate any participant,
prove that a filesystem operation happened, or provide quiescence. Error after
intent removal leaves deletion durability unresolved and requires separately
establishing durable absence before resuming. Initialization, sidecar writes,
manager loss and complete crash recovery remain separate unresolved paths.
The existing outer guardian/owner recovery object can reconcile this intent
only after it observes both tracked processes fenced. Its unsafe caller must
still authenticate the intent and journal, fence all other writers, and
independently resolve the represented operation and earlier publications.
An optional controlled-fixture watchdog specification builds the trusted
watchdog arguments and compares its cgroup path with the retained recovery
handle before spawn. The caller must protect every path and the hierarchy
through use; this point-in-time comparison does not authenticate the watchdog,
bind its payload to the mounted root, or prevent later replacement or migration.

The current worker now reports a fixed versioned exec-observed frame and the
watchdog monitor can forward a launch-nonce-bound frame over a dedicated
channel. The event is separate from the terminal result and cleanup. The
caller must provide a fresh nonce and exclusive channel, enforce one event per
launch and correct journal ordering, and retain recovery authority. There is
an optional nonce-bound acknowledgement exchange, but no transaction-runner
integration; a successful event write is not evidence of receipt. The owner
must publish durably before acknowledging when durability is required. An
acknowledgement is not proof of executable identity, payload success, or
cleanup; a lost acknowledgement or failed publication is ambiguous.
An interrupted fixture exchange is recorded as ExecutionUnknown from either
Preparing or Active; it cannot be finalized as a failed payload merely from
the journal phase or a channel error. A separately observed failed payload may
still use the failed-retention path after its independent prerequisites hold.
All bytes already buffered are validated before forwarding the event, but a
later duplicate or malformed terminal frame can still arrive after delivery.
The caller must treat any subsequent protocol failure as ambiguous and retain
cleanup authority; the observation is not a successful terminal outcome.
The acknowledgement exchange has one deadline for its channel I/O, but a
caller-supplied publication operation is not preempted by that deadline. The
caller remains responsible for bounding it and ordering. The acknowledged
single-use stream checks for duplicate or trailing events and acknowledgements;
buffered trailing events are rejected before publication. A later arrival can
still be detected only after publication and is ambiguous.

An initial fixture-only owner may exercise this ordering using injected test
events, but must not launch a payload or substitute an in-process test event
for the future watchdog protocol. While it remains alive, it retains the
journal and namespace-local mount on failures. A failed or ambiguous
publication prevents blind retry and cleanup. It may proceed from Active
through Finalizing to Retained only after independently verified cgroup
quiescence, worker and watchdog exit,
required reaping, and successful unmount. An empty cgroup alone does not prove
that a mount is gone. This fixture is not a recovery or rollback implementation.

Only after verified cgroup quiescence, worker and watchdog termination, and
the required descendant reaping may the storage owner publish Finalizing,
unmount, and publish Retained. Any uncertain operation, channel failure,
owner death, or ambiguous journal sync must preserve storage and journal;
neither EOF nor a recorded state proves cleanup. The mount handle stays in
its namespace-owning process, which must remain alive through quiescence and
unmount. Owner death or an empty cgroup does not prove that the namespace or
all mounts are gone. The controlled integration requires tests for
each failed phase, surviving descendants, busy unmount, owner death, and
reboot, and remains neither a general sandbox nor rollback authorization.

### Namespace-aware supervised launch: design under review

The gated worker directly spawns and traces its helper. The separate
bubblewrap fixture instead spawns a namespace launcher and receives a pidfd
from a helper that can be nested below it. Passing bubblewrap as the direct
helper would observe the launcher rather than the payload exec. A pidfd from
the nested helper identifies a process but does not confer parenthood, wait
ownership, permission to trace, or an indefinitely stable numeric PID. These
paths are not yet composed and this design does not establish a boundary.

The proposed controlled-guest topology is an independently retained outer
owner, an exclusive cgroup and a dedicated watchdog outside that cgroup. The
watchdog places a trusted, gated launcher in the cgroup before allowing it to
start bubblewrap. The launcher retains ownership of its direct child and
waits; all descendants must remain in the protected cgroup. A private,
single-use channel transfers the gated inner helper pidfd to the designated
observer. The observer retains that pidfd and a supported wait/tracing
relationship until it has detached or recovered the tracee. A fresh launch
nonce binds the identity, readiness, exec and result channels; nonce equality
does not authenticate a sender or prove the intended executable.

Before releasing the gate, independently establish that the launcher and
helper are the intended trusted processes; their stable identities and cgroup
membership correspond to this launch; the channel endpoints and sole gate
writer are protected; the helper gate descriptor and stopped gate-read
operation match; and the observer has actual tracing and wait ownership.
Numeric PID inspection is permitted only while a separately established
unreaped ownership relationship prevents reuse and procfs reflects the
observer PID namespace. A transferred pidfd, sender credentials, an empty
cgroup or a matching pathname is not sufficient by itself. Any missing or
ambiguous prerequisite fails closed, without releasing the gate.

The observer placement is unresolved. An outer tracer must demonstrate that
it can attach to and wait for the nested helper across the selected user and
PID namespace topology without competing with bubblewrap child management.
A tracer inside the namespace instead needs a trusted route to retain identity
and communicate its evidence to the outer watchdog. Existing direct-child
`ArmedExec` and the transferred-pidfd helper cannot be combined by assuming
either relationship. Kernel ptrace permissions, parentage, subreaper behavior
and PID translation must be tested, not inferred. If exclusive ownership
cannot be established, report unsupported and retain independent recovery.

A disposable x86_64 Linux 7.0.14 KVM feasibility test uses `unshare` to
create a nested user and PID namespace, receives the gated helper pidfd, and
has an outer tracer observe the helper exec before its parent reaps it. This
is one privileged guest configuration, not the bubblewrap topology, a gate
provenance check, cgroup integration, or a portable ptrace guarantee. Failure
or unsupported tracing must not trigger a fallback to an unobserved launch.

A separate privileged KVM fixture also observes the gated helper exec through
bubblewrap after placing the wrapper and helper in a dedicated cgroup. That
placement happens after trusted bubblewrap setup, not atomically before its
forks, and does not prove complete descendant coverage, gate provenance,
crash recovery, migration prevention or a production isolation boundary.

A further disposable KVM fixture places a trusted gated launcher into the
cgroup before it execs bubblewrap, verifies the nested helper belongs to that
cgroup, and observes its gated exec from outside the PID namespace. A closed
gate denies the payload in this fixture. This is not the production watchdog
protocol: the trusted launcher and channel provenance are assumed, descendant
membership and migration protection are not proved, and tracing ownership,
crash recovery and cleanup under failure remain unresolved.

The next experimental observer must not manufacture a direct-child handle
for that nested helper. A same-thread owner can retain the transferred pidfd,
the observed outer PID and explicit tracing state, returning the owner on
every partial attach, wait or detach error. The caller must separately ensure
that the gated helper stays alive and unreaped until tracing ownership is
established, that no other tracer, waiter or reaper can interfere throughout
ownership, and that procfs and PID namespace observations match. A retained pidfd does not pin the
numeric PID after reaping. Once a terminal ptrace status is consumed or a
detach succeeds, no further numeric-PID operation may use this owner.

The nested observer can also stop at the trusted helper one-byte gate-read
syscall and check its architecture, syscall number, descriptor and length.
A rejected stop is recovery-only and cannot be resumed as a verified launch.
This check does not authenticate the pipe, establish exclusive gate ownership,
or compose the watchdog release protocol; those remain separate obligations.
The nested gate preparation composes a pidfd target check, protected cgroup
membership, pipe identity and the gate-read stop while retaining the caller
owned observer on failure. These are point-in-time observations under explicit
unsafe caller obligations; they do not themselves authorize gate release or
establish crash-safe transaction recovery.
An additional sole-writer gate operation composes these observations with a
release or revocation decision. It retains caller-owned observer and recovery
handles, but is not a watchdog process, peer-liveness protocol, transaction
owner, or crash-safe launch. A failed gate write remains ambiguous.
The nested peer-aware decision can use the existing bounded release protocol
to reject a disconnected peer and verify the stopped helper before writing.
Peer death can still race the write; callers must retain independent cgroup and
transaction recovery and authenticate the channel. This is not a complete
watchdog process or durable recovery implementation. Its timeout applies per
operation rather than as one end-to-end deadline.

Timeout, unexpected stop, tracer death, lost wait ownership and failed detach
are ambiguous: retain the exact pidfd and independent cgroup recovery; do not
release storage or assert that the tracee or descendants are gone. Drop must
not silently signal or reap. A production integration additionally needs a
trusted launch-bound channel, gate identity and blocked-read proof, preplaced
protected cgroup, explicit parent/reaper coordination and durable failure
recovery. Tests must cover successful nested exec, closed gate, malformed or
wrong identity, attach failures, timeout, unexpected stop and retained
recovery, including a real disposable guest. This design remains an unsafe
caller contract until those assumptions are demonstrably enforced.

After the real helper kernel exec stop, only a versioned launch-bound event may
be forwarded to the storage owner. That event is post-exec, can precede
publication, and does not attest executable identity or absence of effects.
Publication failure, lost acknowledgement, duplicate or reordered messages,
tracee exit, observer or launcher death, timeout and cleanup failure all
retain the journal, mount and independent cgroup recovery authority; errors
are not evidence of no effects. Recovery must terminate and observe the cgroup,
wait or reap only owned children, and leave ambiguous storage intact. An empty
cgroup does not prove mount or namespace quiescence.

A protected preparing journal may additionally record a boot-scoped observation
of a retained cgroup directory (boot ID, device and inode). A no-clobber staged
publication preserves ambiguous sync outcomes, and a retained cgroup can be
compared with the record or used to resolve a matching uncertain publication.
This detects mismatches and records from another boot; it is not authentication
or recovery authority. Cgroup inode reuse, replaced paths or untrusted procfs
can invalidate the comparison. The caller must protect the journal, hierarchy,
and live descriptor, establish exclusive transaction ownership and keep an
independent guardian. No cleanup or payload release is authorized by the
association alone, and no production runtime currently composes this check.

An outer recovery owner can retain an adopted journal lock alongside the
watchdog process and its cgroup handle. Waiting returns separate watchdog and
cgroup cleanup observations while the owner retains both handles on failure.
This composition does not authenticate their association, preserve authority
if the outer owner dies, reap unrelated descendants, or establish mount
quiescence. It is not yet a production guardian launch or restart protocol.
The guardian status observer reads a bounded response under an absolute
deadline from a caller-authenticated connected socket. It rejects malformed,
ambiguous or authority-claiming status and validates its journal record. The
snapshot remains historical observation only: it is not proof of present
quiescence, durability, endpoint identity or authority to recover or clean up.
A one-shot sender retains its preparing journal and cgroup handles while it
checks the transaction association, transfers the lock and waits for an exact
acknowledgement. Failed or ambiguous transfers cannot be retried on that
sender. A disposable guest exercises this transfer between distinct owner and
guardian processes before releasing a gated payload. The caller must protect
the channel and paths and retain independent recovery authority; the reply
neither authenticates the guardian nor proves it survives the transfer.
A dedicated internal transaction guardian can adopt a preparing journal and
retain its lock, cgroup and owner pidfd in a separate process. After owner
exit it attempts cgroup cleanup and records ExecutionUnknown, preserving the
two outcomes separately and continuing to hold its lock. An adoption or ACK
failure retains any received lock. This trusted primitive is not a complete
runtime: the caller must authenticate and protect all endpoints, arrange
independent guardian-death recovery, exclude concurrent writers, and establish
mount quiescence. It does not implement a restart protocol or cleanup permit.
The gated owner can prepare a mounted workspace and receive a separate,
nonce-bound authorization for a fixed offline payload. Its trusted outer owner
retains the direct guardian, transfers that guardian pidfd over the private
channel and preserves the journal and cgroup for recovery. A preparation
report is not authorization, and a lost authorization acknowledgment does not
prove that execution did not start. The owner retains its mounted workspace
and reports incomplete observations as unknown; the outer owner must fence
the processes and reconcile uncertain journal state before any cleanup.
This remains a caller-protected experimental composition, not a production
runtime or a claim of mount quiescence or crash-safe restart recovery.
The retained launch composition attempts guardian handoff, workspace gate,
preparation observation and payload authorization once each. On any failure
it returns the launch with its journal, cgroup and child handles intact and
the failed stage; an authorization failure may still mean the payload ran.
This is a trusted internal composition, not authenticated production startup,
automatic cleanup or durable recovery.
An outer owner can retain a separate journal lock and cgroup handle while
observing the guardian as its direct child. Once guardian death is observed,
it can attempt cgroup cleanup and record ExecutionUnknown as separate results;
timeouts do neither. This remains a caller-protected primitive: it requires
exclusive wait and journal ownership, independent recovery if the outer owner
dies, and separate proof of quiescence before inspecting or removing storage.
During nested launches, the watchdog also checks its private owner-lifetime
channel while waiting for helper readiness, ptrace stops and exec-event
acknowledgement. Owner loss in those waits interrupts the attempt and retains
the existing cleanup obligations; it is not proof of process or storage
quiescence. Setup stream and incoming descriptor waits also observe owner
loss. Descriptor validation, acknowledgement and individual kernel operations
remain bounded by their existing timeouts, not by an immediate owner-death
guarantee.
For an independently established unresolved execution, the outer owner
can attempt recovery and append ExecutionUnknown while retaining both results
and all handles. The publication is single-attempt, including pre-publication
failures, and an ambiguous sync requires independent reconciliation. This record
does not attest guardian death, process or mount quiescence, or permit cleanup.
A disposable KVM test now composes the actual nested watchdog, gated helper,
payload exec observation, protected cgroup association and retained journal:
after a payload marker appears, the outer owner kills the watchdog, attempts
cgroup cleanup and records ExecutionUnknown. This controlled test does not
establish authenticated authority, mount quiescence, durable restart recovery,
or a supported production launch path.

An experimental outer owner monitor may retain the guardian recovery handle
and an exclusively owned direct owner child. It observes guardian death before
signalling and reaping that owner. Recovery is a separate explicit call after
the caller resolves interrupted journal writes. Fencing requires authorization
to stop the owner whether or not its payload outcome is known; it neither
publishes an outcome nor authorizes cleanup. Publishing ExecutionUnknown still
requires an independently established unresolved execution. Timeouts
and errors retain the handles; each wait has its own best-effort deadline.
This requires caller-authenticated identities, exclusive journal writers and
waiters, protected paths, and independent recovery if the monitor dies. It
does not fence owner descendants that possess journal authority, resolve prior
ambiguous writes, prove mount quiescence, or implement a production launcher.
The monitor can explicitly re-sync an independently identified expected head
after fencing. A controlled guest pauses a live journal writer before file sync
and at both post-publication directory syncs, then fences it and checks mismatch
rejection and expected-head re-sync. This does not identify the expected record
for a real caller, resolve unrelated sidecars, or qualify a mounted workload.
The guarded manager also exposes its one-shot interrupted-intent resolution
after its tracked manager, cgroup and retained guardian have been fenced. The
caller must independently authenticate the expected intent and journal, fence
all other writers (including the watchdog if applicable), and resolve
the represented operation and prior ambiguity. Once fencing preconditions hold,
an attempted resolution consumes the handle even on error and retains
authority; success is not a cleanup permit or a complete restart protocol.
If an owner launch was attempted, resolution also requires successful fencing
and reaping of the retained identified owner. A failed launch or an unidentified
owner remains unresolved even after its raw child handle is transferred.
An experimental separate owner-loss supervisor can retain a journal bundle,
the cgroup and exact pidfds for the launcher, manager, guardian, transaction
owner, watchdog, custodian and recovery owner. It observes their loss and
attempts to fence all of them and the cgroup, retaining the journal afterward.
The launcher observes supervisor loss on a separate thread and attempts to
fence the manager, guardian, transaction owner, watchdog and cgroup; a retained
control endpoint wakes the supervisor if that monitor disappears. The guarded
launcher can transfer its single gate writer to that supervisor, which validates
its pipe type, acknowledges custody, checks retained participants and performs
the one-shot release. An interrupted handoff or missing release acknowledgement
leaves the outcome unresolved and triggers shutdown of the request channel.
The caller still protects every descriptor alias and must fence before recovery.
This is not
independent of launcher death or abort, and an observation-to-release race
remains. Startup readiness is not continuous supervision and does not authorize
payload release. It does not authenticate same-user peers,
eliminate journal aliases, prove mount quiescence or provide restart recovery.

### Proposed single release authority

This section is a design target, not a description of a supported runtime. The
current multi-party gate protocol above does not implement these invariants.
Checking multiple pidfds and then writing a gate cannot atomically establish
that every checked process is still alive at the write. Moving the write to a
different observer does not remove that race.

Replace the release-time dependency on those separate participants with a
dedicated authority process. Before handoff, the existing preparation actors
remain responsible for failing closed. After a validated handoff, the
authority alone owns the journal write capability, the sole gate writer, the
workload identity, cgroup and mount handles, and same-thread ptrace ownership.
It is a dedicated single-threaded process; alternatively an implementation must
prove that any tracing-thread exit, panic or unrecoverable failure terminates
the entire authority process. `PTRACE_O_EXITKILL` is tied to the tracer thread,
whereas a sibling could otherwise survive holding the journal lock and prevent
process-death-based recovery. A hung tracer also requires an independently
bounded recovery path; another thread retaining authority is not sufficient.
Former preparation actors must no longer hold resources or responsibilities
needed for safe execution or recovery; otherwise their departure is a failed
handoff, not an ignorable event. Close inherited or duplicated writable journal
and gate descriptors, and ensure the workload cannot acquire or export them.
These are obligations to prove, not properties of the current handles.

The authority starts and traces the authenticated helper, verifies it stopped at
the expected gate read, and records a durable release intent before queuing the
gate byte. The intent binds the transaction and its exact expected journal
position to a unique one-shot attempt nonce, boot-scoped helper identity and
the verified gate association. Validate these identities against retained live
handles; serialized numbers alone are not authentication. Publish through a
bounded exclusive durable operation, sync the intent file and every directory
whose entries changed, and proceed only after all required syncs succeed and the
confirmed intent is revalidated. An interrupted or failed write, rename or sync
is ambiguous even if its effects are visible; torn, conflicting, missing or
unverifiable records fail closed. No attempt nonce can authorize a second release.

The helper remains stopped while the byte is queued. The authority then
continues that tracee itself and observes its kernel exec stop. Continuing the
tracee is the proposed authorization linearization point; it is not proof of
continuous confinement or that the payload initialized or completed. A
missing acknowledgement, failed write, interrupted continuation or authority
crash is ambiguous even if the operation may have taken effect. Recovery treats
every unresolved intent as potentially
executed, never retries release, and requires fencing and reconciliation before
any cleanup or journal outcome is published.

Experimental same-thread and guarded-manager compositions record a single
head-bound execution-release intent before queuing or transferring the stopped
helper gate. Protected-journal transitions and result-publication intents
reject an unresolved release intent, including after launcher death and process
fencing. This is not a complete authority transfer: other launch paths do not
use it, low-level raw journal publication can bypass the fence, and there is no
authenticated intent-resolution or restart protocol.
Prepublication errors require caller-enforced nonretry; the API cannot enforce
that rule across other paths or process death. It neither supplies an
independent recovery owner nor closes the multi-party race in existing paths.

Kernel-enforced confinement must already hold before the tracee can proceed.
The complete workload process tree must remain in an identified transaction
cgroup and a private, controlled mount and PID namespace. Required policy must
prevent writes outside the retained result, unsafe external IPC, unintended
network effects, cgroup escape, privileged operations and transfer of protected
handles. A PID namespace init and cgroup provide complementary lifetime and
fencing mechanisms, but a signal or a cgroup kill request is not proof that all
processes and mounts are quiescent. No generic guarantee follows merely from
`PTRACE_O_EXITKILL`: it applies only while a tracee remains attached to its
tracer thread, not to an unattached helper, detached payload or all descendants.
Workloads must not be released unless the required kernel features and enforced
policies are actually established and verified.

A separately protected recovery service must retain enough authenticated,
boot-scoped transaction identity to find and fence the exact workload after
authority loss or restart. Before release it retains protected references to
the workload mount namespace and mounted storage identities, or establishes a
separately reviewed reconstruction mechanism that proves the same identities.
After reboot, lost namespace handles cannot simply be reconstructed from a
cgroup or boot ID: if retained mount ownership and absence of external holders
cannot be independently established, recovery remains blocked with results
preserved. It must not share a writable journal capability with
the active authority. Recovery must first establish authority death, exclude
all prior writers and aliases, stop the complete workload, prove process and
mount quiescence, and acquire independent exclusive journal ownership. Only
then can it reconcile an interrupted publication and resume the documented
state machine. A duplicated file description and its advisory lock do not
prove writer exclusion; writable aliases, inherited handles, mount holders and
out-of-cgroup processes require separate protection and verification. Reboot
recovery must not identify a process by a recycled PID or assume that a missing
status acknowledgement proves non-execution. If ownership, identity, fencing
or quiescence is uncertain, retain the result and fail closed.

The authority and recovery service are trusted infrastructure. A private
socket or same-user credentials alone do not authenticate a hostile process
of the same UID, and an external lifecycle manager is needed if automatic
recovery must restart after both processes exit. The supported threat model
must explicitly state who can access the journal, manipulate cgroups or mounts,
and restart the service. In particular, arbitrary host reads, devices, shared
resources, external communications, disclosures and charges can have effects
that cannot generally be rolled back; the runtime must reject unsupported
operations or describe an explicit weaker mode, not claim universal rollback.

Qualification must inject failure before attachment, after the release intent,
after queuing the byte, immediately before and after continue, at the exec stop,
after detach, and with running descendants. It must exercise each former
participant dying at the old final-poll/write boundary, prove either that the
handoff had not completed or that its absence no longer removes a safety
capability, and test authority and recovery-service loss, journal aliases,
ambiguous sync, torn or mismatched attempt records, duplicate attempt, restarts,
lost namespace handles, retained mount holders and failed fencing. Test tracer
thread exit, panic and blocking with a surviving sibling as well as process
death. No experimental slice or passing guest fixture alone authorizes
production use.

An independently protected recovery owner can adopt a retained custodian bundle
and attempt a single exact-head sync followed by `ExecutionUnknown` publication.
Failure retains the journal handle and consumes the attempt. The caller must
authenticate the head and bundle, fence all writers, resolve prior ambiguities,
and retain another recovery owner; the handoff and resulting record alone do
not establish restart safety or authorize cleanup.

An experimental separate recovery-owner process can be started before the
custodian, receive its pidfd through a private setup channel, and retain a
validated journal, cgroup and writer bundle after a fenced handoff. It continues
waiting across ordinary polling timeouts and reports observed custodian death
while retaining the bundle. Guest tests exercise delayed handoff and death with
real descriptors. These status bytes are observations only: private sockets
and credentials do not authenticate hostile same-user or privileged peers,
the owner is not independently supervised, and writer exclusion, restart and
mount quiescence are not established. This process is not a production launcher
and cannot authorize payload execution, reconciliation, rollback or cleanup.
Another controlled guest test leaves the journal preparing and the exec event
unacknowledged, observes an actual payload marker, kills the watchdog, and
records ExecutionUnknown. It demonstrates the release-to-publication gap,
not an authenticated handoff or a complete recovery protocol.

Before any integration claim, disposable stable-kernel KVM tests must exercise
distinct outer and inner PID namespaces and prove the observed exec belongs to
the intended helper, not the wrapper. Include a successful restricted payload
with a retained marker; a wrong pidfd or channel; early helper, launcher and
observer death; rejected and lost acknowledgements; a live descendant; timeout
and cleanup failure; and PID reuse or reaping ambiguity. Confirm no release on
failed prerequisites and retain process and mount recovery evidence on every
ambiguous path. Cover unsupported ptrace or namespace configurations and
verify there is no automatic weakening of the selected profile.

The standalone `offline_syscalls` module compiles an experimental native
x86_64/aarch64 default-deny seccomp allowlist. It is not integrated into the
launcher and is not the profile described below: it does not establish or
verify namespaces, descriptor hygiene, capabilities, device or filesystem
boundaries. It denies unknown calls, network socket creation, io_uring,
namespace-creating clone flags, and clone3. It allows ordinary filesystem and
process operations whose safety depends on the other layers. In particular,
it cannot distinguish transaction files from host files, and signals require
a verified private PID namespace. Some modern libraries use clone3 for process
creation and will fail because this primitive intentionally returns EPERM for
clone3. It may break normal workloads. Failing to
compile or install the policy must prevent execution; it does not authorize a
fallback. The complete cross-architecture guest test matrix remains pending.

The dedicated helper also has an explicit, opt-in capability reduction step
for the experimental offline-restricted policy. It clears and verifies the
bounding, effective, permitted, inheritable and ambient capability sets and
sets `no_new_privs` before installing the syscall filter; any failure aborts
before payload execution. Clearing a nonempty bounding set requires suitable
authority such as CAP_SETPCAP in the owning user namespace, so callers must
arrange it or accept a fail-closed error. This step does not itself isolate the
filesystem, processes, devices or network and is not a production launcher.

This is a design and test plan, not implemented enforcement. The existing
socket filter and trusted exec helper do **not** implement this profile. The
initial profile favors a small supported workload set over unrestricted Linux
compatibility. Missing kernel primitives, unrecognized architectures, unknown
syscalls, inability to drop capabilities or inability to prove the required
mount and process boundaries must stop before payload execution. The profile
cannot promise rollback of information disclosure, stdio, external effects,
kernel bugs or unmodeled kernel interfaces.

### Authority and filesystem prerequisites

- Start from a trusted supervisor and single-threaded helper. Establish the
  private mount, user, PID, IPC, UTS and network namespaces and transaction-owned
  overlay described above; make propagation private. Secure the helper binary,
  its environment, arguments and setup channel. Close all non-allowlisted fds,
  including io_uring, pidfds, host directory fds, namespace fds, device fds and
  sockets, before the final policy. Standard streams are supervisor-owned pipes
  and explicit non-rollbackable communication exceptions, not inherited host
  files, terminals or sockets. Verify descriptor identity and flags rather than
  accepting a claimed fd number as authority.
- Clear effective, permitted, inheritable, ambient and bounding capability
  sets, disable privilege gain with `no_new_privs`, reject setuid/file-capability
  elevation, and verify these conditions before payload exec. Capabilities in a
  user namespace are not by themselves a safe policy. Restrict `/proc` to a
  fresh private PID namespace and do not expose host procfs, sysfs, securityfs,
  debugfs, tracefs, bpffs, cgroupfs, kernel control files, host IPC endpoints or
  writable host paths. Do not mount writable filesystem or hardware devices.
  Nested mounts and special objects in input trees need rejection or an explicit
  separately reviewed adapter; normal filesystem reads alone are not a safety
  guarantee.
- Expose only an audited minimal private `/dev` set, initially `null`, `zero`,
  `full`, `random` and `urandom`, with suitable mount flags and no externally
  writable device controls. The exact device behavior and randomness semantics
  remain an explicit exception. No PTY or host terminal is exposed initially.
  Deny creating device nodes and prevent access through preexisting descriptors.

### Syscall boundary

After namespace/mount setup and descriptor closure, the dedicated helper installs
an architecture-specific seccomp allowlist with a default deny action before
payload exec; unknown and future syscalls must not become implicitly allowed.
Validate the native audit architecture and reject compatibility ABIs, including
x86 `int 0x80` and x32, unless independently supported and tested. Maintain
separate reviewed syscall/argument policies for x86_64 and aarch64. The final
policy is inherited by descendants and must not be removable or replaceable by
them; helper startup and the payload's dynamic loader must be tested against the
actual installed filter. A seccomp check only sees syscall numbers and scalar
arguments: it cannot safely inspect pointed-to paths or structures. It is not a
replacement for mount, descriptor, capability, Landlock or process isolation.

Initially deny all `ioctl` operations; selected terminal or device operations
are future reviewed exceptions, not broad numeric allowlists. Deny `mount`,
`umount2`, `pivot_root`, `chroot`, `open_tree`, `move_mount`, `fsopen`,
`fsconfig`, `fsmount`, `fspick`, `mount_setattr`, `setns`, `unshare`, and
namespace-creating `clone` flags. Fail closed for `clone3` until its pointed-to
flags can be mediated without a time-of-check/time-of-use race; normal
`clone`/`fork`/`exec` are allowed only as needed within the controlled process
boundary. Deny `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp`,
`pidfd_getfd` and other cross-process inspection or mutation paths; use a
private PID namespace and no host `/proc` so signals and pidfds cannot target
external processes. Permit ordinary signals only to in-namespace processes,
after validating that the namespace boundary makes that true; kill/reaping is
controlled by the supervisor outside the payload's authority.

Deny `bpf`, `perf_event_open`, `io_uring_setup`, `io_uring_enter`,
`io_uring_register`, `userfaultfd`, keyring operations (`add_key`, `request_key`,
`keyctl`), `quotactl`, `swapon`, `swapoff`, `reboot`, `kexec_load`,
`kexec_file_load`, module loading/unloading, kernel key or policy controls,
and privileged clock, scheduler and system configuration interfaces. The
allowlist, not this illustrative list, is authoritative; new alternate or
indirect kernel interfaces require explicit review. Deny access to non-owned
cgroups, prevent task migration, and keep delegated cgroup management fds and
paths outside the payload; a private cgroup namespace alone does not establish
ownership or stop migration.

Offline mode denies external networking by an unshared network namespace, no
host network fds and an explicit socket policy, not by seccomp alone. The
Landlock ABI 9 combined pathname/abstract policy may permit domain-local Unix
IPC; the fallback blocks `connect`, message syscalls and other interfaces, so
some local IPC and applications are intentionally unsupported. Network-capable
future profiles require a separate external-effects contract. For both paths,
deny indirect access through `io_uring`, descriptor transfer and inherited or
reopened host descriptors. Even permitted reads, polling and ordinary file
operations can have side effects when applied to special or remote objects;
the initial profile must exclude those objects or declare the exception.

### Required disposable-guest tests

Run the following on supported x86_64 and aarch64 kernels, including ABI 8
fallback and ABI 9+ Landlock. Each test must prove its payload ran, distinguish
setup failure from policy denial and check host-side state, not just an errno.
Use only disposable test fixtures, no real host services or destructive targets.

| Area | Positive control | Required adversarial check |
| --- | --- | --- |
| Syscall/ABI | Loader, basic compute, ordinary workspace read/write, fork/exec and local process signals work when supported. | Unknown syscall, x32/compat ABI, denied syscall and unsupported architecture abort or deny; no alternate ABI bypass. |
| Files/mounts | Overlay changes and metadata are visible inside and discarded after quiescence. | Mount API family, nested namespace, host mount propagation, device nodes, nested mounts, symlink/path replacement and write-through attempts cannot change host fixtures. |
| Devices/ioctl | Audited private `/dev` reads/writes work as specified. | Arbitrary ioctl, host device paths, leaked device fds and device-node creation are denied without host effects. |
| Process/signals | In-namespace parent/child signaling and wait work. | Host-process signal, pidfd, ptrace, process-vm and procfs access fail; reparented and long-lived descendants are killed and reaped. |
| Networking/IPC | Domain-local IPC works only for the selected supported policy. | Host pathname/abstract sockets, TCP/UDP, descriptor passing, leaked sockets and io_uring variants cannot produce external traffic. |
| Kernel state | Ordinary permitted workload execution completes. | eBPF, perf, keyrings, userfaultfd, modules, system settings and non-owned cgroup operations are denied with no external state change. |
| Failure/cleanup | Correct setup and explicit stdio exchange succeed. | Inject failed namespace, fd closure, filter install, capability drop, mount, exec, termination and unmount; payload never runs after setup failure and storage is not discarded while still in use. |

Tests must also exercise seccomp installation and denial through the final exec
path, retained and reacquired descriptors, interrupted or killed helpers, and
post-run cleanup retries. Any missing test is an unverified assumption, not a
passed security gate. Review the allowlist and generated BPF for each supported
architecture before integration into the launcher.
