# Local coordination recovery

Backwrap coordination is local and private. The SQLite authority and its
control database must be backed up together; copying a database file while
writers run, or importing Markdown projections, is not a full-history backup.
The upstream Coordinator v0.7.21 `backup-sqlite` and `restore-sqlite` commands
are the supported paired operations. Preserve the state checkout, project
profile, binding, backend selector, coordinator version and private runtime
configuration separately. The bundle does not contain the runtime configuration
or credentials. Protect these materials and their parent directories against
untrusted access and modification.

## Backup

From the bound local state root, use a new, private destination under a trusted
parent. This uses the online SQLite backup API under coordinator locks and
requires a released control session and no unresolved barrier or intent:

```sh
PYTHONDONTWRITEBYTECODE=1 tools/handoffctl backup-sqlite /private/new-bundle
```

The destination must not exist. Preserve the completed bundle, including its
manifest and both databases, together. Hashes detect accidental corruption;
they do not authenticate the bundle or prove its provenance. Retain older
backups rather than overwriting them. Backups made by older manual procedures
without the paired manifest are not directly usable with `restore-sqlite`.

## Offline restore

1. Stop **all** workers and other coordinator processes for this project,
   including those on other hosts. Confirm the original authority cannot be
   used while the restored copy is inspected or active. Coordinator locks do
   not fence a different copy or host. Preserve the original authority and
   backup; never restore over either one.
2. Prepare a private standalone state checkout at the compatible coordinator
   version with the same state-origin identity, `.handoffctl.json`,
   `coordinator.binding.json`, and `coordinator.backend.json`. Its `.runtime`
   must not exist. Do not publish this local state repository.
3. From that checkout root, restore the verified bundle and check it:

   ```sh
   PYTHONDONTWRITEBYTECODE=1 tools/handoffctl restore-sqlite /private/new-bundle
   PYTHONDONTWRITEBYTECODE=1 tools/handoffctl doctor
   PYTHONDONTWRITEBYTECODE=1 tools/handoffctl reconcile
   PYTHONDONTWRITEBYTECODE=1 tools/handoffctl snapshot
   ```

4. Recreate private runtime configuration for the recovery host, validate
   project and product paths, and inspect task history, outstanding claims,
   leases, execution fences and worktree bindings before authorizing workers.
   Establish operational fencing so exactly one authority can ever be active.

Recovery requires a Linux filesystem supporting atomic no-replace directory
rename. Never remove an incomplete-recovery marker to force startup. An error
may leave a private staging directory; a failed directory sync after publication
has an ambiguous outcome. Stop all users, preserve the checkout and bundle,
and inspect before retrying. This is not a guarantee against malicious same-user
path replacement, power loss, untrusted backups or an active remote authority.

`scripts/test_coordination_recovery.py` exercises these commands on a synthetic,
separately identified project; it does not restore the live Backwrap authority
or prove safe activation of a recovered copy. A real Backwrap restore drill
requires an explicitly scheduled complete authority shutdown and its own
independent verification.

Run the integration check with a local vendored coordinator checkout; the
explicit requirement makes a missing coordinator a failure instead of a skip:

```sh
BACKWRAP_REQUIRE_COORDINATOR_TESTS=1 \
BACKWRAP_COORDINATOR_STATE=/path/to/local/state \
  python3 -m unittest discover -s scripts -p test_coordination_recovery.py
```
