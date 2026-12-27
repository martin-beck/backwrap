#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

"""Run host checks in an exclusively owned, disposable Cargo target."""

import os
import ctypes
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

COMMANDS = (
    ("python3", "scripts/check_license_headers.py"),
    ("python3", "-m", "unittest", "discover", "-s", "scripts", "-p", "test_*.py"),
    ("cargo", "fmt", "--all", "--", "--check"),
    ("cargo", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"),
    ("cargo", "test", "--locked"),
)


def same_directory(fd, parent_fd, name):
    """Detect replacement before cleanup; the parent must remain private."""
    expected = os.fstat(fd)
    current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    return stat.S_ISDIR(current.st_mode) and (expected.st_dev, expected.st_ino) == (
        current.st_dev, current.st_ino
    )


def descendants_quiescent(timeout=2):
    deadline = time.monotonic() + timeout
    while True:
        try:
            descendant, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return True
        if descendant == 0:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)


def run():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "could not track check descendants")
    root = Path(__file__).resolve().parent.parent
    scratch_root = os.environ.get("BACKWRAP_DEV_SCRATCH_ROOT")
    if not scratch_root:
        raise RuntimeError("set BACKWRAP_DEV_SCRATCH_ROOT to a private 0700 directory")
    # A private, user-owned parent prevents other users replacing the owned name.
    parent_fd = os.open(scratch_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    parent = os.fstat(parent_fd)
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        os.close(parent_fd)
        raise RuntimeError("scratch root must be owned by the current user and mode 0700 or stricter")
    parent_path = Path(scratch_root).resolve(strict=True)
    scratch = Path(tempfile.mkdtemp(prefix="backwrap-dev-check-", dir=parent_path))
    name = scratch.name
    scratch_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    env = os.environ.copy()
    # Keep compiler writes anchored to the opened directory even if its name
    # is replaced; descendants refer to this live supervisor descriptor.
    env["CARGO_TARGET_DIR"] = f"/proc/{os.getpid()}/fd/{scratch_fd}/target"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    child = None
    interrupted = 0

    def interrupt(signum, _frame):
        nonlocal interrupted
        interrupted = signum
        if child is not None:
            try:
                os.killpg(child.pid, signum)
            except ProcessLookupError:
                pass
        raise InterruptedError(f"interrupted by signal {signum}")

    previous = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGINT, signal.SIGTERM)}
    status = 0
    process_group = None
    try:
        for command in COMMANDS:
            if interrupted:
                break
            child = subprocess.Popen(command, cwd=root, env=env, start_new_session=True)
            process_group = child.pid
            status = child.wait()
            child = None
            process_group = None
            if not descendants_quiescent():
                raise RuntimeError("check left live descendants; scratch must be preserved")
            if status:
                break
        if interrupted:
            status = 128 + interrupted
    except InterruptedError:
        status = 128 + interrupted
        if child is not None:
            try:
                child.wait(timeout=10)
                os.killpg(child.pid, 0)
            except ProcessLookupError:
                child = None
                process_group = None
            except subprocess.TimeoutExpired:
                pass
    except Exception as error:
        print(f"Development checks failed to launch: {error}", file=sys.stderr)
        status = 1
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        try:
            if not descendants_quiescent():
                raise RuntimeError("remaining or unreaped descendant; cleanup requires inspection")
            if child is not None:
                raise RuntimeError("child termination was not confirmed")
            if process_group is not None:
                raise RuntimeError("process group termination was not confirmed")
            if same_directory(scratch_fd, parent_fd, name):
                # Traverse entries relative to the retained descriptor, never
                # a replacement of the scratch directory pathname.
                if not shutil.rmtree.avoids_symlink_attacks:
                    raise RuntimeError("safe fd-relative cleanup is unavailable")
                for entry in os.scandir(scratch_fd):
                    if entry.is_dir(follow_symlinks=False):
                        shutil.rmtree(entry.name, dir_fd=scratch_fd)
                    else:
                        os.unlink(entry.name, dir_fd=scratch_fd)
                if not same_directory(scratch_fd, parent_fd, name):
                    raise RuntimeError("owned scratch directory was replaced during cleanup")
                os.rmdir(name, dir_fd=parent_fd)
            else:
                raise RuntimeError("owned scratch directory was replaced")
        except (OSError, RuntimeError) as error:
            print(f"Cleanup refused or failed; preserve and inspect {scratch}: {error}", file=sys.stderr)
            status = status or 1
        finally:
            os.close(scratch_fd)
            os.close(parent_fd)
    return status


if __name__ == "__main__":
    try:
        sys.exit(run())
    except (OSError, RuntimeError) as error:
        print(f"Development checks could not start: {error}", file=sys.stderr)
        sys.exit(1)
