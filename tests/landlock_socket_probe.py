#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

"""Probe Landlock Unix-socket isolation on an isolated Linux test machine.

This is a kernel capability probe, not proof that backwrap applies this policy.
It uses only temporary sockets and exits nonzero when a required case fails.
"""

import ctypes
import errno
import os
import platform
import socket
import tempfile

LIBC = ctypes.CDLL(None, use_errno=True)
CREATE_RULESET = 444
RESTRICT_SELF = 446
CREATE_RULESET_VERSION = 1
PR_SET_NO_NEW_PRIVS = 38
RESOLVE_UNIX = 1 << 16
SCOPE_ABSTRACT_UNIX_SOCKET = 1


class Ruleset(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


def checked(result, operation):
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, f"{operation}: {os.strerror(code)}")
    return result


def require_denied(operation, description, expected_errno):
    try:
        operation()
    except OSError as error:
        if error.errno == expected_errno:
            print(f"PASS: {description} denied ({error.errno})", flush=True)
            return
        raise
    raise AssertionError(f"{description} unexpectedly succeeded")


def connect_stream(address):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.connect(address)


def send_datagram(address):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
        client.sendto(b"probe", address)


def probe_connection(address, expected_errno, description):
    # Socket creation is outside the checked operation, so a restriction on
    # socket creation cannot masquerade as a successful connection test.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        require_denied(lambda: client.connect(address), description, expected_errno)


def probe_datagram(address):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
        require_denied(
            lambda: client.sendto(b"probe", address),
            "external pathname datagram", errno.EACCES,
        )


def child(path, datagram, abstract):
    version = checked(LIBC.syscall(CREATE_RULESET, 0, 0, CREATE_RULESET_VERSION), "query ABI")
    if version < 9:
        raise RuntimeError(f"Landlock ABI 9 required, found ABI {version}")
    ruleset = Ruleset(RESOLVE_UNIX, 0, SCOPE_ABSTRACT_UNIX_SOCKET)
    fd = checked(LIBC.syscall(CREATE_RULESET, ctypes.byref(ruleset), ctypes.sizeof(ruleset), 0), "create ruleset")
    checked(LIBC.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "set no_new_privs")
    checked(LIBC.syscall(RESTRICT_SELF, fd, 0), "restrict self")
    os.close(fd)
    probe_connection(path, errno.EACCES, "external pathname stream")
    probe_datagram(datagram)
    probe_connection(abstract, errno.EPERM, "external abstract stream")
    with tempfile.TemporaryDirectory(prefix="backwrap-ll-local-") as directory:
        local = os.path.join(directory, "local.sock")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(local)
            listener.listen(1)
            connect_stream(local)
            connection, _ = listener.accept()
            connection.close()
        local_datagram = os.path.join(directory, "local-dgram.sock")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
            receiver.bind(local_datagram)
            send_datagram(local_datagram)
            assert receiver.recv(16) == b"probe"
        local_abstract = f"\0backwrap-local-{os.getpid()}"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(local_abstract)
            listener.listen(1)
            connect_stream(local_abstract)
            connection, _ = listener.accept()
            connection.close()
    print(f"PASS: local pathname stream/datagram and abstract stream allowed; Landlock ABI {version}", flush=True)


def main():
    if platform.machine() not in ("x86_64", "aarch64"):
        raise SystemExit("Landlock syscall numbers have not been verified for this architecture")
    with tempfile.TemporaryDirectory(prefix="backwrap-ll-host-") as directory:
        path = os.path.join(directory, "host.sock")
        datagram = os.path.join(directory, "host-dgram.sock")
        abstract = f"\0backwrap-probe-{os.getpid()}"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener, \
             socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver, \
             socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as abstract_listener:
            listener.bind(path)
            listener.listen(1)
            receiver.bind(datagram)
            abstract_listener.bind(abstract)
            abstract_listener.listen(1)
            # Prove the host listeners are usable before confining the child.
            connect_stream(path)
            connection, _ = listener.accept()
            connection.close()
            send_datagram(datagram)
            assert receiver.recv(16) == b"probe"
            connect_stream(abstract)
            connection, _ = abstract_listener.accept()
            connection.close()
            pid = os.fork()
            if pid == 0:
                try:
                    # The child must not rely on inherited host socket handles.
                    listener.close()
                    receiver.close()
                    abstract_listener.close()
                    child(path, datagram, abstract)
                except BaseException as error:
                    print(f"FAIL: {error}", flush=True)
                    os._exit(1)
                os._exit(0)
            _, status = os.waitpid(pid, 0)
            if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
                raise SystemExit("Landlock probe failed")


if __name__ == "__main__":
    main()
