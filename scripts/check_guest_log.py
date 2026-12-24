#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT
"""Validate the bounded image-qualification console evidence."""

import argparse
from pathlib import Path
import re
import sys

MAX_LOG_BYTES = 16 * 1024 * 1024
WARNING = re.compile(
    rb"BTRFS warning \(device [^\r\n)]{1,128}\): unable to release extent buffer",
    re.IGNORECASE,
)


def validate(path: Path, marker: str = "BACKWRAP_IMAGE_GUEST_RESULT=0") -> str | None:
    try:
        with path.open("rb") as log:
            data = log.read(MAX_LOG_BYTES + 1)
    except OSError as error:
        return f"cannot read guest console log: {error}"
    if len(data) > MAX_LOG_BYTES:
        return "guest console log exceeds the 16 MiB qualification limit"
    if WARNING.search(data):
        return (
            "Btrfs reported an unreleased extent buffer during guest teardown; "
            "retain the guest artifacts and investigate the kernel warning before "
            "accepting qualification. Verify the selected kernel and matching "
            "modules; see docs/DEVELOPMENT.md for the observed affected and "
            "comparison builds. A different build must pass the same checks"
        )
    expected = re.escape(marker.encode("ascii"))
    prefix = re.escape(marker.split("=", 1)[0].encode("ascii"))
    result = re.compile(rb"^" + expected + rb"\r?$", re.MULTILINE)
    any_result = re.compile(rb"^" + prefix + rb"=[^\r\n]*\r?$", re.MULTILINE)
    if len(result.findall(data)) != 1 or len(any_result.findall(data)) != 1:
        return f"guest console log does not contain exactly one successful result: {marker}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("console", type=Path, help="retained guest console log")
    parser.add_argument(
        "--result-marker",
        choices=(
            "BACKWRAP_IMAGE_GUEST_RESULT=0",
            "BACKWRAP_GUEST_RESULT=0",
            "BACKWRAP_TEARDOWN_CONTROL_RESULT=0",
            "BACKWRAP_CONTROL=mount-only RESULT=0",
            "BACKWRAP_CONTROL=subvolume RESULT=0",
            "BACKWRAP_REBOOT_PHASE=prepare RESULT=0",
            "BACKWRAP_REBOOT_PHASE=verify RESULT=0",
        ),
        default="BACKWRAP_IMAGE_GUEST_RESULT=0",
    )
    args = parser.parse_args()
    error = validate(args.console, args.result_marker)
    if error:
        print(f"Guest qualification failed: {error}. Console: {args.console}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
