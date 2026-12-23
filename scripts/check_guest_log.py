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


def validate(path: Path, marker: str = "BACKWRAP_IMAGE_GUEST_RESULT") -> str | None:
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
            "accepting qualification"
        )
    prefix = re.escape(marker.encode("ascii"))
    result = re.compile(rb"^" + prefix + rb"=0\r?$", re.MULTILINE)
    any_result = re.compile(rb"^" + prefix + rb"=[^\r\n]*\r?$", re.MULTILINE)
    if len(result.findall(data)) != 1 or len(any_result.findall(data)) != 1:
        return "guest console log does not contain exactly one successful image qualification result"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("console", type=Path, help="retained guest console log")
    parser.add_argument(
        "--result-marker",
        choices=("BACKWRAP_IMAGE_GUEST_RESULT", "BACKWRAP_GUEST_RESULT"),
        default="BACKWRAP_IMAGE_GUEST_RESULT",
    )
    args = parser.parse_args()
    error = validate(args.console, args.result_marker)
    if error:
        print(f"Image qualification failed: {error}. Console: {args.console}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
