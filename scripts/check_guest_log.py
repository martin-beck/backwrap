#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT
"""Validate the bounded image-qualification console evidence."""

import argparse
from pathlib import Path
import re
import sys

MAX_LOG_BYTES = 16 * 1024 * 1024
WARNING = re.compile(rb"BTRFS warning \(device [^\r\n)]{1,128}\): unable to release extent buffer")
RESULT = re.compile(rb"^BACKWRAP_IMAGE_GUEST_RESULT=0\r?$", re.MULTILINE)
ANY_RESULT = re.compile(rb"^BACKWRAP_IMAGE_GUEST_RESULT=[^\r\n]*\r?$", re.MULTILINE)


def validate(path: Path) -> str | None:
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
    if len(RESULT.findall(data)) != 1 or len(ANY_RESULT.findall(data)) != 1:
        return "guest console log does not contain exactly one successful image qualification result"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("console", type=Path, help="retained guest console log")
    args = parser.parse_args()
    error = validate(args.console)
    if error:
        print(f"Image qualification failed: {error}. Console: {args.console}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
