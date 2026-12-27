#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

import re
import sys
from pathlib import Path


def main() -> int:
    init, log = (Path(arg) for arg in sys.argv[1:])
    selections = re.findall(r"^\s*run_helper_gate_test ([A-Za-z0-9_]+)$", init.read_text(), re.MULTILINE)
    if not selections or len(set(selections)) != len(selections):
        print("Helper-gate selections are empty or duplicated", file=sys.stderr)
        return 1
    console = log.read_text(errors="replace")
    markers = re.findall(r"^BACKWRAP_HELPER_GATE=([^\r\n]*)\r?$", console, re.MULTILINE)
    expected = [f"{selection}:0" for selection in selections]
    if markers != expected:
        print(f"Helper-gate markers do not match successful test selections; inspect {log}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
