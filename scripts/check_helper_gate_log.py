#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

import re
import sys
from pathlib import Path


def main() -> int:
    init, log = (Path(arg) for arg in sys.argv[1:])
    selections = re.findall(r"/helper-gate-test --ignored --exact ([A-Za-z0-9_]+)", init.read_text())
    if not selections or len(set(selections)) != len(selections):
        print("Helper-gate selections are empty or duplicated", file=sys.stderr)
        return 1
    console = log.read_text(errors="replace")
    for selection in selections:
        if f"test {selection} ... ok" not in console:
            print(f"Helper-gate test {selection} did not pass; inspect {log}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
