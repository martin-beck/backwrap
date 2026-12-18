#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

"""Check project-owned source headers, including files not tracked by Git."""

import os
from pathlib import Path
import sys

NOTICE = "Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved."
SPDX = "SPDX-License-Identifier: MIT"
PREFIXES = {
    ".rs": "//", ".py": "#", ".sh": "#", ".bash": "#",
    ".c": "//", ".h": "//", ".cc": "//", ".cpp": "//", ".hpp": "//",
    ".js": "//", ".ts": "//", ".go": "//",
}
EXCLUDED = {".git", "target", "vendor", ".venv", "__pycache__", "node_modules"}


def violations(root: Path) -> list[str]:
    errors = []

    def failed(error: OSError) -> None:
        errors.append(f"cannot scan {error.filename}: {error.strerror}")

    for directory, names, files in os.walk(root, followlinks=False, onerror=failed):
        retained = []
        for name in names:
            if name in EXCLUDED:
                continue
            child = Path(directory) / name
            if child.is_symlink():
                errors.append(f"{child.relative_to(root)}: directory symlinks are not supported")
            else:
                retained.append(name)
        names[:] = retained
        for name in files:
            path = Path(directory) / name
            prefix = PREFIXES.get(path.suffix)
            if prefix is None:
                continue
            try:
                if path.is_symlink():
                    raise ValueError("source symlinks are not supported")
                with path.open("r", encoding="utf-8", newline="") as source:
                    first = source.readline().rstrip("\r\n")
                    if prefix == "#" and first.startswith("#!"):
                        first = source.readline().rstrip("\r\n")
                    second = source.readline().rstrip("\r\n")
                if (first, second) != (f"{prefix} {NOTICE}", f"{prefix} {SPDX}"):
                    raise ValueError("missing exact copyright and MIT SPDX header")
            except (OSError, UnicodeError, ValueError) as error:
                errors.append(f"{path.relative_to(root)}: {error}")
    return errors


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    errors = violations(root)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("License headers: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
