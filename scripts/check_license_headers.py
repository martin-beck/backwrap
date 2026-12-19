#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

"""Check project-owned source headers, including files not tracked by Git."""

import os
from pathlib import Path
import sys
import tomllib

NOTICE = "Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved."
SPDX = "SPDX-License-Identifier: MIT"
MIT_LICENSE = f"""MIT License

{NOTICE}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""
PREFIXES = {
    ".rs": "//", ".py": "#", ".sh": "#", ".bash": "#",
    ".c": "//", ".h": "//", ".cc": "//", ".cpp": "//", ".hpp": "//",
    ".js": "//", ".ts": "//", ".go": "//",
}
EXCLUDED = {".git", "target", "vendor", ".venv", "__pycache__", "node_modules"}


def project_violations(root: Path) -> list[str]:
    errors = []
    try:
        if (root / "LICENSE").read_bytes() != MIT_LICENSE.encode("utf-8"):
            errors.append("LICENSE: expected the canonical Huawei MIT license")
    except OSError as error:
        errors.append(f"LICENSE: cannot read: {error}")
    try:
        with (root / "Cargo.toml").open("rb") as cargo:
            package = tomllib.load(cargo).get("package")
        if not isinstance(package, dict) or package.get("license") != "MIT":
            errors.append("Cargo.toml: package.license must be MIT")
    except (OSError, tomllib.TOMLDecodeError) as error:
        errors.append(f"Cargo.toml: cannot parse: {error}")
    return errors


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
    errors = project_violations(root) + violations(root)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Project license and source headers: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
