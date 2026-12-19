#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

"""Tests for recursive, exact project-source header validation."""

from pathlib import Path
import tempfile
import unittest

from check_license_headers import MIT_LICENSE, NOTICE, SPDX, project_violations, violations


class HeaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, name, contents):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")
        return path

    def test_valid_rust_python_shell_and_shebang(self):
        self.write("nested/a.rs", f"// {NOTICE}\n// {SPDX}\nfn main() {{}}\n")
        self.write("b.py", f"#!/usr/bin/env python3\n# {NOTICE}\n# {SPDX}\n")
        self.write("c.sh", f"# {NOTICE}\n# {SPDX}\n")
        self.assertEqual(violations(self.root), [])

    def test_untracked_nested_and_wrong_header_are_rejected(self):
        self.write("new/deep/bad.rs", "// SPDX-License-Identifier: MIT\n")
        self.write("wrong.py", f"# {NOTICE}\n# SPDX-License-Identifier: Apache-2.0\n")
        self.assertEqual(len(violations(self.root)), 2)

    def test_build_and_vendor_sources_are_excluded(self):
        for directory in ["target", "vendor", ".git", ".venv", "node_modules"]:
            self.write(f"nested/{directory}/external.rs", "third party\n")
        self.assertEqual(violations(self.root), [])

    def test_source_symlink_is_rejected(self):
        target = self.write("source.rs", f"// {NOTICE}\n// {SPDX}\n")
        (self.root / "alias.rs").symlink_to(target)
        self.assertEqual(len(violations(self.root)), 1)

    def test_directory_symlink_cannot_hide_sources(self):
        target = self.root / "target"
        target.mkdir()
        (self.root / "alias").symlink_to(target, target_is_directory=True)
        self.assertEqual(len(violations(self.root)), 1)

    def test_project_license_and_cargo_metadata(self):
        self.write("LICENSE", MIT_LICENSE)
        self.write("Cargo.toml", '[package]\nlicense = "MIT"\n')
        self.assertEqual(project_violations(self.root), [])
        self.write("LICENSE", MIT_LICENSE.replace("MIT License", "Altered License"))
        self.assertTrue(any("LICENSE" in error for error in project_violations(self.root)))
        (self.root / "LICENSE").unlink()
        self.assertTrue(any("LICENSE" in error for error in project_violations(self.root)))
        self.write("LICENSE", MIT_LICENSE)
        for cargo in ['[package]\nlicense = "Apache-2.0"\n', '[package]\n', 'invalid = [']:
            self.write("Cargo.toml", cargo)
            self.assertTrue(any("Cargo.toml" in error for error in project_violations(self.root)))


if __name__ == "__main__":
    unittest.main()
