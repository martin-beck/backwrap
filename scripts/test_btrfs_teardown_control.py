#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT
"""Exercise the teardown control retained-content checks without mounting."""

from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("btrfs-teardown-control-init.sh")


class RetainedContentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for path, content in (
            ("persistence-control", "retained\n"),
            ("source/file", "baseline\n"),
            ("lower/file", "baseline\n"),
            ("layers/upper/file", "changed\n"),
        ):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)

    def verify(self, subvolume, overlay):
        return subprocess.run(
            ["sh", str(SCRIPT), "--verify-retained", str(self.root), subvolume, overlay],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        ).returncode

    def test_all_supported_modes_accept_retained_contents(self):
        for subvolume, overlay in (("0", "0"), ("1", "0"), ("1", "1")):
            with self.subTest(subvolume=subvolume, overlay=overlay):
                self.assertEqual(self.verify(subvolume, overlay), 0)

    def test_each_expected_file_rejects_missing_or_changed_content(self):
        for path in ("persistence-control", "source/file", "lower/file", "layers/upper/file"):
            with self.subTest(path=path, failure="changed"):
                target = self.root / path
                original = target.read_text()
                target.write_text("incorrect\n")
                self.assertNotEqual(self.verify("1", "1"), 0)
                target.write_text(original)
            with self.subTest(path=path, failure="missing"):
                target.unlink()
                self.assertNotEqual(self.verify("1", "1"), 0)
                target.write_text(original)


if __name__ == "__main__":
    unittest.main()
