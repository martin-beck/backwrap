# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

from pathlib import Path
import unittest


class GuestSuiteSelectionTests(unittest.TestCase):
    def test_btrfs_fixture_is_excluded_only_from_generic_supervisor_guest(self):
        scripts = Path(__file__).resolve().parent
        fixture = "supervisor_recovery::tests::checked_btrfs_fixture_crosses_real_watchdog_boundary"
        generic = (scripts / "supervisor-guest-init.sh").read_text()
        btrfs = (scripts / "offline-guest-init.sh").read_text()
        self.assertIn(f"--skip {fixture}", generic)
        self.assertIn(f"--exact {fixture} --ignored", btrfs)
        self.assertIn(f"test {fixture} ... ok", btrfs)
        self.assertIn("trusted_copy_watchdog_kills_descendant_on_timeout", generic)


if __name__ == "__main__":
    unittest.main()
