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

    def test_btrfs_guardian_fixtures_run_only_in_btrfs_guest(self):
        scripts = Path(__file__).parent
        generic = (scripts / "supervisor-guest-init.sh").read_text()
        btrfs = (scripts / "offline-guest-init.sh").read_text()
        for name in (
            "guardian_adopts_journal_and_cgroup_after_owner_death",
            "guardian_retains_owner_created_mounted_transaction",
        ):
            fixture = f"supervisor_recovery::tests::{name}"
            self.assertIn(f"--skip {fixture}", generic)
            self.assertIn(f"--exact {fixture}", btrfs)
            self.assertIn(f"test {fixture} ... ok", btrfs)
        self.assertIn("trusted_copy_watchdog_kills_descendant_on_timeout", generic)

    def test_generic_guest_provides_nested_fixture_dependencies(self):
        script = (Path(__file__).parent / "supervisor-guest-test.sh").read_text()
        self.assertIn("$work_dir/root/btrfs", script)
        self.assertIn("cp /usr/bin/bwrap", script)
        self.assertIn('cp /usr/bin/busybox "$work_dir/root/usr/bin/busybox"', script)


if __name__ == "__main__":
    unittest.main()
