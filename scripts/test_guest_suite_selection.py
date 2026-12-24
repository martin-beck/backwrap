# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

from pathlib import Path
import os
import subprocess
import tempfile
import unittest


class GuestSuiteSelectionTests(unittest.TestCase):
    def test_image_guest_rejects_bad_memory_before_creating_artifacts(self):
        script = Path(__file__).parent / "image-guest-test.sh"
        for value in ("0", "000", "-1", "1G", " 1024"):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(
                    ["sh", str(script), "test", "kernel", "helper", "supervisor", "copy", "fixture"],
                    env={**os.environ, "BACKWRAP_GUEST_MEMORY_MIB": value, "BACKWRAP_GUEST_TMPDIR": directory},
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("positive integer", result.stderr)
                self.assertEqual(list(Path(directory).iterdir()), [])

    def test_image_guest_reports_missing_kernel_and_modules(self):
        script = Path(__file__).parent / "image-guest-test.sh"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env = {**os.environ, "BACKWRAP_GUEST_MEMORY_MIB": "2048", "BACKWRAP_GUEST_TMPDIR": directory,
                   "BACKWRAP_BTRFS_MODULE_DIR": directory, "BACKWRAP_OVERLAY_MODULE": str(root / "missing-overlay")}
            args = ["sh", str(script), "test", str(root / "kernel"), "helper", "supervisor", "copy", "fixture"]
            result = subprocess.run(args, env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("kernel is unreadable", result.stderr)
            (root / "kernel").touch()
            result = subprocess.run(args, env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Guest module is unreadable", result.stderr)
            self.assertIn("selected kernel", result.stderr)
            self.assertEqual(sorted(path.name for path in root.iterdir()), ["kernel"])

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
