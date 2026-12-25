# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import check_guest_log


class GuestLogTests(unittest.TestCase):
    def check(self, data: bytes) -> str | None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "console.log"
            path.write_bytes(data)
            return check_guest_log.validate(path)

    def test_clean_log_with_crlf_is_accepted(self):
        self.assertIsNone(self.check(b"guest boot\r\nBACKWRAP_IMAGE_GUEST_RESULT=0\r\n"))

    def test_extent_warning_fails_even_after_success_marker(self):
        error = self.check(
            b"BACKWRAP_IMAGE_GUEST_RESULT=0\n"
            b"[ 14.1] BTRFS warning (device loop0): unable to release extent buffer 123\n"
        )
        self.assertIn("unreleased extent buffer", error)
        self.assertIn("investigate", error)
        self.assertIn("matching modules", error)
        self.assertIn("docs/DEVELOPMENT.md", error)

    def test_extent_warning_fails_before_success_marker(self):
        error = self.check(
            b"[ 0.88] BTRFS warning (device loop0): "
            b"unable to release extent buffer 22036480 owner 3 gen 6 refs 4 flags 0x5\n"
            b"BACKWRAP_IMAGE_GUEST_RESULT=0\n"
        )
        self.assertIn("unreleased extent buffer", error)
        self.assertIn("investigate", error)

    def test_unrelated_warning_does_not_match(self):
        self.assertIsNone(self.check(b"BTRFS warning: unrelated\nBACKWRAP_IMAGE_GUEST_RESULT=0\n"))

    def test_warning_case_and_device_variants_fail(self):
        for warning in (
            b"btrfs warning (device vdb): unable to release extent buffer 1",
            b"BTRFS WARNING (DEVICE dm-0): UNABLE TO RELEASE EXTENT BUFFER 2",
        ):
            with self.subTest(warning=warning):
                self.assertIn("unreleased extent buffer", self.check(warning + b"\nBACKWRAP_IMAGE_GUEST_RESULT=0\n"))

    def test_missing_duplicate_and_nonzero_result_fail(self):
        for data in (
            b"",
            b"BACKWRAP_IMAGE_GUEST_RESULT=1\n",
            b"BACKWRAP_IMAGE_GUEST_RESULT=0\n" * 2,
            b"BACKWRAP_IMAGE_GUEST_RESULT=0\nBACKWRAP_IMAGE_GUEST_RESULT=1\n",
        ):
            with self.subTest(data=data):
                self.assertIn("exactly one", self.check(data))

    def test_oversized_and_unreadable_logs_fail(self):
        self.assertIn("16 MiB", self.check(b"x" * (check_guest_log.MAX_LOG_BYTES + 1)))
        self.assertIn("cannot read", check_guest_log.validate(Path("/nonexistent/backwrap-log")))

    def test_cli_reports_failure_and_console_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "console.log"
            path.write_bytes(b"BTRFS warning (device vdb): unable to release extent buffer 1\n")
            result = subprocess.run(
                [sys.executable, str(Path(check_guest_log.__file__)), str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn(str(path), result.stderr)
            self.assertIn("retain the guest artifacts", result.stderr)

    def test_image_wrapper_uses_shared_parser(self):
        wrapper = (Path(__file__).parent / "image-guest-test.sh").read_text()
        self.assertIn("check_guest_log.py", wrapper)

    def test_offline_wrapper_uses_shared_parser_and_marker(self):
        wrapper = (Path(__file__).parent / "offline-guest-test.sh").read_text()
        self.assertIn("check_guest_log.py", wrapper)
        self.assertIn("--result-marker BACKWRAP_GUEST_RESULT=0", wrapper)
        self.assertIn("BACKWRAP_CUSTODIAN_MANAGER_TEST:?", wrapper)
        init = (Path(__file__).parent / "offline-guest-init.sh").read_text()
        self.assertIn("[ -x /custodian-manager-test ] || result=1", init)
        self.assertIn("CUSTODIAN_REAL_MANAGER_GUARDIAN_FENCE=passed", init)
        self.assertIn("test custodian_fences_real_manager_after_real_guardian_exit ... ok", init)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "console.log"
            path.write_bytes(b"BACKWRAP_GUEST_RESULT=0\n")
            self.assertIsNone(check_guest_log.validate(path, "BACKWRAP_GUEST_RESULT=0"))
            path.write_bytes(b"BTRFS warning (device vda): unable to release extent buffer 1\nBACKWRAP_GUEST_RESULT=0\n")
            self.assertIn("unreleased extent buffer", check_guest_log.validate(path, "BACKWRAP_GUEST_RESULT=0"))

    def test_control_and_reboot_modes_require_exact_marker_and_reject_warning(self):
        wrapper = (Path(__file__).parent / "offline-guest-test.sh").read_text()
        self.assertIn("BACKWRAP_CONTROL=$BACKWRAP_BTRFS_CONTROL RESULT=0", wrapper)
        self.assertIn("BACKWRAP_REBOOT_PHASE=$phase RESULT=0", wrapper)
        for marker in (
            "BACKWRAP_TEARDOWN_CONTROL_RESULT=0",
            "BACKWRAP_CONTROL=mount-only RESULT=0",
            "BACKWRAP_CONTROL=subvolume RESULT=0",
            "BACKWRAP_REBOOT_PHASE=prepare RESULT=0",
            "BACKWRAP_REBOOT_PHASE=verify RESULT=0",
        ):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "console.log"
                path.write_bytes(marker.encode() + b"\n")
                self.assertIsNone(check_guest_log.validate(path, marker))
                result = subprocess.run(
                    [sys.executable, str(Path(check_guest_log.__file__)), str(path), "--result-marker", marker],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                path.write_bytes(marker.encode() + b"\nBTRFS warning (device vdb): unable to release extent buffer 1\n")
                self.assertIn("unreleased extent buffer", check_guest_log.validate(path, marker))
                result = subprocess.run(
                    [sys.executable, str(Path(check_guest_log.__file__)), str(path), "--result-marker", marker],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 1)
                path.write_bytes(marker.encode() + b"\n" + marker.encode() + b"\n")
                self.assertIn("exactly one", check_guest_log.validate(path, marker))

    def test_teardown_control_wrapper_uses_strict_parser(self):
        wrapper = (Path(__file__).parent / "btrfs-teardown-control.sh").read_text()
        self.assertIn("check_guest_log.py", wrapper)
        self.assertIn("--result-marker BACKWRAP_TEARDOWN_CONTROL_RESULT=0", wrapper)


if __name__ == "__main__":
    unittest.main()
