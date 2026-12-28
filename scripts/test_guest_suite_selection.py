# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest


class GuestSuiteSelectionTests(unittest.TestCase):
    def test_normal_combined_guest_enables_landlock_lsm(self):
        wrapper = (Path(__file__).parent / "offline-guest-test.sh").read_text()
        self.assertIn("rdinit=/init lsm=lockdown,yama,integrity,apparmor,landlock", wrapper)

    def test_guest_helper_capture_rejects_bad_test_output_and_status(self):
        init = (Path(__file__).parent / "offline-guest-init.sh").read_text()
        function = init.split("run_helper_gate_test() {\n", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("/helper-gate-test --ignored --exact", function)
        name = "helper_example"
        ok = f"running 1 test\ntest {name} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = root / "helper"
            log = root / "log"
            err = root / "err"
            function = function.replace("/tmp/helper-gate-test.log", str(log)).replace("/tmp/helper-gate-test.err", str(err)).replace("/helper-gate-test", str(helper))
            cases = (
                (ok, 0, 0),
                (ok, 1, 1),
                (ok.replace(f"test {name} ... ok", f"prefix test {name} ... ok"), 0, 1),
                (ok.replace(f"test {name} ... ok", f"test {name} ... ok suffix"), 0, 1),
                (ok + f"test {name} ... FAILED\n", 0, 1),
                (ok + "test result: FAILED. 0 passed; 1 failed;\n", 0, 1),
                (ok.replace("1 passed; 0 failed", "0 passed; 0 failed"), 0, 1),
            )
            for output, exit_status, expected in cases:
                with self.subTest(output=output, exit_status=exit_status):
                    helper.write_text("#!/bin/sh\ncat <<EOF\n" + output + "EOF\nexit " + str(exit_status) + "\n")
                    helper.chmod(0o755)
                    script = "result=0\nrun_helper_gate_test() {\n" + function + "\n}\nrun_helper_gate_test " + name + "\nexit $result\n"
                    result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                    self.assertIn(f"BACKWRAP_HELPER_GATE={name}:{expected}", result.stdout)
            helper.write_text("#!/bin/sh\nprintf noisy >&2\ncat <<EOF\n" + ok + "EOF\n")
            result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("noisy", result.stdout)
            self.assertIn(f"BACKWRAP_HELPER_GATE={name}:0", result.stdout)

    def test_helper_gate_preflight_rejects_missing_selection_before_artifacts(self):
        scripts = Path(__file__).parent
        wrapper = scripts / "offline-guest-test.sh"
        init = (scripts / "offline-guest-init.sh").read_text()
        names = re.findall(r"^\s*run_helper_gate_test ([A-Za-z0-9_]+)$", init, re.MULTILINE)
        self.assertEqual(len(names), 20)
        self.assertEqual(len(set(names)), len(names))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = root / "helper"
            env = {**os.environ, "BACKWRAP_GUEST_TMPDIR": directory}
            args = ["sh", str(wrapper)] + ["x"] * 6 + [str(helper)] + ["x"] * 7
            for listing in ([], names[:-1], names + [names[0]]):
                helper.write_text("#!/bin/sh\n" + "".join(
                    f"echo {name}: test\n" for name in listing
                ))
                helper.chmod(0o755)
                result = subprocess.run(args, env=env, capture_output=True, text=True, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Missing ignored helper-gate test", result.stderr)
                self.assertEqual(sorted(path.name for path in root.iterdir()), ["helper"])
            helper.write_text("#!/bin/sh\nexit 1\n")
            result = subprocess.run(args, env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Cannot enumerate ignored helper-gate tests", result.stderr)
            self.assertEqual(sorted(path.name for path in root.iterdir()), ["helper"])
            helper.write_text("#!/bin/sh\n" + "".join(
                f"echo {name}: test\n" for name in names
            ))
            result = subprocess.run(args, env=env, capture_output=True, text=True, check=False)
            self.assertNotIn("helper-gate test", result.stderr)
            self.assertNotIn("Cannot enumerate", result.stderr)

    def test_helper_gate_requires_each_actual_success_marker(self):
        scripts = Path(__file__).parent
        init = (scripts / "offline-guest-init.sh").read_text()
        names = re.findall(r"^\s*run_helper_gate_test ([A-Za-z0-9_]+)$", init, re.MULTILINE)
        self.assertEqual(len(names), 20)
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "console.log"
            command = ["python3", str(scripts / "check_helper_gate_log.py"),
                       str(scripts / "offline-guest-init.sh"), str(log)]
            log.write_text("\n".join(f"BACKWRAP_HELPER_GATE={name}:0" for name in names[:-1]))
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("markers do not match", result.stderr)
            log.write_text("\n".join(f"BACKWRAP_HELPER_GATE={name}:0" for name in names))
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            for markers in (
                [f"prefix BACKWRAP_HELPER_GATE={name}:0" for name in names],
                [f"BACKWRAP_HELPER_GATE={name}:0 suffix" for name in names],
                [f"BACKWRAP_HELPER_GATE={name}:0" for name in names] + [f"BACKWRAP_HELPER_GATE={names[0]}:1"],
                [f"BACKWRAP_HELPER_GATE={name}:0" for name in reversed(names)],
                [f"BACKWRAP_HELPER_GATE={name}:0" for name in names] + ["BACKWRAP_HELPER_GATE=unexpected:0"],
            ):
                log.write_text("\n".join(markers))
                result = subprocess.run(command, capture_output=True, text=True, check=False)
                self.assertNotEqual(result.returncode, 0)

    def test_normal_combined_guest_requires_helper_gate_before_artifacts(self):
        wrapper = Path(__file__).parent / "offline-guest-test.sh"
        with tempfile.TemporaryDirectory() as directory:
            env = {**os.environ, "BACKWRAP_GUEST_TMPDIR": directory,
                   "BACKWRAP_BTRFS_CONTROL": "", "BACKWRAP_REBOOT_TEST": "0"}
            args = ["sh", str(wrapper)] + ["x"] * 6 + [""] + ["x"] * 7
            result = subprocess.run(args, env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("requires the helper-gate test executable", result.stderr)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_offline_guest_rejects_bad_timeout_before_creating_artifacts(self):
        script = Path(__file__).parent / "offline-guest-test.sh"
        for value in ("0", "000", "-1", "901", "1000", "1s", " 180"):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(
                    ["sh", str(script)] + ["x"] * 14,
                    env={**os.environ, "BACKWRAP_GUEST_TIMEOUT_SECONDS": value,
                         "BACKWRAP_GUEST_TMPDIR": directory},
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("integer from 1 to 900", result.stderr)
                self.assertEqual(list(Path(directory).iterdir()), [])

    def test_offline_guest_timeout_applies_to_all_modes_and_test_is_bounded(self):
        scripts = Path(__file__).parent
        wrapper = (scripts / "offline-guest-test.sh").read_text()
        init = (scripts / "offline-guest-init.sh").read_text()
        self.assertIn("${BACKWRAP_GUEST_TIMEOUT_SECONDS:-180}", wrapper)
        self.assertEqual(wrapper.count("timeout -k 5 \"$guest_timeout\" qemu-system-x86_64"), 3)
        self.assertIn("insmod true timeout; do", wrapper)
        self.assertIn("BACKWRAP_TEST_START=owner_prepares_and_authorizes_guarded_payload", init)
        self.assertIn("timeout -k 5 90 /identity-test --ignored --exact transaction_owner::tests::owner_prepares_and_authorizes_guarded_payload", init)
        self.assertIn("BACKWRAP_TEST_END=owner_prepares_and_authorizes_guarded_payload STATUS=$result", init)

    def test_offline_guest_rejects_bad_memory_before_creating_artifacts(self):
        script = Path(__file__).parent / "offline-guest-test.sh"
        for value in ("0", "000", "-1", "1G", " 1024", "8193", "10000"):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(
                    ["sh", str(script)] + ["x"] * 14,
                    env={**os.environ, "BACKWRAP_GUEST_MEMORY_MIB": value,
                         "BACKWRAP_GUEST_TMPDIR": directory},
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("integer from 1 to 8192", result.stderr)
                self.assertEqual(list(Path(directory).iterdir()), [])

    def test_offline_guest_memory_applies_to_all_modes(self):
        wrapper = (Path(__file__).parent / "offline-guest-test.sh").read_text()
        self.assertIn("${BACKWRAP_GUEST_MEMORY_MIB:-768}", wrapper)
        self.assertEqual(wrapper.count("-m \"$guest_memory\" -smp 2"), 3)

    def test_guest_busybox_timeout_kills_term_ignoring_process(self):
        result = subprocess.run(
            ["/usr/bin/busybox", "timeout", "-k", "1", "1", "/usr/bin/busybox", "sh", "-c",
             "trap ' ' TERM; while :; do :; done"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        self.assertNotEqual(result.returncode, 0)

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

    def test_manager_actual_execution_qualification_is_required(self):
        script = (Path(__file__).parent / "offline-guest-init.sh").read_text()
        name = "manager_execution_fixture::manager_retains_actual_watchdog_execution"
        self.assertIn(f"--ignored --exact {name} --nocapture", script)
        self.assertIn(f"test {name} ... ok", script)
        self.assertIn("for scenario in success failed; do", script)
        self.assertIn("MANAGER_ACTUAL_EXECUTION_RETAINED=$scenario", script)


if __name__ == "__main__":
    unittest.main()
