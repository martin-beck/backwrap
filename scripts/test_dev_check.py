#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("dev_check", HERE / "dev-check.py")
dev_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dev_check)


class DevCheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = mock.patch.dict(os.environ, {"BACKWRAP_DEV_SCRATCH_ROOT": str(self.root)})
        self.env.start()
        self.addCleanup(self.env.stop)
        (self.root / "evidence.log").write_text("preserve")

    def invoke(self, commands):
        with mock.patch.object(dev_check, "COMMANDS", commands):
            return dev_check.run()

    def assert_clean(self):
        self.assertEqual(["evidence.log"], sorted(p.name for p in self.root.iterdir()))
        self.assertEqual("preserve", (self.root / "evidence.log").read_text())

    def test_success_and_failure_clean_only_owned_target(self):
        command = (sys.executable, "-c", "import os,pathlib; p=pathlib.Path(os.environ[\"CARGO_TARGET_DIR\"]); p.mkdir(); (p / \"built\").write_text(\"x\")")
        self.assertEqual(0, self.invoke((command,)))
        self.assert_clean()
        self.assertEqual(7, self.invoke(((sys.executable, "-c", "raise SystemExit(7)"),)))
        self.assert_clean()

    def test_missing_command_cleans(self):
        self.assertEqual(1, self.invoke((("not-an-existing-backwrap-command",),)))
        self.assert_clean()

    def test_replaced_directory_is_preserved(self):
        command = (sys.executable, "-c", "import os,pathlib; p=pathlib.Path(os.environ[\"CARGO_TARGET_DIR\"]).resolve().parent; p.rename(p.with_name(p.name + \"-old\")); p.mkdir(); (p / \"evidence\").write_text(\"keep\")")
        self.assertEqual(1, self.invoke((command,)))
        self.assertTrue(any((p / "evidence").exists() for p in self.root.iterdir() if p.is_dir()))

    def test_signal_terminates_checks_and_cleans(self):
        def send():
            time.sleep(0.3)
            os.kill(os.getpid(), signal.SIGTERM)
        sender = threading.Thread(target=send)
        sender.start()
        try:
            self.assertEqual(143, self.invoke(((sys.executable, "-c", "import time; time.sleep(30)"),)))
        finally:
            sender.join()
        self.assert_clean()

    def test_parent_must_be_private(self):
        self.root.chmod(0o755)
        with self.assertRaises(RuntimeError):
            self.invoke(())
        self.assert_clean()

    def test_detached_descendant_prevents_cleanup(self):
        code = "import os,time; p=os.fork(); (os.setsid(),time.sleep(5),os._exit(0)) if p == 0 else None"
        self.assertEqual(1, self.invoke(((sys.executable, "-c", code),)))
        self.assertTrue(any(p.is_dir() for p in self.root.iterdir()))
        os.waitpid(-1, 0)

    def test_concurrent_checks_keep_separate_targets(self):
        code = "import importlib.util,sys,time; s=importlib.util.spec_from_file_location(\"dev\",sys.argv[1]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.COMMANDS=((sys.executable,\"-c\",\"import time; time.sleep(0.5)\"),); raise SystemExit(m.run())"
        command = (sys.executable, "-c", code, str(HERE / "dev-check.py"))
        processes = [subprocess.Popen(command) for _ in range(2)]
        for process in processes:
            self.assertEqual(0, process.wait(timeout=10))
        self.assert_clean()

    def test_root_swap_at_cleanup_never_deletes_replacement_contents(self):
        original = dev_check.os.scandir
        def substitute(fd):
            with original(self.root) as entries:
                owned = next(self.root / entry.name for entry in entries if entry.is_dir())
            owned.rename(owned.with_name(owned.name + "-original"))
            owned.mkdir()
            (owned / "evidence").write_text("preserve")
            return original(fd)
        with mock.patch.object(dev_check.os, "scandir", side_effect=substitute):
            self.assertEqual(1, self.invoke(()))
        self.assertTrue(any((p / "evidence").exists() for p in self.root.iterdir() if p.is_dir()))



if __name__ == "__main__":
    unittest.main()
