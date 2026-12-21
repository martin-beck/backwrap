# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT
"""Exercise the installed coordinator using a disposable, unrelated project."""

import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest


STATE = Path(os.environ.get("BACKWRAP_COORDINATOR_STATE", "/srv/data/projects/backwrap-state"))


class CoordinatorRecoveryTests(unittest.TestCase):
    def setUp(self):
        if not (STATE / "tools/handoffctl").is_file():
            if os.environ.get("BACKWRAP_REQUIRE_COORDINATOR_TESTS") == "1":
                self.fail("set BACKWRAP_COORDINATOR_STATE to a vendored coordinator checkout")
            self.skipTest("set BACKWRAP_COORDINATOR_STATE to a vendored coordinator checkout")
        self.temporary = tempfile.TemporaryDirectory(prefix="backwrap-recovery-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.checkout("source")
        self.command(self.source, "init", "--state-repository", "fixture/state",
                     "--product-repository", "fixture/product", "--project-name", "fixture",
                     "--project-title", "Recovery fixture", "--backend", "sqlite")

    def checkout(self, name):
        root = self.root / name
        root.mkdir(mode=0o700)
        self.git(root, "init", "-q")
        self.git(root, "remote", "add", "origin", "https://github.com/fixture/state.git")
        for directory in ("tools", "schema", "formal", "docs", "examples"):
            source = STATE / directory
            if source.is_dir():
                shutil.copytree(source, root / directory, ignore=shutil.ignore_patterns("__pycache__"))
        return root

    def git(self, root, *args):
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, timeout=30)

    def command(self, root, *args, succeeds=True):
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        result = subprocess.run([sys.executable, str(root / "tools/handoffctl"), *map(str, args)],
                                cwd=root, env=environment, capture_output=True, text=True, timeout=60)
        if succeeds:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def isolated(self, name):
        root = self.checkout(name)
        for name in (".handoffctl.json", "coordinator.binding.json", "coordinator.backend.json"):
            shutil.copyfile(self.source / name, root / name)
        return root

    def test_paired_restore_preserves_history_and_rejects_bad_inputs(self):
        series = self.root / "series.json"
        series.write_text(json.dumps({
            "schema_version": 1, "repository": "github.com/fixture/product",
            "issue": {"number": 1, "url": "https://github.com/fixture/product/issues/1"},
            "issue_digest": "sha256:" + "a" * 64,
            "members": [{"id": "AR-9000", "short_title": "Fixture", "scope": "Fixture",
                         "acceptance": "Test", "ownership": "Test", "depends_on": []}],
            "finalizer": "AR-9000",
        }), encoding="utf-8")
        plan = self.command(self.source, "issue-series", "plan", "--manifest", series)
        self.command(self.source, "issue-series", "create", "--manifest", series,
                     "--expected-state-digest", json.loads(plan.stdout)["current_state_digest"])
        self.command(self.source, "promote", "AR-9000", "--expected-revision", "1",
                     "--note", "Prepare fixture history")
        self.command(self.source, "claim", "AR-9000", "--owner", "fixture-owner")
        self.command(self.source, "release", "AR-9000", "--owner", "fixture-owner",
                     "--status", "open", "--note", "Preserve fixture history")
        bundle = self.root / "bundle"
        self.command(self.source, "backup-sqlite", bundle)
        original = {path.name: path.read_bytes() for path in bundle.iterdir()}
        restored = self.isolated("restored")
        self.command(restored, "restore-sqlite", bundle)
        self.assertEqual(original, {path.name: path.read_bytes() for path in bundle.iterdir()})
        source_runtime = self.source / ".runtime"
        restored_runtime = restored / ".runtime"
        self.assertNotEqual((source_runtime / "coordinator.sqlite3").stat().st_ino,
                            (restored_runtime / "coordinator.sqlite3").stat().st_ino)
        self.assertNotEqual((source_runtime / "coordinator.authority-marker.json").read_bytes(),
                            (restored_runtime / "coordinator.authority-marker.json").read_bytes())
        for source_name, target_name in (("authority.sqlite3", "coordinator.sqlite3"),
                                         ("control.sqlite3", "coordinator.control.sqlite3")):
            with sqlite3.connect(bundle / source_name) as source, sqlite3.connect(
                    restored / ".runtime" / target_name) as target:
                self.assertEqual(list(source.iterdump()), list(target.iterdump()))
                self.assertEqual(target.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
                self.assertEqual(target.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.command(restored, "doctor")
        self.command(restored, "reconcile")
        self.assertIn("AR-9000", self.command(restored, "snapshot").stdout)
        self.command(restored, "claim", "AR-9000", "--owner", "restored-owner")
        self.command(restored, "restore-sqlite", bundle, succeeds=False)
        damaged = self.root / "damaged"
        shutil.copytree(bundle, damaged)
        with (damaged / "control.sqlite3").open("ab") as output:
            output.write(b"corrupt")
        rejected = self.isolated("rejected")
        self.command(rejected, "restore-sqlite", damaged, succeeds=False)
        self.assertFalse((rejected / ".runtime").exists())
        foreign = self.isolated("foreign")
        self.git(foreign, "remote", "set-url", "origin", "https://github.com/fixture/other.git")
        self.command(foreign, "restore-sqlite", bundle, succeeds=False)
        self.assertFalse((foreign / ".runtime").exists())


if __name__ == "__main__":
    unittest.main()
