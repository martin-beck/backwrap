#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

"""Guard the trust boundary of the dedicated local CI workflow."""

from pathlib import Path
import unittest


class LocalWorkflowTests(unittest.TestCase):
    def test_only_main_push_and_manual_main_can_target_local_runners(self):
        root = Path(__file__).resolve().parent.parent
        workflow = (root / ".github/workflows/local-main.yml").read_text()
        triggers = workflow.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertIn("  push:\n    branches: [main]\n", triggers)
        self.assertIn("  workflow_dispatch:\n", triggers + "\n")
        self.assertNotIn("pull_request", triggers)
        self.assertNotIn("workflow_run", triggers)
        self.assertIn("github.ref == 'refs/heads/main'", workflow)
        self.assertIn("github.repository == 'martin-beck/backwrap'", workflow)
        self.assertIn("runner: [backwrap-local-01, backwrap-local-02]", workflow)
        self.assertIn("persist-credentials: false", workflow)

    def test_pull_requests_keep_hosted_checks(self):
        root = Path(__file__).resolve().parent.parent
        hosted = (root / ".github/workflows/ci.yml").read_text()
        self.assertIn("  pull_request:", hosted)
        self.assertIn("runs-on: ubuntu-latest", hosted)
        self.assertNotIn("self-hosted", hosted)


if __name__ == "__main__":
    unittest.main()
