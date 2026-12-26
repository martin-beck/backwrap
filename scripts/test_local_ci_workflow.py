#!/usr/bin/env python3
# Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# SPDX-License-Identifier: MIT

"""Guard the trust boundary of the dedicated local CI workflow."""

from pathlib import Path
import unittest


def validate_workflow(workflow: str) -> None:
    """Require the entire narrow workflow structure, not merely substrings."""
    expected = """name: Trusted local main checks

on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  checks:
    if: github.repository == 'martin-beck/backwrap' && github.ref == 'refs/heads/main'
    strategy:
      fail-fast: false
      matrix:
        runner: [backwrap-local-01, backwrap-local-02]
    runs-on: [self-hosted, Linux, X64, "${{ matrix.runner }}"]
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - run: python3 scripts/check_license_headers.py
      - run: python3 -m unittest discover -s scripts -p 'test_*.py'
"""
    if workflow != expected:
        raise ValueError("local runner workflow differs from reviewed trust boundary")


class LocalWorkflowTests(unittest.TestCase):
    def test_only_main_push_and_manual_main_can_target_local_runners(self):
        root = Path(__file__).resolve().parent.parent
        workflow = (root / ".github/workflows/local-main.yml").read_text()
        validate_workflow(workflow)

    def test_extra_triggers_jobs_or_missing_guard_are_rejected(self):
        root = Path(__file__).resolve().parent.parent
        workflow = (root / ".github/workflows/local-main.yml").read_text()
        for altered in (
            workflow.replace("  workflow_dispatch:\n", "  workflow_dispatch:\n  schedule:\n"),
            workflow.replace("  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n"),
            workflow + "  extra:\n    runs-on: self-hosted\n",
            workflow.replace("github.ref == 'refs/heads/main'", "true"),
        ):
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                validate_workflow(altered)

    def test_pull_requests_keep_hosted_checks(self):
        root = Path(__file__).resolve().parent.parent
        hosted = (root / ".github/workflows/ci.yml").read_text()
        self.assertIn("  pull_request:", hosted)
        self.assertIn("runs-on: ubuntu-latest", hosted)
        self.assertNotIn("self-hosted", hosted)


if __name__ == "__main__":
    unittest.main()
