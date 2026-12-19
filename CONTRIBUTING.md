# Development

Use Rust and prefer established open-source libraries and tools for isolation,
parsing and platform integration. Describe the trust boundary and limitations
of every backend, and do not silently downgrade requested enforcement.

Changes go through pull requests with independent review and applicable tests.
Keep live provider credentials out of source, logs, test fixtures and artifacts.

All project-owned source files use the Huawei copyright notice and MIT SPDX
identifier checked by `python3 scripts/check_license_headers.py`. The checker
also validates the canonical project license and Cargo license metadata. It
scans the working tree recursively, including untracked files, while excluding
build and vendor directories. It requires Python 3.11 or newer. Run its tests with `python3 -m unittest discover
-s scripts -p 'test_*.py'`. See `LICENSE` for the project license.
