# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Offline L1/L2 checks; never spawn MCP servers or load kernel programs."""

import json
import tempfile
import unittest
from pathlib import Path

from proxy.argument_validator import ArgumentValidator
from proxy.policy_engine import PolicyEngine


class OfflinePolicyTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        policies = self.root / "defaults"
        policies.mkdir()
        policy = {
            "server": "fixture",
            "tools": {
                "read_file": {"filesystem": {"read": ["docs/*"]}},
                "fetch": {"network": {"allow": ["example.com"]}},
            },
        }
        (policies / "fixture.json").write_text(json.dumps(policy), encoding="utf-8")
        self.engine = PolicyEngine(str(policies))
        self.validator = ArgumentValidator(self.engine, str(self.root / "workspace"))

    def test_policy_denies_missing_server_or_tool(self) -> None:
        self.assertEqual(
            "DENY", self.engine.check("missing", "read_file", {})["action"]
        )
        self.assertEqual("DENY", self.engine.check("fixture", "missing", {})["action"])

    def test_policy_read_allowlist(self) -> None:
        self.assertEqual(
            "ALLOW",
            self.engine.check("fixture", "read_file", {"path": "docs/readme.txt"})[
                "action"
            ],
        )
        self.assertEqual(
            "DENY",
            self.engine.check("fixture", "read_file", {"path": "other/readme.txt"})[
                "action"
            ],
        )

    def test_url_host_boundary_and_scheme(self) -> None:
        self.assertEqual(
            "ALLOW",
            self.validator.validate_url(
                "https://api.example.com/data", ["example.com"]
            )["action"],
        )
        self.assertEqual(
            "DENY",
            self.validator.validate_url("https://notexample.com/data", ["example.com"])[
                "action"
            ],
        )
        self.assertEqual(
            "DENY",
            self.validator.validate_url("ftp://example.com/data", ["example.com"])[
                "action"
            ],
        )

    def test_relative_path_and_traversal(self) -> None:
        self.assertEqual(
            "ALLOW",
            self.validator.validate_path("docs/readme.txt", {}, "read_file")["action"],
        )
        self.assertEqual(
            "DENY",
            self.validator.validate_path("../outside.txt", {}, "read_file")["action"],
        )

    def test_command_strings_are_checked_not_executed(self) -> None:
        self.assertEqual(
            "ALLOW", self.validator.check_injection("echo hello")["action"]
        )
        self.assertEqual(
            "DENY",
            self.validator.check_injection("echo hello; echo world")["action"],
        )
