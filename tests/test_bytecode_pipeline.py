"""Tests for bytecode pipeline Mythril fallback logic."""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from contract_hunt import (
    _is_tool_crash_output,
    _manual_bytecode_inspection,
    _mythril_succeeded,
)


class TestMythrilDetection(unittest.TestCase):
    def test_traceback_is_not_success(self):
        crash = "Traceback (most recent call last):\n  File mythril/__init__.py"
        self.assertTrue(_is_tool_crash_output(crash))
        self.assertFalse(_mythril_succeeded(crash))

    def test_real_finding_is_success(self):
        good = "SWC-107: Reentrancy vulnerability. Severity: High"
        self.assertTrue(_mythril_succeeded(good))

    def test_skip_prefix_not_success(self):
        self.assertFalse(_mythril_succeeded("[SKIP] mythril not installed"))


class TestManualInspection(unittest.TestCase):
    def test_finds_selectors(self):
        # minimal bytecode with PUSH4 0x03b3d436 pattern (63 + 4 bytes)
        sample = "0x63" + "03b3d436" + "6080604052" + "f4" * 4
        out = _manual_bytecode_inspection(sample)
        self.assertIn("[manual]", out)
        self.assertIn("03b3d436", out.lower())


if __name__ == "__main__":
    unittest.main()
