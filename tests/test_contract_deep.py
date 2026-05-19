"""Deep contract layer helpers."""

import unittest

from agents.contract_deep_analysis import (
    DEEP_ANALYSIS_ENABLED,
    extract_natspec_claims,
)
from agents.poc_agent import _needs_smart_contract_poc, _strip_fences
from agents.base import AgentFinding


class TestContractDeep(unittest.TestCase):
    def test_extract_natspec_claims(self):
        source = '''
        /// @notice Only owner may withdraw
        /// @dev Transfers all funds
        function withdraw(uint256 amount) external {
            // ...
        }
        '''
        claims = extract_natspec_claims(source)
        self.assertGreaterEqual(len(claims), 1)
        self.assertEqual(claims[0]["function"], "withdraw")

    def test_deep_enabled_default(self):
        self.assertTrue(DEEP_ANALYSIS_ENABLED)

    def test_strip_fences(self):
        self.assertIn("pragma", _strip_fences("```solidity\npragma solidity ^0.8.0;\n```"))

    def test_needs_sc_poc_contract_agent(self):
        f = AgentFinding(
            title="Reentrancy",
            severity="HIGH",
            description="x",
            source_agent="contract_agent",
        )
        self.assertTrue(_needs_smart_contract_poc(f))


if __name__ == "__main__":
    unittest.main()
