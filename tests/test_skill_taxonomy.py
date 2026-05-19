"""7-layer skill taxonomy and extended vulnerability classes."""

import unittest

from skills.extended_skills import EXTENDED_SKILLS
from skills.smart_contract_skills import (
    AUDIT_LAYERS,
    SKILLS,
    VULNERABILITY_CATEGORIES,
    build_layers_context_block,
    build_skills_context_block,
    iter_skills,
    iter_skills_by_layer,
    skill_count,
)


class TestSkillTaxonomy(unittest.TestCase):
    def test_skill_count_at_least_35(self):
        self.assertGreaterEqual(skill_count(), 35)
        self.assertGreaterEqual(len(EXTENDED_SKILLS), 25)

    def test_all_skills_have_layer_and_category(self):
        for key, skill in SKILLS.items():
            self.assertIn("layer", skill, key)
            self.assertIn("category", skill, key)
            self.assertGreaterEqual(int(skill["layer"]), 1, key)
            self.assertLessEqual(int(skill["layer"]), 6, key)
            self.assertTrue(skill.get("grep_patterns"), key)
            self.assertTrue(skill.get("ask_ai"), key)

    def test_seven_audit_layers_defined(self):
        self.assertEqual(len(AUDIT_LAYERS), 7)
        self.assertIn("Static Pattern Matching", AUDIT_LAYERS[1]["name"])
        self.assertIn("Confidence Scoring", AUDIT_LAYERS[7]["name"])

    def test_iter_skills_sorted_by_layer(self):
        layers = [int(s.get("layer", 6)) for _k, s in iter_skills()]
        self.assertEqual(layers, sorted(layers))

    def test_layer_iteration_covers_all_skills(self):
        seen = set()
        for layer in range(1, 7):
            for key, _skill in iter_skills_by_layer(layer):
                seen.add(key)
        self.assertEqual(seen, set(SKILLS.keys()))

    def test_major_categories_present(self):
        required = {
            "access_control",
            "token_accounting",
            "oracle",
            "upgradeability",
            "signature",
            "defi_economic",
            "governance",
            "cross_chain",
            "precision",
            "emergency",
        }
        self.assertTrue(required.issubset(VULNERABILITY_CATEGORIES.keys()))

    def test_context_blocks_non_empty(self):
        self.assertIn("Layer 1", build_layers_context_block())
        block = build_skills_context_block()
        self.assertIn("Layer 6", block)
        self.assertTrue("Invariant" in block or "invariant_analysis" in block)


if __name__ == "__main__":
    unittest.main()
