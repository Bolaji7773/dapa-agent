"""Unit tests for DAPA audit gap fixes."""

from __future__ import annotations

import asyncio
import os
import sys
import unittest
from unittest.mock import patch

# Allow imports from agent package root
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.api_agent import parse_ffuf_output
from agents.web_agent import MAX_URLS
from repo_utils import repo_has_solidity
from scope_engine import ScopeEngine, target_domain
from validator import FindingDeduplicator, finding_to_dedup_dict


class TestWebAgentLimits(unittest.TestCase):
    def test_max_urls_is_50(self):
        self.assertEqual(MAX_URLS, 50)


class TestScopeEngine(unittest.TestCase):
    def setUp(self):
        self.scope = ScopeEngine(allowed_domains=["example.com"])

    def test_in_scope_https(self):
        self.assertTrue(self.scope.is_in_scope("https://app.example.com/api"))

    def test_out_of_scope_domain(self):
        self.assertFalse(self.scope.is_in_scope("https://evil.com/api"))

    def test_blocked_admin_path(self):
        self.assertFalse(self.scope.is_in_scope("https://example.com/admin/users"))

    def test_filter_urls_dedupes(self):
        urls = [
            "https://example.com/a",
            "https://example.com/a",
            "https://other.com/a",
            "https://example.com/b",
        ]
        safe = self.scope.filter_urls(urls)
        self.assertEqual(len(safe), 2)
        self.assertTrue(all("example.com" in u for u in safe))

    def test_allowed_path_override(self):
        scope = ScopeEngine(
            allowed_domains=["example.com"],
            allowed_paths=["/api"],
        )
        self.assertTrue(scope.is_in_scope("https://api.example.com/api/users"))
        self.assertFalse(scope.is_in_scope("https://evil.com/api/users"))

    def test_allowed_url_exact(self):
        scope = ScopeEngine(
            allowed_domains=["example.com"],
            allowed_urls=["https://trusted.example.net/special"],
        )
        self.assertTrue(scope.is_in_scope("https://trusted.example.net/special/details"))
        self.assertFalse(scope.is_in_scope("https://trusted.example.net/other"))

    def test_query_string_handling(self):
        self.assertTrue(self.scope.is_in_scope("https://app.example.com/api?query=1"))

    def test_target_domain(self):
        self.assertEqual(target_domain("https://foo.bar.com/path"), "foo.bar.com")
        self.assertEqual(target_domain("foo.bar.com"), "foo.bar.com")


class TestFindingDeduplicator(unittest.TestCase):
    def test_duplicate_detection(self):
        d = FindingDeduplicator()
        f1 = finding_to_dedup_dict(
            "Reentrancy in withdraw", "withdraw() unsafe", location="withdraw",
        )
        f2 = finding_to_dedup_dict(
            "Reentrancy in withdraw", "different text", location="withdraw",
        )
        self.assertFalse(d.is_duplicate(f1))
        self.assertTrue(d.is_duplicate(f2))

    def test_reset_clears(self):
        d = FindingDeduplicator()
        f = finding_to_dedup_dict("XSS", "reflected")
        d.is_duplicate(f)
        d.reset()
        self.assertFalse(d.is_duplicate(f))


class TestValidatorHelpers(unittest.TestCase):
    def test_web_evidence_boost_detects_sqlmap(self):
        from validator import _web_evidence_boost

        boost, reason = _web_evidence_boost(
            "Possible SQLi on https://example.com/?id=1: parameter is vulnerable"
        )
        self.assertGreaterEqual(boost, 3)
        self.assertIn("sqlmap", reason.lower())

    def test_looks_like_finding_section_accepts_tool_output(self):
        from validator import _looks_like_finding_section

        self.assertTrue(
            _looks_like_finding_section(
                "Nuclei hit on https://example.com: high severity SQL injection"
            )
        )

    def test_check_boosts_confidence_for_tool_evidence(self):
        from validator import check

        async def fake_judge_finding(finding, code_context, *, user_id=0):
            return {
                "verdict": "VALID",
                "confidence": 5,
                "reason": "Tool evidence consistent",
                "severity": "High",
            }

        async def fake_ai_confidence_score(title, description, user_id):
            return 5

        with patch("validator.judge_finding", fake_judge_finding), patch(
            "validator._ai_confidence_score", fake_ai_confidence_score
        ):
            validated = asyncio.run(
                check(
                    "Possible SQLi on https://example.com/?id=1",
                    None,
                    user_id=1,
                )
            )
            self.assertGreaterEqual(validated.confidence, 7)
            self.assertFalse(validated.discarded)


class TestApiAgentParse(unittest.TestCase):
    def test_parse_ffuf_output(self):
        sample = """
        api/v1/users        [Status:200]
        https://test.com/graphql    [Status:401]
        """
        eps = parse_ffuf_output(sample)
        self.assertGreaterEqual(len(eps), 1)


class TestWebAgentHelpers(unittest.TestCase):
    def test_normalize_test_url_adds_scheme(self):
        from agents.web_agent import _normalize_test_url

        self.assertEqual(
            _normalize_test_url("example.com/path"),
            "https://example.com/path",
        )

    def test_query_param_detection(self):
        from agents.web_agent import _has_query_params

        self.assertTrue(_has_query_params("https://example.com/?a=1"))
        self.assertFalse(_has_query_params("https://example.com/path"))

    def test_concurrency_default_is_positive(self):
        from agents.web_agent import MAX_CONCURRENT_TESTS

        self.assertIsInstance(MAX_CONCURRENT_TESTS, int)
        self.assertGreaterEqual(MAX_CONCURRENT_TESTS, 1)


class TestApiAgentHelpers(unittest.TestCase):
    def test_parse_ffuf_output_paths_and_urls(self):
        from agents.api_agent import parse_ffuf_output

        sample = """
        /api/v1/users [Status:200]
        https://test.com/graphql [Status:401]
        http://example.com/FUZZ [Status:200]
        """
        eps = parse_ffuf_output(sample)
        self.assertIn("/api/v1/users", eps)
        self.assertIn("https://test.com/graphql", eps)
        self.assertIn("http://example.com", eps)

    def test_parse_ffuf_output_ignores_comments(self):
        from agents.api_agent import parse_ffuf_output

        sample = """
        # comment line
        /health [Status:200]
        """
        eps = parse_ffuf_output(sample)
        self.assertEqual(eps, ["/health"])


class TestReportAgentHelpers(unittest.TestCase):
    def test_format_finding_block_includes_location(self):
        from agents.report_agent import format_finding_block
        from agents.base import AgentFinding

        finding = AgentFinding(
            title="Test issue",
            severity="LOW",
            description="This is a test.",
            source_agent="web_agent",
            raw_output="https://example.com/path details",
        )
        block = format_finding_block(finding)
        self.assertIn("Location: https://example.com/path details", block)

    def test_run_uses_draft_when_ai_returns_invalid_report(self):
        import asyncio
        from unittest.mock import patch
        from agents.base import AgentFinding, HuntContext
        from agents.report_agent import run as report_run

        finding = AgentFinding(
            title="Draft issue",
            severity="LOW",
            description="Draft description.",
            source_agent="web_agent",
            raw_output="/health [Status:200]",
        )
        ctx = HuntContext(user_id=1, target="example.com", hunt_type="web")

        async def fake_ask_simple(user_id, prompt):
            return "this is not a valid report"

        with patch("agents.report_agent.ask_simple", fake_ask_simple):
            result = asyncio.run(report_run(ctx, [finding]))
            self.assertIn("## [LOW] Draft issue", result.raw_output)
            self.assertIn("DAPA Security Report", result.raw_output)


class TestPocAgentHelpers(unittest.TestCase):
    def test_needs_smart_contract_poc_detects_contract_references(self):
        from agents.poc_agent import _needs_smart_contract_poc
        from agents.base import AgentFinding

        finding = AgentFinding(
            title="Reentrancy",
            severity="HIGH",
            description="Vulnerable withdrawal.",
            source_agent="contract_agent",
            references="SWC-107",
        )
        self.assertTrue(_needs_smart_contract_poc(finding))

    def test_build_poc_prompt_prefers_solidity_for_contract_titles(self):
        from agents.poc_agent import _build_poc_prompt
        from agents.base import AgentFinding, HuntContext

        finding = AgentFinding(
            title="Reentrancy bug in token transfer",
            severity="HIGH",
            description="Potential reentrancy in withdraw function.",
            source_agent="web_agent",
            raw_output="contract Token { function withdraw() {} }",
        )
        ctx = HuntContext(user_id=1, target="https://example.com", hunt_type="web")
        prompt = _build_poc_prompt(ctx, finding)
        self.assertIn("Use Foundry/Solidity if it is a smart contract bug.", prompt)
        self.assertIn("TARGET: https://example.com", prompt)


class TestWordlistUtils(unittest.TestCase):
    def test_ensure_api_wordlist_fallback(self):
        from wordlist_utils import ensure_api_wordlist

        path = ensure_api_wordlist()
        self.assertTrue(os.path.isfile(path))


class TestRepoUtils(unittest.TestCase):
    def test_no_solidity_empty_dir(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            self.assertFalse(repo_has_solidity(td))


class TestContractAgentHelpers(unittest.TestCase):
    def test_find_main_contract_supports_contracts_dir(self):
        import tempfile
        from pathlib import Path
        from agents.contract_agent import _find_main_contract

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "contracts"
            p.mkdir(parents=True, exist_ok=True)
            (p / "Token.sol").write_text("pragma solidity ^0.8.0; contract Token {}\n", encoding="utf-8")
            self.assertEqual(_find_main_contract(td), "Token")

    def test_find_contract_import_path_prefers_contracts_dir(self):
        import tempfile
        from pathlib import Path
        from agents.contract_agent import _find_contract_import_path

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "contracts"
            p.mkdir(parents=True, exist_ok=True)
            (p / "Token.sol").write_text("pragma solidity ^0.8.0; contract Token {}\n", encoding="utf-8")
            self.assertEqual(_find_contract_import_path(td, "Token"), "./contracts/Token.sol")

    def test_find_main_contract_scans_declared_contracts(self):
        import tempfile
        from pathlib import Path
        from agents.contract_agent import _find_main_contract

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "src"
            p.mkdir(parents=True, exist_ok=True)
            (p / "main.sol").write_text("pragma solidity ^0.8.0; contract Evaluator {}\n", encoding="utf-8")
            self.assertEqual(_find_main_contract(td), "Evaluator")

    def test_find_contract_import_path_falls_back_on_nested_match(self):
        import tempfile
        from pathlib import Path
        from agents.contract_agent import _find_contract_import_path

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sub" / "contracts"
            p.mkdir(parents=True, exist_ok=True)
            (p / "token.sol").write_text("pragma solidity ^0.8.0; contract Token {}\n", encoding="utf-8")
            self.assertEqual(
                _find_contract_import_path(td, "Token"),
                "./sub/contracts/token.sol",
            )


class TestReconAgentHelpers(unittest.TestCase):
    def test_extract_domains_filters_subdomains(self):
        from agents.recon_agent import _extract_domains

        source = "app.example.com\nother.com\nexample.com"
        self.assertEqual(
            _extract_domains(source, "example.com"),
            {"app.example.com", "example.com"},
        )

    def test_extract_urls_collects_http_lines(self):
        from agents.recon_agent import _extract_urls

        source = "https://example.com/path 200 OK\nnot-a-url\nhttp://test.com/"
        self.assertEqual(
            _extract_urls(source),
            ["https://example.com/path", "http://test.com/"],
        )


class TestCoordinatorHelpers(unittest.TestCase):
    def test_target_kind_repo(self):
        from types import SimpleNamespace
        from agents.coordinator import _target_kind

        ctx = SimpleNamespace(
            target="https://example.com",
            hunt_type="repo",
            github_url=None,
            local_path=None,
            contract_address=None,
        )
        self.assertEqual(_target_kind(ctx), "repo")

    def test_target_kind_code(self):
        from types import SimpleNamespace
        from agents.coordinator import _target_kind

        ctx = SimpleNamespace(
            target="/path/to/repo",
            hunt_type="code",
            github_url=None,
            local_path="/tmp/repo",
            contract_address=None,
        )
        self.assertEqual(_target_kind(ctx), "code")

    def test_should_run_contract_agent_on_github_url(self):
        from types import SimpleNamespace
        from agents.coordinator import _should_run_contract_agent

        ctx = SimpleNamespace(
            github_url="https://github.com/example/repo",
            local_path=None,
            contract_address=None,
        )
        self.assertTrue(_should_run_contract_agent(ctx, "web"))


class TestCodeAgentHelpers(unittest.TestCase):
    def test_tool_installed_detects_available_binary(self):
        from agents.code_agent import _tool_installed

        self.assertTrue(_tool_installed("python"))

    def test_scan_for_secret_patterns_detects_keys(self):
        import tempfile
        from pathlib import Path
        from agents.code_agent import _scan_for_secret_patterns

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.py"
            p.write_text("API_KEY = 'abcd1234token'\n", encoding="utf-8")
            hits = _scan_for_secret_patterns(td)
            self.assertTrue(any("API_KEY" in hit for hit in hits))


class TestJsAgentHelpers(unittest.TestCase):
    def test_normalize_js_path_handles_protocol_relative(self):
        from agents.js_agent import _normalize_js_path

        self.assertEqual(
            _normalize_js_path("https://example.com/static/app.js", "//cdn.example.com/api"),
            "https://cdn.example.com/api",
        )

    def test_normalize_js_path_resolves_relative_paths(self):
        from agents.js_agent import _normalize_js_path

        self.assertEqual(
            _normalize_js_path("https://example.com/static/app.js", "../api/v1"),
            "https://example.com/api/v1",
        )


class TestAssetInventory(unittest.TestCase):
    def test_save_recon_structure(self):
        from asset_inventory import save_recon, get_inventory
        from agents.base import ReconResult

        uid = 999001
        recon = ReconResult(
            target="example.com",
            subdomains=["a.example.com"],
            live_urls=["https://a.example.com"],
            js_files=["https://a.example.com/app.js"],
            endpoints=["https://a.example.com/api"],
        )
        inv = save_recon(uid, recon)
        self.assertIn("subdomains", inv)
        self.assertEqual(get_inventory(uid)["target"], "example.com")


if __name__ == "__main__":
    unittest.main()
