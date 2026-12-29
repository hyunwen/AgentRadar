"""Unit tests for Layer 1 & Layer 2 filters."""

import pytest
from cvemining.models.cve import RawAdvisory
from cvemining.pipeline.filter import AdvisoryFilter


@pytest.fixture
def filter_engine():
    return AdvisoryFilter()


def test_l1_whitelist_hit(filter_engine):
    adv = RawAdvisory(
        source="ghsa",
        source_id="GHSA-xxxx-1111",
        cve_id="CVE-2023-34541",
        title="LangChain PALChain Arbitrary Code Execution",
        summary="Execution of arbitrary Python code in LangChain experimental PALChain",
        description="The experimental PALChain in LangChain allows remote code execution.",
        affected_packages=["langchain", "langchain-experimental"]
    )
    result = filter_engine.evaluate(adv)
    assert result.passed is True
    assert result.stage == "L1_WHITELIST"
    assert result.framework == "LangChain"


def test_l1_autogen_whitelist(filter_engine):
    adv = RawAdvisory(
        source="ghsa",
        source_id="GHSA-xxxx-2222",
        cve_id="CVE-2024-38374",
        title="AutoGen code execution vulnerability",
        summary="Improper sandbox restriction in pyautogen",
        description="Vulnerability in AutoGen allows code execution without confirmation",
        affected_packages=["pyautogen"]
    )
    result = filter_engine.evaluate(adv)
    assert result.passed is True
    assert result.stage == "L1_WHITELIST"
    assert result.framework == "AutoGen"


def test_l1_coding_agents_whitelist(filter_engine):
    # Test Claude Code
    adv_claude = RawAdvisory(
        source="ghsa",
        source_id="GHSA-claude-01",
        cve_id="CVE-2025-10001",
        title="Claude Code CLI sandbox bypass",
        summary="Command injection vulnerability in claude-code",
        description="Improper sanitization of terminal tool arguments in claude-code.",
        affected_packages=["@anthropic-ai/claude-code"]
    )
    res_claude = filter_engine.evaluate(adv_claude)
    assert res_claude.passed is True
    assert res_claude.framework == "Claude Code"

    # Test OpenCode
    adv_opencode = RawAdvisory(
        source="ghsa",
        source_id="GHSA-opencode-01",
        cve_id="CVE-2025-10002",
        title="OpenCode code interpreter arbitrary file access",
        summary="Directory traversal in opencode-interpreter",
        description="Path traversal in opencode interpreter workspace.",
        affected_packages=["opencode-interpreter"]
    )
    res_opencode = filter_engine.evaluate(adv_opencode)
    assert res_opencode.passed is True
    assert res_opencode.framework == "OpenCode"

    # Test Windsurf
    adv_windsurf = RawAdvisory(
        source="ghsa",
        source_id="GHSA-windsurf-01",
        cve_id="CVE-2025-10003",
        title="Windsurf Cascade Agent privilege escalation",
        summary="Privilege escalation via malicious workspace config in windsurf",
        description="Cascade agent executes commands without authorization.",
        affected_packages=["windsurf"]
    )
    res_windsurf = filter_engine.evaluate(adv_windsurf)
    assert res_windsurf.passed is True
    assert res_windsurf.framework == "Windsurf"


def test_l2_keyword_positive_hit(filter_engine):
    adv = RawAdvisory(
        source="nvd",
        source_id="CVE-2024-99999",
        cve_id="CVE-2024-99999",
        title="Indirect prompt injection in autonomous agent tool execution",
        summary="Vulnerability allows attackers to manipulate tool calling parameters",
        description="By crafting untrusted prompt content, an attacker triggers indirect prompt injection in autonomous agent.",
        affected_packages=[]
    )
    result = filter_engine.evaluate(adv)
    assert result.passed is True
    assert result.stage == "L2_KEYWORD"


def test_l2_negative_noise_exclusion(filter_engine):
    adv = RawAdvisory(
        source="nvd",
        source_id="CVE-2021-12345",
        cve_id="CVE-2021-12345",
        title="SNMP agent buffer overflow in network router",
        summary="A buffer overflow vulnerability in SNMP agent daemon",
        description="An attacker can send crafted SNMP packets to crash the snmp agent service.",
        affected_packages=["snmpd"]
    )
    result = filter_engine.evaluate(adv)
    assert result.passed is False
    assert result.stage == "REJECTED"
    assert "negative noise keyword" in result.reason


def test_user_agent_exclusion(filter_engine):
    adv = RawAdvisory(
        source="nvd",
        source_id="CVE-2020-54321",
        cve_id="CVE-2020-54321",
        title="HTTP server crash on malformed User-Agent header",
        summary="Crash when parsing user-agent in web server",
        description="The web server fails to parse overly long user-agent request headers.",
        affected_packages=["http-server"]
    )
    result = filter_engine.evaluate(adv)
    assert result.passed is False
    assert result.stage == "REJECTED"


def test_heuristic_classifier_priority_and_normalization():
    from cvemining.models.classification import VulnerabilityCategory
    from cvemining.pipeline.llm_judge import LLMJudge

    judge = LLMJudge(api_key=None)

    dos_adv = RawAdvisory(
        source="nvd", source_id="CVE-2026-1", cve_id="CVE-2026-1",
        title="SGLang Denial of Service via unbounded memory allocation",
        description="Remote attackers can cause DoS and crash.",
        affected_packages=["sglang"],
    )
    assert judge._heuristic_fallback(dos_adv).vulnerability_category == VulnerabilityCategory.DOS.value

    auth_adv = RawAdvisory(
        source="osv", source_id="CVE-2026-2", cve_id="CVE-2026-2",
        title="Flowise Authorization Bypass via Spoofed Header",
        description="Missing authorization allows admin access.",
        affected_packages=["flowise"],
    )
    assert judge._heuristic_fallback(auth_adv).vulnerability_category == VulnerabilityCategory.AUTHORIZATION_BYPASS.value

    ssrf_adv = RawAdvisory(
        source="osv", source_id="CVE-2026-3", cve_id="CVE-2026-3",
        title="LangChain SSRF via image_url token counting",
        description="Allows server-side request forgery to internal services.",
        affected_packages=["langchain-core"],
    )
    assert judge._heuristic_fallback(ssrf_adv).vulnerability_category == VulnerabilityCategory.SSRF.value

    webui_adv = RawAdvisory(
        source="osv", source_id="CVE-2024-42475", cve_id="CVE-2024-42475",
        title="Open-WebUI Remote Code Execution via Malicious Functions",
        description="Arbitrary code execution in Open-WebUI.",
        affected_packages=["open-webui"],
    )
    res_webui = judge._heuristic_fallback(webui_adv, framework_hint="Open-WebUI")
    assert res_webui.agent_framework == "Open WebUI"
    assert res_webui.vulnerability_category == VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value


def test_nvd_default_guardrail_sets_pub_start_date(monkeypatch):
    from unittest.mock import MagicMock
    from cvemining.collectors.nvd import NVDCollector

    captured_params = {}

    class FakeResp:
        status_code = 200
        def raise_for_status(self):
            pass
        def json(self):
            return {"vulnerabilities": [], "totalResults": 0}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def get(self, url, params=None):
            captured_params.update(params or {})
            return FakeResp()

    monkeypatch.setattr("cvemining.collectors.nvd.httpx.Client", FakeClient)
    NVDCollector().fetch_since(since=None, keyword=None)
    assert "pubStartDate" in captured_params
    assert "pubEndDate" in captured_params
    assert "lastModStartDate" not in captured_params

