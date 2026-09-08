"""Unit tests for SQLite storage, Markdown generator, and Vector store."""

import tempfile
from pathlib import Path
from cvemining.models.cve import AggregatedCVE
from cvemining.models.classification import LLMClassificationResult, VulnerabilityCategory
from cvemining.storage.db import DatabaseManager
from cvemining.storage.markdown_generator import MarkdownGenerator
from cvemining.storage.vector_store import VectorStore


def test_db_watermark_and_upsert(tmp_path):
    db_file = tmp_path / "test_cve.db"
    db = DatabaseManager(db_path=db_file)

    # Watermark test
    assert db.get_watermark("ghsa") is None
    db.set_watermark("ghsa", "2024-01-01T00:00:00Z")
    assert db.get_watermark("ghsa") == "2024-01-01T00:00:00Z"

    # CVE upsert test
    classification = LLMClassificationResult(
        is_llm_agent_related=True,
        confidence=0.95,
        agent_framework="LangChain",
        vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
        attack_vector="Crafted expression in PALChain",
        root_cause_summary="Unrestricted Python eval execution leads to arbitrary code execution.",
        remediation_advice="Upgrade langchain to >= 0.0.198.",
        reasoning="PALChain was an early core execution module in LangChain."
    )

    cve = AggregatedCVE(
        cve_id="CVE-2023-34541",
        ghsa_id="GHSA-5mv3-85g3-f7cx",
        title="LangChain PALChain RCE",
        description="Remote code execution in LangChain PALChain",
        framework="LangChain",
        package_name="langchain",
        severity="CRITICAL",
        cvss_score=9.8,
        cwe_ids=["CWE-94"],
        sources=["ghsa", "nvd"],
        published_at="2023-06-14T00:00:00Z",
        classification=classification
    )

    db.upsert_cve(cve)
    fetched = db.get_cve("CVE-2023-34541")
    assert fetched is not None
    assert fetched.cve_id == "CVE-2023-34541"
    assert fetched.framework == "LangChain"
    assert fetched.classification.vulnerability_category == VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value

    # Stats test
    stats = db.get_stats()
    assert stats["total_agent_cves"] == 1
    assert stats["by_framework"]["LangChain"] == 1


def test_markdown_generation(tmp_path):
    kb_dir = tmp_path / "knowledge_base"
    generator = MarkdownGenerator(base_dir=kb_dir)

    classification = LLMClassificationResult(
        is_llm_agent_related=True,
        confidence=0.9,
        agent_framework="AutoGen",
        vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
        attack_vector="Docker bypass",
        root_cause_summary="Incomplete Docker container isolation causes sandbox escape.",
        remediation_advice="Upgrade autogen to latest version.",
        reasoning="AutoGen agent code execution"
    )

    cve = AggregatedCVE(
        cve_id="CVE-2024-38374",
        title="AutoGen code execution sandbox bypass",
        description="Bypass docker sandbox in pyautogen",
        framework="AutoGen",
        package_name="pyautogen",
        severity="HIGH",
        cvss_score=8.8,
        cwe_ids=["CWE-862"],
        sources=["ghsa"],
        published_at="2024-06-01T00:00:00Z",
        classification=classification
    )

    file_path = generator.generate(cve)
    assert file_path.exists()
    content = file_path.read_text(encoding="utf-8")
    assert "CVE-2024-38374" in content
    assert "AutoGen" in content
    assert "Incomplete Docker container isolation causes sandbox escape" in content
    assert "yaml" in content or "---" in content


def test_vector_store_fallback(tmp_path):
    vs_dir = tmp_path / "vector_store"
    vs = VectorStore(persist_dir=vs_dir)

    cve = AggregatedCVE(
        cve_id="CVE-2023-34541",
        title="LangChain arbitrary code execution in PALChain",
        description="PALChain allows execution of arbitrary Python code in LangChain.",
        framework="LangChain",
        package_name="langchain",
        severity="CRITICAL",
        cvss_score=9.8,
        sources=["ghsa"]
    )

    vs.add_cve(cve)
    results = vs.search("arbitrary code execution", limit=2)
    assert len(results) >= 1
    assert results[0]["id"] == "CVE-2023-34541"


def test_qdrant_vector_store(tmp_path):
    from qdrant_client import QdrantClient
    client = QdrantClient(location=":memory:")
    vs_dir = tmp_path / "vector_store"
    vs = VectorStore(persist_dir=vs_dir, qdrant_client=client)

    # Mock _get_embedding so it produces deterministic vectors
    vs._get_embedding = lambda text: [0.1, 0.2, 0.3, 0.4]

    cve1 = AggregatedCVE(
        cve_id="CVE-2023-34541",
        title="LangChain arbitrary code execution in PALChain",
        description="PALChain allows execution of arbitrary Python code in LangChain.",
        framework="LangChain",
        package_name="langchain",
        severity="CRITICAL",
        cvss_score=9.8,
        sources=["ghsa"]
    )
    cve2 = AggregatedCVE(
        cve_id="CVE-2024-38374",
        title="AutoGen code execution sandbox bypass",
        description="Bypass docker sandbox in pyautogen",
        framework="AutoGen",
        package_name="pyautogen",
        severity="HIGH",
        cvss_score=8.8,
        sources=["ghsa"]
    )

    vs.add_cve(cve1)
    vs.add_cve(cve2)

    # Search with LangChain filter
    results_langchain = vs.search("code execution", limit=5, framework="LangChain")
    assert len(results_langchain) == 1
    assert results_langchain[0]["id"] == "CVE-2023-34541"
    assert results_langchain[0]["metadata"]["framework"] == "LangChain"

    # Search with AutoGen filter
    results_autogen = vs.search("code execution", limit=5, framework="AutoGen")
    assert len(results_autogen) == 1
    assert results_autogen[0]["id"] == "CVE-2024-38374"
    assert results_autogen[0]["metadata"]["framework"] == "AutoGen"

