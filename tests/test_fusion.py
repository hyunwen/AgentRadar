"""Unit tests for multi-source fusion logic."""

from cvemining.models.cve import RawAdvisory
from cvemining.pipeline.fusion import AdvisoryFusion


def test_fusion_multi_source():
    adv_ghsa = RawAdvisory(
        source="ghsa",
        source_id="GHSA-5mv3-85g3-f7cx",
        cve_id="CVE-2023-34541",
        title="LangChain arbitrary code execution in PALChain",
        description="LangChain versions prior to 0.0.198 are vulnerable to code execution.",
        severity="CRITICAL",
        cvss_score=9.8,
        cwe_ids=["CWE-94"],
        affected_packages=["langchain"],
        affected_versions="< 0.0.198",
        fixed_versions="0.0.198",
        references=["https://github.com/langchain-ai/langchain/pull/1234"],
        published_at="2023-06-14T00:00:00Z"
    )

    adv_nvd = RawAdvisory(
        source="nvd",
        source_id="CVE-2023-34541",
        cve_id="CVE-2023-34541",
        title="LangChain PALChain RCE Official Record",
        description="Official NIST description for CVE-2023-34541 PALChain vulnerability in LangChain package.",
        severity="CRITICAL",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-94", "CWE-74"],
        references=["https://nvd.nist.gov/vuln/detail/CVE-2023-34541"],
        published_at="2023-06-15T00:00:00Z"
    )

    fused = AdvisoryFusion.fuse([adv_ghsa, adv_nvd], framework_hint="LangChain")
    assert fused is not None
    assert fused.cve_id == "CVE-2023-34541"
    assert fused.ghsa_id == "GHSA-5mv3-85g3-f7cx"
    assert fused.framework == "LangChain"
    assert fused.package_name == "langchain"
    assert fused.severity == "CRITICAL"
    assert fused.cvss_score == 9.8
    assert fused.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert "CWE-94" in fused.cwe_ids
    assert "CWE-74" in fused.cwe_ids
    assert len(fused.references) == 2
    assert set(fused.sources) == {"ghsa", "nvd"}
    assert fused.published_at == "2023-06-14T00:00:00Z"


def test_identify_duplicates():
    from cvemining.models.cve import AggregatedCVE

    cve1 = AggregatedCVE(
        cve_id="CVE-2023-36095",
        title="Issue 1",
        description="Vulnerability 1",
        framework="LangChain",
        severity="CRITICAL",
        references=["https://github.com/langchain-ai/langchain/issues/5872"],
        sources=["ghsa"]
    )
    cve2 = AggregatedCVE(
        cve_id="CVE-2023-38896",
        title="Issue 2",
        description="Vulnerability 2",
        framework="LangChain",
        severity="CRITICAL",
        references=[
            "https://github.com/langchain-ai/langchain/issues/5872",
            "https://nvd.nist.gov/vuln/detail/CVE-2023-38896"
        ],
        sources=["nvd"]
    )
    cve3 = AggregatedCVE(
        cve_id="CVE-2024-12345",
        title="Distinct Issue",
        description="Vulnerability 3",
        framework="LangChain",
        severity="HIGH",
        references=["https://github.com/langchain-ai/langchain/pull/9999"],
        sources=["ghsa"]
    )

    deduped = AdvisoryFusion.identify_duplicates([cve1, cve2, cve3])
    by_id = {c.cve_id: c for c in deduped}

    # Primary should be CVE-2023-36095 (lexicographically smaller)
    assert by_id["CVE-2023-36095"].duplicate_of is None
    assert "CVE-2023-38896" in by_id["CVE-2023-36095"].aliases

    # Duplicate should point to primary
    assert by_id["CVE-2023-38896"].duplicate_of == "CVE-2023-36095"

    # Distinct should be untouched
    assert by_id["CVE-2024-12345"].duplicate_of is None
    assert len(by_id["CVE-2024-12345"].aliases) == 0
