"""Unit tests for collectors parsing logic."""

from cvemining.collectors.github_advisory import GitHubAdvisoryCollector
from cvemining.collectors.nvd import NVDCollector
from cvemining.collectors.huntr import HuntrCollector
from cvemining.collectors.osv import OSVCollector, calculate_cvss31_score


def test_parse_ghsa_item():
    collector = GitHubAdvisoryCollector()
    mock_ghsa = {
        "ghsa_id": "GHSA-5mv3-85g3-f7cx",
        "cve_id": "CVE-2023-34541",
        "summary": "LangChain Arbitrary Code Execution in PALChain",
        "description": "LangChain versions prior to 0.0.198 are vulnerable to code execution.",
        "severity": "critical",
        "cvss": {
            "score": 9.8,
            "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        },
        "cwes": [
            {"cwe_id": "CWE-94", "name": "Code Injection"}
        ],
        "vulnerabilities": [
            {
                "package": {"name": "langchain"},
                "vulnerable_version_range": "< 0.0.198",
                "first_patched_version": "0.0.198"
            }
        ],
        "references": [
            {"url": "https://github.com/langchain-ai/langchain/pull/1234"}
        ],
        "published_at": "2023-06-14T00:00:00Z",
        "updated_at": "2023-06-15T00:00:00Z"
    }

    advisory = collector._parse_item(mock_ghsa)
    assert advisory.cve_id == "CVE-2023-34541"
    assert advisory.source_id == "GHSA-5mv3-85g3-f7cx"
    assert advisory.severity == "CRITICAL"
    assert advisory.cvss_score == 9.8
    assert "CWE-94" in advisory.cwe_ids
    assert "langchain" in advisory.affected_packages
    assert advisory.fixed_versions == "0.0.198"


def test_parse_nvd_item():
    collector = NVDCollector()
    mock_nvd = {
        "cve": {
            "id": "CVE-2024-38374",
            "descriptions": [
                {"lang": "en", "value": "Microsoft AutoGen before 0.2.28 allows code execution via Docker sandbox bypass."}
            ],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "cvssData": {
                            "baseScore": 8.8,
                            "baseSeverity": "HIGH",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
                        }
                    }
                ]
            },
            "weaknesses": [
                {
                    "description": [
                        {"lang": "en", "value": "CWE-862"}
                    ]
                }
            ],
            "references": [
                {"url": "https://github.com/microsoft/autogen/security/advisories/GHSA-8787"}
            ],
            "published": "2024-06-01T00:00:00.000",
            "lastModified": "2024-06-05T00:00:00.000"
        }
    }

    advisory = collector._parse_cve_item(mock_nvd)
    assert advisory.cve_id == "CVE-2024-38374"
    assert advisory.cvss_score == 8.8
    assert advisory.severity == "HIGH"
    assert "CWE-862" in advisory.cwe_ids
    assert "Docker sandbox bypass" in advisory.description


def test_parse_huntr_item():
    collector = HuntrCollector()
    mock_bounty = {
        "id": "bounty-12345",
        "cveId": "CVE-2024-1111",
        "title": "Flowise RCE via unauthenticated component execution",
        "description": "Flowise allows attackers to execute code through component configuration.",
        "severity": "critical",
        "cvss": {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        "package": "flowise",
        "cwe": "CWE-94",
        "url": "https://huntr.com/bounties/bounty-12345"
    }

    advisory = collector._parse_bounty(mock_bounty)
    assert advisory.cve_id == "CVE-2024-1111"
    assert advisory.source == "huntr"
    assert advisory.cvss_score == 9.8
    assert "flowise" in advisory.affected_packages


def test_calculate_cvss31_score():
    v1 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert calculate_cvss31_score(v1) == 9.8
    v2 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N"
    assert calculate_cvss31_score(v2) == 7.1


def test_parse_osv_item():
    collector = OSVCollector()
    mock_osv = {
        "id": "GHSA-2qmj-7962-cjq8",
        "summary": "langchain arbitrary code execution vulnerability",
        "details": "An issue in langchain allows an attacker to execute arbitrary code via the PALChain in the python exec method.",
        "aliases": ["CVE-2023-36258", "PYSEC-2023-98"],
        "modified": "2024-11-22T23:04:53.400191Z",
        "published": "2023-07-03T21:30:57Z",
        "database_specific": {
            "severity": "CRITICAL",
            "cwe_ids": ["CWE-94"]
        },
        "references": [
            {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-36258"},
            {"type": "WEB", "url": "https://github.com/langchain-ai/langchain/issues/5872"}
        ],
        "affected": [
            {
                "package": {
                    "name": "langchain",
                    "ecosystem": "PyPI"
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "0.0.247"}
                        ]
                    }
                ]
            }
        ],
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
        ]
    }

    advisory = collector._parse_item(mock_osv)
    assert advisory.cve_id == "CVE-2023-36258"
    assert advisory.source == "osv"
    assert advisory.source_id == "GHSA-2qmj-7962-cjq8"
    assert advisory.severity == "CRITICAL"
    assert advisory.cvss_score == 9.8
    assert "CWE-94" in advisory.cwe_ids
    assert "langchain" in advisory.affected_packages
    assert "0.0.247" in advisory.fixed_versions
    assert "https://nvd.nist.gov/vuln/detail/CVE-2023-36258" in advisory.references
