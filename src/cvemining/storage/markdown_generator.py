"""Markdown Knowledge Card Generator for LLM Agent CVEs."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import List, Optional
from jinja2 import Template

from ..config import settings
from ..models.cve import AggregatedCVE

MARKDOWN_CARD_TEMPLATE = """---
id: {{ cve.cve_id }}
{%- if cve.ghsa_id %}
ghsa_id: {{ cve.ghsa_id }}
{%- endif %}
title: "{{ cve.title | replace('"', '\\\\"') }}"
framework: "{{ cve.framework }}"
package: "{{ cve.package_name }}"
severity: {{ cve.severity }}
{%- if cve.cvss_score %}
cvss_score: {{ cve.cvss_score }}
{%- endif %}
{%- if cve.cvss_vector %}
cvss_vector: "{{ cve.cvss_vector }}"
{%- endif %}
category: "{{ cve.classification.vulnerability_category if cve.classification else 'Unclassified' }}"
affected_versions: "{{ cve.affected_versions or 'Unknown' }}"
fixed_versions: "{{ cve.fixed_versions or 'None / Unknown' }}"
published_date: "{{ cve.published_at or 'Unknown' }}"
cwe: {{ cve.cwe_ids | tojson }}
sources: {{ cve.sources | tojson }}
{%- if cve.aliases %}
aliases: {{ cve.aliases | tojson }}
{%- endif %}
{%- if cve.duplicate_of %}
duplicate_of: "{{ cve.duplicate_of }}"
{%- endif %}
---

# {{ cve.cve_id }}: {{ cve.title }}

> **Severity**: `{{ cve.severity }}` {% if cve.cvss_score %}(CVSS {{ cve.cvss_score }}){% endif %} | **Framework**: `{{ cve.framework }}` | **Category**: `{{ cve.classification.vulnerability_category if cve.classification else 'Unclassified' }}`

{% if cve.aliases %}
> [!NOTE]
> **Known Duplicate CVE Identifiers**: This vulnerability was independently reported and assigned duplicate identifier(s): `{{ cve.aliases | join(', ') }}`. Both describe the same underlying defect.
{% endif %}
{% if cve.duplicate_of %}
> [!WARNING]
> **Duplicate Assignment**: This entry describes the same underlying flaw as primary record `{{ cve.duplicate_of }}`.
{% endif %}

## 1. Overview
{{ cve.description or 'No detailed description available.' }}

## 2. Affected Components & Versions
- **Affected Package / Component**: `{{ cve.package_name }}`
- **Affected Version Range**: `{{ cve.affected_versions or 'Unspecified' }}`
- **Fixed in Version**: `{{ cve.fixed_versions or 'None / Unpatched' }}`

## 3. Root Cause Analysis
{% if cve.classification and cve.classification.root_cause_summary %}
{{ cve.classification.root_cause_summary }}
{% else %}
No root cause analysis available.
{% endif %}

## 4. Attack Vector & Exploitation Scenario
{% if cve.classification and cve.classification.attack_vector %}
- **Attack Vector**: {{ cve.classification.attack_vector }}
{% endif %}
{% if cve.classification and cve.classification.reasoning %}
- **Context Analysis**: {{ cve.classification.reasoning }}
{% endif %}

## 5. Remediation & Mitigation
{% if cve.classification and cve.classification.remediation_advice %}
{{ cve.classification.remediation_advice }}
{% else %}
- Upgrade `{{ cve.package_name }}` to the latest patched version (>= `{{ cve.fixed_versions or 'Latest' }}`).
- Apply strict input validation and sanitization on all untrusted prompt and tool call arguments.
- Execute untrusted code and sensitive system tools within isolated sandbox containers.
{% endif %}

## 6. Associated CWE & Security Attributes
{% if cve.cwe_ids %}
{% for cwe in cve.cwe_ids %}
- **{{ cwe }}**
{% endfor %}
{% else %}
- Unspecified CWE
{% endif %}

## 7. References & PoCs
{% if cve.references %}
{% for ref in cve.references %}
- [{{ ref }}]({{ ref }})
{% endfor %}
{% else %}
- No external references available.
{% endif %}
"""

INDEX_README_TEMPLATE = """# LLM Agents CVE Knowledge Base Overview

This repository systematically documents, categorizes, and tracks security vulnerabilities (CVEs) related to LLM Agents, multi-agent frameworks, and tool execution environments.

## Statistics Summary
- **Total Agent CVEs**: {{ total_count }}
- **Last Updated**: {{ updated_time }}

### By Framework / Ecosystem
| Framework / Component | CVE Count | Knowledge Directory |
| :--- | :--- | :--- |
{%- for fw, cnt in stats.by_framework.items() %}
| **{{ fw }}** | {{ cnt }} | [View Directory](./{{ fw | lower | replace(' ', '_') | replace('-', '_') }}/) |
{%- endfor %}

### By Vulnerability Category
| Vulnerability Category | Count |
| :--- | :--- |
{%- for cat, cnt in stats.by_category.items() %}
| `{{ cat }}` | {{ cnt }} |
{%- endfor %}

### By Severity
| Severity | Count |
| :--- | :--- |
{%- for sev, cnt in stats.by_severity.items() %}
| `{{ sev }}` | {{ cnt }} |
{%- endfor %}
"""


class MarkdownGenerator:
    """Renders structured Markdown knowledge cards for CVEs."""

    def __init__(self, base_dir: Optional[Path] = None):
        self.base_dir = base_dir or settings.knowledge_base_dir
        self.template = Template(MARKDOWN_CARD_TEMPLATE)
        self.index_template = Template(INDEX_README_TEMPLATE)

    def _slugify(self, text: str) -> str:
        text = text.lower().strip().replace("-", "_")
        text = re.sub(r"[^\w_]", "_", text)
        return re.sub(r"_+", "_", text)

    def _extract_year(self, cve_id: str, published_at: Optional[str]) -> str:
        # First try parsing from CVE-YYYY-NNNN
        match = re.match(r"CVE-(\d{4})-", cve_id, re.IGNORECASE)
        if match:
            return match.group(1)
        if published_at:
            try:
                dt = datetime.fromisoformat(published_at.replace("Z", "+00:00"))
                return str(dt.year)
            except Exception:
                pass
        return "general"

    def get_card_path(self, cve: AggregatedCVE) -> Path:
        framework_slug = self._slugify(cve.framework or "general")
        year = self._extract_year(cve.cve_id, cve.published_at)
        dir_path = self.base_dir / framework_slug / year
        dir_path.mkdir(parents=True, exist_ok=True)
        return dir_path / f"{cve.cve_id.upper()}.md"

    def generate(self, cve: AggregatedCVE) -> Path:
        """Generate a single markdown file for a CVE."""
        file_path = self.get_card_path(cve)
        rendered_content = self.template.render(cve=cve)
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(rendered_content)
        try:
            cve.markdown_path = str(file_path.relative_to(settings.root_dir).as_posix())
        except Exception:
            cve.markdown_path = str(file_path.as_posix())
        return file_path

    def generate_batch(self, cves: List[AggregatedCVE]) -> List[Path]:
        """Generate markdown files for multiple CVEs."""
        paths = []
        for cve in cves:
            paths.append(self.generate(cve))
        return paths

    def generate_index(self, stats: dict) -> Path:
        """Generate README.md index in knowledge base root."""
        index_path = self.base_dir / "README.md"
        content = self.index_template.render(
            total_count=stats.get("total_agent_cves", 0),
            updated_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            stats=stats
        )
        with open(index_path, "w", encoding="utf-8") as f:
            f.write(content)
        return index_path
