---
id: GHSA-5mg7-485q-xm76
title: "Two LiteLLM versions published containing credential harvesting malware"
framework: "LiteLLM"
package: "litellm"
severity: CRITICAL
category: "Sensitive Data / Key Leakage"
affected_versions: ">=1.82.7"
fixed_versions: "None / Unknown"
published_date: "2026-03-25T14:25:42Z"
cwe: ["CWE-506"]
sources: ["osv"]
duplicate_of: "MAL-2026-2144"
---

# GHSA-5mg7-485q-xm76: Two LiteLLM versions published containing credential harvesting malware

> **Severity**: `CRITICAL`  | **Framework**: `LiteLLM` | **Category**: `Sensitive Data / Key Leakage`



> [!WARNING]
> **Duplicate Assignment**: This entry describes the same underlying flaw as primary record `MAL-2026-2144`.


## 1. Overview
After an API Token exposure from an exploited trivy dependency, two new releases of `litellm` were uploaded to PyPI containing automatically activated malware, harvesting sensitive credentials and files, and exfiltrating to a remote API.

Anyone who has installed and run the project should assume any credentials available to litellm environment may have been exposed, and revoke/rotate thema ccordingly.

## 2. Affected Components & Versions
- **Affected Package / Component**: `litellm`
- **Affected Version Range**: `>=1.82.7`
- **Fixed in Version**: `None / Unpatched`

## 3. Root Cause Analysis

Environment variables, credentials, or sensitive memory data are placed unmasked in model context or logs.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Extracting or prompting model to print credentials, API keys, or conversation history


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: LiteLLM, Category: Sensitive Data / Key Leakage).


## 5. Remediation & Mitigation

Manage sensitive keys via secure vaults and automatically redact credentials before LLM interaction.


## 6. Associated CWE & Security Attributes


- **CWE-506**



## 7. References & PoCs


- [https://docs.litellm.ai/blog/security-update-march-2026](https://docs.litellm.ai/blog/security-update-march-2026)

- [https://futuresearch.ai/blog/litellm-pypi-supply-chain-attack](https://futuresearch.ai/blog/litellm-pypi-supply-chain-attack)

- [https://github.com/BerriAI/litellm](https://github.com/BerriAI/litellm)

- [https://github.com/BerriAI/litellm/issues/24518](https://github.com/BerriAI/litellm/issues/24518)

- [https://github.com/pypa/advisory-database/tree/main/vulns/litellm/PYSEC-2026-2.yaml](https://github.com/pypa/advisory-database/tree/main/vulns/litellm/PYSEC-2026-2.yaml)

- [https://inspector.pypi.io/project/litellm/1.82.7/packages/79/5f/b6998d42c6ccd32d36e12661f2734602e72a576d52a51f4245aef0b20b4d/litellm-1.82.7-py3-none-any.whl/litellm/proxy/proxy_server.py#line.130](https://inspector.pypi.io/project/litellm/1.82.7/packages/79/5f/b6998d42c6ccd32d36e12661f2734602e72a576d52a51f4245aef0b20b4d/litellm-1.82.7-py3-none-any.whl/litellm/proxy/proxy_server.py#line.130)

- [https://inspector.pypi.io/project/litellm/1.82.8/packages/f6/2c/731b614e6cee0bca1e010a36fd381fba69ee836fe3cb6753ba23ef2b9601/litellm-1.82.8.tar.gz/litellm-1.82.8/litellm_init.pth#line.1](https://inspector.pypi.io/project/litellm/1.82.8/packages/f6/2c/731b614e6cee0bca1e010a36fd381fba69ee836fe3cb6753ba23ef2b9601/litellm-1.82.8.tar.gz/litellm-1.82.8/litellm_init.pth#line.1)

- [https://www.wiz.io/blog/teampcp-attack-kics-github-action](https://www.wiz.io/blog/teampcp-attack-kics-github-action)

