---
id: GHSA-hf3c-wxg2-49q9
title: "vLLM vulnerable to Denial of Service by abusing xgrammar cache"
framework: "vLLM"
package: "vllm"
severity: MEDIUM
cvss_score: 6.5
cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"
category: "Denial of Service (Resource Exhaustion)"
affected_versions: ">=0.6.5; 0.6.5; 0.6.6; 0.6.6.post1; 0.7.0"
fixed_versions: "0.8.4"
published_date: "2025-04-15T21:21:04Z"
cwe: ["CWE-1395", "CWE-770"]
sources: ["osv"]
---

# GHSA-hf3c-wxg2-49q9: vLLM vulnerable to Denial of Service by abusing xgrammar cache

> **Severity**: `MEDIUM` (CVSS 6.5) | **Framework**: `vLLM` | **Category**: `Denial of Service (Resource Exhaustion)`




## 1. Overview
### Impact

This report is to highlight a vulnerability in XGrammar, a library used by the structured output feature in vLLM. The XGrammar advisory is here: https://github.com/mlc-ai/xgrammar/security/advisories/GHSA-389x-67px-mjg3

The [xgrammar](https://xgrammar.mlc.ai/docs/) library is the default backend used by vLLM to support structured output (a.k.a. guided decoding). Xgrammar provides a required, built-in cache for its compiled grammars stored in RAM. xgrammar is available by default through the OpenAI compatible API server with both the V0 and V1 engines.

A malicious user can send a stream of very short decoding requests with unique schemas, resulting in an addition to the cache for each request. This can result in a Denial of Service by consuming all of the system's RAM.

Note that even if vLLM was configured to use a different backend by default, it is still possible to choose xgrammar on a per-request basis using the `guided_decoding_backend` key of the `extra_body` field of the request with the V0 engine. This per-request choice is not available when using the V1 engine. 
### Patches

* https://github.com/vllm-project/vllm/pull/16283

### Workarounds

There is no way to workaround this issue in existing versions of vLLM other than preventing untrusted access to the OpenAI compatible API server.

### References

* https://github.com/mlc-ai/xgrammar/security/advisories/GHSA-389x-67px-mjg3

## 2. Affected Components & Versions
- **Affected Package / Component**: `vllm`
- **Affected Version Range**: `>=0.6.5; 0.6.5; 0.6.6; 0.6.6.post1; 0.7.0`
- **Fixed in Version**: `0.8.4`

## 3. Root Cause Analysis

Missing resource budgets, input size caps, or iteration limits allow unauthenticated service disruption.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Crafted requests trigger excessive CPU, memory, or crash conditions


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: vLLM, Category: Denial of Service (Resource Exhaustion)).


## 5. Remediation & Mitigation

Enforce strict request size limits, timeouts, memory budgets, and input validation.


## 6. Associated CWE & Security Attributes


- **CWE-1395**

- **CWE-770**



## 7. References & PoCs


- [https://github.com/mlc-ai/xgrammar/security/advisories/GHSA-389x-67px-mjg3](https://github.com/mlc-ai/xgrammar/security/advisories/GHSA-389x-67px-mjg3)

- [https://github.com/vllm-project/vllm](https://github.com/vllm-project/vllm)

- [https://github.com/vllm-project/vllm/commit/cb84e45ac75b42ba6795145923e8eb323bb825ad](https://github.com/vllm-project/vllm/commit/cb84e45ac75b42ba6795145923e8eb323bb825ad)

- [https://github.com/vllm-project/vllm/pull/16283](https://github.com/vllm-project/vllm/pull/16283)

- [https://github.com/vllm-project/vllm/security/advisories/GHSA-hf3c-wxg2-49q9](https://github.com/vllm-project/vllm/security/advisories/GHSA-hf3c-wxg2-49q9)

