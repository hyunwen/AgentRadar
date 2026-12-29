---
id: GHSA-6wj5-5pgr-jwq8
title: "Open WebUI Unauthenticated Multipart Boundary Denial of Service (DoS) Vulnerability in api/chat/file"
framework: "Open WebUI"
package: "open-webui"
severity: HIGH
cvss_score: 7.5
cvss_vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
category: "Denial of Service (Resource Exhaustion)"
affected_versions: "0.1.124; 0.1.125; 0.2.0; 0.2.1; 0.2.2"
fixed_versions: "0.4.7"
published_date: "2025-03-20T12:32:46Z"
cwe: ["CWE-400"]
sources: ["osv"]
---

# GHSA-6wj5-5pgr-jwq8: Open WebUI Unauthenticated Multipart Boundary Denial of Service (DoS) Vulnerability in api/chat/file

> **Severity**: `HIGH` (CVSS 7.5) | **Framework**: `Open WebUI` | **Category**: `Denial of Service (Resource Exhaustion)`




## 1. Overview
A vulnerability in open-webui/open-webui version 79778fa allows an attacker to cause a Denial of Service (DoS) by uploading a file with a malformed multipart boundary. By appending a large number of characters to the end of the multipart boundary, the server continuously processes each character, rendering the application inaccessible. This issue can prevent all users from accessing the application until the server recovers.

## 2. Affected Components & Versions
- **Affected Package / Component**: `open-webui`
- **Affected Version Range**: `0.1.124; 0.1.125; 0.2.0; 0.2.1; 0.2.2`
- **Fixed in Version**: `0.4.7`

## 3. Root Cause Analysis

Missing resource budgets, input size caps, or iteration limits allow unauthenticated service disruption.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Crafted requests trigger excessive CPU, memory, or crash conditions


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: Open WebUI, Category: Denial of Service (Resource Exhaustion)).


## 5. Remediation & Mitigation

Enforce strict request size limits, timeouts, memory budgets, and input validation.


## 6. Associated CWE & Security Attributes


- **CWE-400**



## 7. References & PoCs


- [https://github.com/Kludex/python-multipart/security/advisories/GHSA-59g5-xgcq-4qw3](https://github.com/Kludex/python-multipart/security/advisories/GHSA-59g5-xgcq-4qw3)

- [https://github.com/open-webui/open-webui](https://github.com/open-webui/open-webui)

- [https://github.com/open-webui/open-webui/commit/f311c03a21dc09e279a0cad7482a68b273517baf](https://github.com/open-webui/open-webui/commit/f311c03a21dc09e279a0cad7482a68b273517baf)

- [https://huntr.com/bounties/15eb4fbe-70d4-420e-806a-ec6f4ecb7202](https://huntr.com/bounties/15eb4fbe-70d4-420e-806a-ec6f4ecb7202)

- [https://nvd.nist.gov/vuln/detail/CVE-2024-53981](https://nvd.nist.gov/vuln/detail/CVE-2024-53981)

