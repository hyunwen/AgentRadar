---
id: GHSA-5ccf-884p-4jjq
title: "Open WebUI Unauthenticated Multipart Boundary Denial of Service (DoS) Vulnerability"
framework: "Open WebUI"
package: "open-webui"
severity: HIGH
cvss_score: 7.5
cvss_vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
category: "Remote Code Execution (RCE) / Sandbox Escape"
affected_versions: "0.1.124; 0.1.125; 0.2.0; 0.2.1; 0.2.2"
fixed_versions: "None / Unknown"
published_date: "2025-03-20T12:32:51Z"
cwe: ["CWE-400"]
sources: ["osv"]
---

# GHSA-5ccf-884p-4jjq: Open WebUI Unauthenticated Multipart Boundary Denial of Service (DoS) Vulnerability

> **Severity**: `HIGH` (CVSS 7.5) | **Framework**: `Open WebUI` | **Category**: `Remote Code Execution (RCE) / Sandbox Escape`




## 1. Overview
A Denial of Service (DoS) vulnerability exists in open-webui/open-webui version 0.3.21. This vulnerability affects multiple endpoints, including `/ollama/models/upload`, `/audio/api/v1/transcriptions`, and `/rag/api/v1/doc`. The application processes multipart boundaries without authentication, leading to resource exhaustion. By appending additional characters to the multipart boundary, an attacker can cause the server to parse each byte of the boundary, ultimately leading to service unavailability. This vulnerability can be exploited remotely, resulting in high CPU and memory usage, and rendering the service inaccessible to legitimate users.

## 2. Affected Components & Versions
- **Affected Package / Component**: `open-webui`
- **Affected Version Range**: `0.1.124; 0.1.125; 0.2.0; 0.2.1; 0.2.2`
- **Fixed in Version**: `None / Unpatched`

## 3. Root Cause Analysis

Agent code interpreter or tool execution environment lacks effective sandbox isolation, allowing host command execution.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Crafted expressions or code trigger interpreter execution


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: Ollama, Category: Remote Code Execution (RCE) / Sandbox Escape).


## 5. Remediation & Mitigation

Isolate code interpreters inside containerized sandboxes (e.g., Docker, gVisor) with non-root privileges.


## 6. Associated CWE & Security Attributes


- **CWE-400**



## 7. References & PoCs


- [https://github.com/Kludex/python-multipart/security/advisories/GHSA-59g5-xgcq-4qw3](https://github.com/Kludex/python-multipart/security/advisories/GHSA-59g5-xgcq-4qw3)

- [https://github.com/open-webui/open-webui](https://github.com/open-webui/open-webui)

- [https://huntr.com/bounties/9178f09e-4d4f-4a5b-bc32-cada7445b03c](https://huntr.com/bounties/9178f09e-4d4f-4a5b-bc32-cada7445b03c)

- [https://nvd.nist.gov/vuln/detail/CVE-2024-53981](https://nvd.nist.gov/vuln/detail/CVE-2024-53981)

