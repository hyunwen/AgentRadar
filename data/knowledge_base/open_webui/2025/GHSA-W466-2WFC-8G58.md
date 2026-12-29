---
id: GHSA-w466-2wfc-8g58
title: "Open WebUI has vulnerable dependency on starlette via fastapi"
framework: "Open WebUI"
package: "open-webui"
severity: HIGH
cvss_score: 7.5
cvss_vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
category: "Remote Code Execution (RCE) / Sandbox Escape"
affected_versions: "0.1.124; 0.1.125; 0.2.0; 0.2.1; 0.2.2"
fixed_versions: "0.5.8"
published_date: "2025-03-20T12:32:44Z"
cwe: ["CWE-400"]
sources: ["osv"]
---

# GHSA-w466-2wfc-8g58: Open WebUI has vulnerable dependency on starlette via fastapi

> **Severity**: `HIGH` (CVSS 7.5) | **Framework**: `Open WebUI` | **Category**: `Remote Code Execution (RCE) / Sandbox Escape`




## 1. Overview
In version 0.3.32 of open-webui, the application uses a vulnerable version of the starlette package through its dependency on fastapi. The starlette package versions <=0.49 are susceptible to uncontrolled resource consumption, which can be exploited to cause a denial of service through memory exhaustion. This issue is addressed in fastapi version 0.115.3.

## 2. Affected Components & Versions
- **Affected Package / Component**: `open-webui`
- **Affected Version Range**: `0.1.124; 0.1.125; 0.2.0; 0.2.1; 0.2.2`
- **Fixed in Version**: `0.5.8`

## 3. Root Cause Analysis

Agent code interpreter or tool execution environment lacks effective sandbox isolation, allowing host command execution.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Crafted expressions or code trigger interpreter execution


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: Open WebUI, Category: Remote Code Execution (RCE) / Sandbox Escape).


## 5. Remediation & Mitigation

Isolate code interpreters inside containerized sandboxes (e.g., Docker, gVisor) with non-root privileges.


## 6. Associated CWE & Security Attributes


- **CWE-400**



## 7. References & PoCs


- [https://github.com/encode/starlette/security/advisories/GHSA-f96h-pmfr-66vw](https://github.com/encode/starlette/security/advisories/GHSA-f96h-pmfr-66vw)

- [https://github.com/open-webui/open-webui](https://github.com/open-webui/open-webui)

- [https://github.com/open-webui/open-webui/commit/941836406219f51dc5f807ea426795b42884b688](https://github.com/open-webui/open-webui/commit/941836406219f51dc5f807ea426795b42884b688)

- [https://github.com/open-webui/open-webui/releases/tag/v0.5.8](https://github.com/open-webui/open-webui/releases/tag/v0.5.8)

- [https://huntr.com/bounties/56175583-70e3-4d53-94de-3f3a8e2423ec](https://huntr.com/bounties/56175583-70e3-4d53-94de-3f3a8e2423ec)

- [https://nvd.nist.gov/vuln/detail/CVE-2024-47874](https://nvd.nist.gov/vuln/detail/CVE-2024-47874)

