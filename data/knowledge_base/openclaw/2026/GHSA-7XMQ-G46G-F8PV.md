---
id: GHSA-7xmq-g46g-f8pv
title: "OpenClaw: Sandbox media TOCTOU could read files outside sandbox root"
framework: "OpenClaw"
package: "openclaw"
severity: HIGH
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
category: "Remote Code Execution (RCE) / Sandbox Escape"
affected_versions: "Unknown"
fixed_versions: "2026.3.1"
published_date: "2026-03-02T21:55:47Z"
cwe: ["CWE-367", "CWE-59"]
sources: ["osv"]
---

# GHSA-7xmq-g46g-f8pv: OpenClaw: Sandbox media TOCTOU could read files outside sandbox root

> **Severity**: `HIGH`  | **Framework**: `OpenClaw` | **Category**: `Remote Code Execution (RCE) / Sandbox Escape`




## 1. Overview
### Summary
Sandbox media handling had a time-of-check/time-of-use gap: media paths could be validated first and read later through a separate path. A symlink retarget between those steps could cause reads outside `sandboxRoot`.

### Impact
Affected versions could permit host file reads outside the intended sandbox root in media attachment/image flows.

### Fix
Media reads now use consolidated root-scoped, boundary-safe read paths at use time, removing check/use drift across call sites.

### Affected and Patched Versions
- Affected: `<= 2026.2.26`
- Patched: `2026.3.1`

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.3.1`

## 3. Root Cause Analysis

Agent code interpreter or tool execution environment lacks effective sandbox isolation, allowing host command execution.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Crafted expressions or code trigger interpreter execution


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Remote Code Execution (RCE) / Sandbox Escape).


## 5. Remediation & Mitigation

Isolate code interpreters inside containerized sandboxes (e.g., Docker, gVisor) with non-root privileges.


## 6. Associated CWE & Security Attributes


- **CWE-367**

- **CWE-59**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-7xmq-g46g-f8pv](https://github.com/openclaw/openclaw/security/advisories/GHSA-7xmq-g46g-f8pv)

