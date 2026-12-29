---
id: GHSA-7qf6-h84j-8fq4
title: "OpenClaw: Microsoft Teams media fetch paths bypass shared SSRF guard model"
framework: "OpenClaw"
package: "openclaw"
severity: LOW
cvss_vector: "CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:N/VI:N/VA:N/SC:L/SI:N/SA:N"
category: "Remote Code Execution (RCE) / Sandbox Escape"
affected_versions: "Unknown"
fixed_versions: "2026.2.26"
published_date: "2026-03-03T22:21:59Z"
cwe: ["CWE-367", "CWE-918"]
sources: ["osv"]
---

# GHSA-7qf6-h84j-8fq4: OpenClaw: Microsoft Teams media fetch paths bypass shared SSRF guard model

> **Severity**: `LOW`  | **Framework**: `OpenClaw` | **Category**: `Remote Code Execution (RCE) / Sandbox Escape`




## 1. Overview
## Impact
Microsoft Teams media handling used mixed fetch paths for Graph metadata/content and attachment auth-retry flows. Some paths bypassed the shared SSRF guard model and created inconsistent host/DNS enforcement across redirect/fetch hops.

## Affected Packages / Versions
- Package: `openclaw` (npm)
- Latest published vulnerable version: `2026.2.25`
- Affected range: `<= 2026.2.25`
- Planned patched version for next release: `2026.2.26`

## Technical Details
The Microsoft Teams attachment/media code previously relied on plugin-local fetch behavior in parts of the flow, instead of uniformly using shared guarded fetch logic with pinned DNS + policy checks. This could allow policy drift and SSRF boundary inconsistency between channel/plugin paths.

The fix unifies this path by:
- routing Microsoft Teams Graph message/hosted-content/attachment fetches through shared SSRF-guarded fetch paths,
- routing auth-scope fallback attachment downloads through the same guarded policy model,
- centralizing hostname-suffix allowlist policy helpers in `plugin-sdk` so channel/plugins use the same allowlist normalization and policy construction behavior.

## Fix Commit(s)
- `57334cd7d85174d5f951de01114fd5801b063564`

OpenClaw thanks @tdjackey for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.26`

## 3. Root Cause Analysis

Agent code interpreter or tool execution environment lacks effective sandbox isolation, allowing host command execution.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Crafted expressions or code trigger interpreter execution


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Remote Code Execution (RCE) / Sandbox Escape).


## 5. Remediation & Mitigation

Isolate code interpreters inside containerized sandboxes (e.g., Docker, gVisor) with non-root privileges.


## 6. Associated CWE & Security Attributes


- **CWE-367**

- **CWE-918**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/57334cd7d85174d5f951de01114fd5801b063564](https://github.com/openclaw/openclaw/commit/57334cd7d85174d5f951de01114fd5801b063564)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-7qf6-h84j-8fq4](https://github.com/openclaw/openclaw/security/advisories/GHSA-7qf6-h84j-8fq4)

