---
id: GHSA-j26j-7qc4-3mrf
title: "OpenClaw: MS Teams fileConsent/invoke missing conversation binding allowed cross-conversation pending-upload consumption"
framework: "OpenClaw"
package: "openclaw"
severity: MEDIUM
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N"
category: "Remote Code Execution (RCE) / Sandbox Escape"
affected_versions: "Unknown"
fixed_versions: "2026.2.25"
published_date: "2026-03-03T21:36:49Z"
cwe: ["CWE-639", "CWE-862"]
sources: ["osv"]
---

# GHSA-j26j-7qc4-3mrf: OpenClaw: MS Teams fileConsent/invoke missing conversation binding allowed cross-conversation pending-upload consumption

> **Severity**: `MEDIUM`  | **Framework**: `OpenClaw` | **Category**: `Remote Code Execution (RCE) / Sandbox Escape`




## 1. Overview
### Summary
In `openclaw` MS Teams file-consent flow, pending uploads were authorized by `uploadId` alone. `fileConsent/invoke` did not verify the invoke conversation against the conversation that created the pending upload.

### Impact
An attacker who obtained a valid `uploadId` within TTL could trigger cross-conversation upload completion (accept path) or cancel a victim pending upload (decline path).

### Technical Details
- Pending uploads stored `conversationId`, but invoke handling consumed by `uploadId` only.
- The invoke path did not enforce conversation binding before `uploadToConsentUrl(...)` and pending-upload removal.
- Fix binds accept/decline handling to normalized conversation id match before consuming pending upload state.

### Affected Packages / Versions
- Package: `openclaw` (npm)
- Latest published npm version (as of February 26, 2026): `2026.2.24`
- Vulnerable range: `<= 2026.2.24`
- Patched in release: `2026.2.25`

### Remediation
Upgrade to `openclaw` `2026.2.25` (or later) once published.

### Fix Commit(s)
- `347f7b9550064f5f5b33c6e07f64e85b9657b6f1`

### Release Process Note
`patched_versions` is pre-set to the release (`2026.2.25`). Advisory published with npm release `2026.2.25`.

OpenClaw thanks @tdjackey for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.25`

## 3. Root Cause Analysis

Agent code interpreter or tool execution environment lacks effective sandbox isolation, allowing host command execution.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Crafted expressions or code trigger interpreter execution


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Remote Code Execution (RCE) / Sandbox Escape).


## 5. Remediation & Mitigation

Isolate code interpreters inside containerized sandboxes (e.g., Docker, gVisor) with non-root privileges.


## 6. Associated CWE & Security Attributes


- **CWE-639**

- **CWE-862**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/347f7b9550064f5f5b33c6e07f64e85b9657b6f1](https://github.com/openclaw/openclaw/commit/347f7b9550064f5f5b33c6e07f64e85b9657b6f1)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-j26j-7qc4-3mrf](https://github.com/openclaw/openclaw/security/advisories/GHSA-j26j-7qc4-3mrf)

