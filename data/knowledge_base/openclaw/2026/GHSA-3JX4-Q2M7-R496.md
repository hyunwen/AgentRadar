---
id: GHSA-3jx4-q2m7-r496
title: "OpenClaw: Hardlink alias checks could bypass workspace-only file boundaries in specific configurations"
framework: "OpenClaw"
package: "openclaw"
severity: HIGH
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
category: "Other Agent Vulnerability"
affected_versions: "Unknown"
fixed_versions: "2026.2.25"
published_date: "2026-03-04T19:21:04Z"
cwe: ["CWE-59", "CWE-668"]
sources: ["osv"]
---

# GHSA-3jx4-q2m7-r496: OpenClaw: Hardlink alias checks could bypass workspace-only file boundaries in specific configurations

> **Severity**: `HIGH`  | **Framework**: `OpenClaw` | **Category**: `Other Agent Vulnerability`




## 1. Overview
### Summary
In certain workspace-restricted configurations, OpenClaw could follow hardlink aliases inside the workspace that reference files outside the workspace boundary.

By default, `tools.fs.workspaceOnly` is off. This primarily affects deployments that intentionally enable workspace-only filesystem restrictions (and workspace-only `apply_patch` checks).

### Impact
- Confidentiality: out-of-workspace files could be read through in-workspace hardlink aliases.
- Integrity: out-of-workspace files could be modified through in-workspace hardlink aliases.

### Affected Packages / Versions
- Package: `openclaw` (npm)
- Latest published version at triage time: `2026.2.24`
- Affected range: `<= 2026.2.24`
- Planned patched version: `2026.2.25`

### Fix Commit(s)
- `04d91d0319b82fd4de91ed05e9fc5219ff2ab64e` (main)

### Remediation
OpenClaw now rejects hardlinked final-file aliases during workspace boundary validation for:
- workspace-only path checks (`read` / `write` / `edit`)
- workspace-only `apply_patch` read/write paths
- sandbox mount-root path-safety checks

Regression tests were added for `apply_patch`, workspace fs tools, and sandbox fs bridge hardlink alias escapes.

OpenClaw thanks @tdjackey for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.25`

## 3. Root Cause Analysis

Potential security flaw caused by insufficient input or execution context validation.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Attacker crafts malicious input


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Other Agent Vulnerability).


## 5. Remediation & Mitigation

Upgrade to the latest patched release, enforce strict input validation, and restrict component permissions.


## 6. Associated CWE & Security Attributes


- **CWE-59**

- **CWE-668**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/04d91d0319b82fd4de91ed05e9fc5219ff2ab64e](https://github.com/openclaw/openclaw/commit/04d91d0319b82fd4de91ed05e9fc5219ff2ab64e)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-3jx4-q2m7-r496](https://github.com/openclaw/openclaw/security/advisories/GHSA-3jx4-q2m7-r496)

