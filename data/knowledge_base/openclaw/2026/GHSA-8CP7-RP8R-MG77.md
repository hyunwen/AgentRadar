---
id: GHSA-8cp7-rp8r-mg77
title: "OpenClaw has SSRF guard bypass via IPv6 transition over ISATAP"
framework: "OpenClaw"
package: "openclaw"
severity: MEDIUM
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N"
category: "SSRF / Unrestricted Network Access"
affected_versions: ">=2026.1.20"
fixed_versions: "2026.2.19"
published_date: "2026-03-04T18:55:48Z"
cwe: ["CWE-918"]
sources: ["osv"]
---

# GHSA-8cp7-rp8r-mg77: OpenClaw has SSRF guard bypass via IPv6 transition over ISATAP

> **Severity**: `MEDIUM`  | **Framework**: `OpenClaw` | **Category**: `SSRF / Unrestricted Network Access`




## 1. Overview
## Summary
OpenClaw's SSRF hostname/IP guard did not detect ISATAP embedded IPv4 addresses (`...:5efe:w.x.y.z`). A crafted URL containing an ISATAP IPv6 literal could embed a private IPv4 target (for example loopback) and bypass private-address filtering in URL-fetching paths.

## Severity Assessment
Rated **medium**: the bug weakens SSRF protections in URL fetch flows, but impact depends on reaching a URL-fetching path with attacker-controlled input and is generally constrained to internal network access attempts.

## Affected Packages / Versions
- Package: `openclaw` (npm)
- Affected: `>=2026.1.20 <=2026.2.17`
- Latest published at patch time: `2026.2.17`
- Patched release: `2026.2.19`

## Security Policy Context
Per `SECURITY.md`, OpenClaw's web/gateway surface is intended for local use by default, public internet exposure is out-of-scope, and prompt-injection reports are out-of-scope for bounty handling. This advisory tracks a core SSRF-guard bypass in fetch protections.

## Impact
This can permit SSRF-style access attempts to internal/private network targets through URL ingestion/fetch paths that rely on shared hostname/IP blocking.

## Fix
- Added RFC 5214 ISATAP embedded-IPv4 detection to the shared SSRF classifier.
- Centralized hostname/IP blocking through `isBlockedHostnameOrIp` and routed relevant validators to that shared path.
- Added regression tests for ISATAP private vs public embedded IPv4 handling.

## Fix Commit(s)
- `d51929ecb52fe65e90bf36795f4247feb29eb8aa`

OpenClaw thanks @zpbrent for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `>=2026.1.20`
- **Fixed in Version**: `2026.2.19`

## 3. Root Cause Analysis

Agent network request tools do not restrict private intranet IP ranges or cloud metadata services.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Inducing agent web fetching or retrieval tools to access internal network addresses


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: SSRF / Unrestricted Network Access).


## 5. Remediation & Mitigation

Deploy outbound network firewalls and block private IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.0.0/16).


## 6. Associated CWE & Security Attributes


- **CWE-918**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/d51929ecb52fe65e90bf36795f4247feb29eb8aa](https://github.com/openclaw/openclaw/commit/d51929ecb52fe65e90bf36795f4247feb29eb8aa)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-8cp7-rp8r-mg77](https://github.com/openclaw/openclaw/security/advisories/GHSA-8cp7-rp8r-mg77)

