---
id: GHSA-cjv3-m589-v3rx
title: "OpenClaw has Canvas route hardening for mixed-trust deployments"
framework: "OpenClaw"
package: "openclaw"
severity: MEDIUM
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:H/SI:H/SA:N"
category: "Sensitive Data / Key Leakage"
affected_versions: "Unknown"
fixed_versions: "2026.2.21"
published_date: "2026-03-03T23:17:06Z"
cwe: ["CWE-1021", "CWE-79"]
sources: ["osv"]
---

# GHSA-cjv3-m589-v3rx: OpenClaw has Canvas route hardening for mixed-trust deployments

> **Severity**: `MEDIUM`  | **Framework**: `OpenClaw` | **Category**: `Sensitive Data / Key Leakage`




## 1. Overview
## Summary
This advisory tracks a defense-in-depth hardening for canvas routes. In mixed-trust or network-visible deployments, prior canvas auth/fallback behavior could broaden access beyond intended boundaries.

## Deployment Context
OpenClaw’s default model is trusted host + loopback-first access. Some operators intentionally expose canvas routes on LAN/tailnet. This update is aimed at those broader deployment patterns.

## What Changed
- Require explicit token or session-capability authorization for canvas routes.
- Remove shared-IP fallback paths for canvas access.
- Tighten bind/fallback behavior to fail closed.

## Impact
Risk was highest in non-loopback or mixed-trust environments. In strict single-operator trusted-host setups, practical exposure is lower.

## Affected Packages / Versions
- Package: `openclaw` (npm)
- Vulnerable: `<= 2026.2.19-2`
- Patched: `2026.2.21` (next release target)

## Fix Commit(s)
- `c45f3c5b004c8d63dc0e282e2176f8c9355d24f1`
- `08a7967936cfc0b2af6b27ec1f9272542648ad6c`

Thanks @NucleiAv for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.21`

## 3. Root Cause Analysis

Environment variables, credentials, or sensitive memory data are placed unmasked in model context or logs.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Extracting or prompting model to print credentials, API keys, or conversation history


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Sensitive Data / Key Leakage).


## 5. Remediation & Mitigation

Manage sensitive keys via secure vaults and automatically redact credentials before LLM interaction.


## 6. Associated CWE & Security Attributes


- **CWE-1021**

- **CWE-79**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/08a7967936cfc0b2af6b27ec1f9272542648ad6c](https://github.com/openclaw/openclaw/commit/08a7967936cfc0b2af6b27ec1f9272542648ad6c)

- [https://github.com/openclaw/openclaw/commit/c45f3c5b004c8d63dc0e282e2176f8c9355d24f1](https://github.com/openclaw/openclaw/commit/c45f3c5b004c8d63dc0e282e2176f8c9355d24f1)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-cjv3-m589-v3rx](https://github.com/openclaw/openclaw/security/advisories/GHSA-cjv3-m589-v3rx)

