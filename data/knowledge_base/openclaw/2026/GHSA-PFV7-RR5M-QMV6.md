---
id: GHSA-pfv7-rr5m-qmv6
title: "OpenClaw has auth inconsistency on local Browser Extension Relay /extension endpoint"
framework: "OpenClaw"
package: "openclaw"
severity: MEDIUM
cvss_vector: "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N"
category: "Sensitive Data / Key Leakage"
affected_versions: "Unknown"
fixed_versions: "2026.2.19"
published_date: "2026-03-03T21:42:27Z"
cwe: ["CWE-306"]
sources: ["osv"]
---

# GHSA-pfv7-rr5m-qmv6: OpenClaw has auth inconsistency on local Browser Extension Relay /extension endpoint

> **Severity**: `MEDIUM`  | **Framework**: `OpenClaw` | **Category**: `Sensitive Data / Key Leakage`




## 1. Overview
### Summary

When the optional Chrome extension relay is enabled, `/extension` accepted unauthenticated WebSocket upgrades while `/json/*` and `/cdp` required auth.

### Affected Packages / Versions

- Package: `openclaw` (npm)
- Affected: `<= 2026.2.17`
- Latest published npm version at triage time: `2026.2.17`

### Impact

This is a local-only issue on loopback (`127.0.0.1`) and only applies when the extension relay feature is in use. A local process on the same machine could connect to `/extension` without the token and interfere with extension-relay behavior.

No remote network exploit path is involved.

### Fix

- Require gateway-token auth on both `/extension` and `/cdp` relay WebSocket endpoints.
- Keep loopback/origin checks as defense-in-depth, not as authentication.
- Use one token path in setup: `gateway.auth.token` / `OPENCLAW_GATEWAY_TOKEN`.

### Fix Commit(s)

- `7e54b6c96feb1a5c30884f2b32037b8dadd0e532`

OpenClaw thanks @tdjackey for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.19`

## 3. Root Cause Analysis

Environment variables, credentials, or sensitive memory data are placed unmasked in model context or logs.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Extracting or prompting model to print credentials, API keys, or conversation history


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Sensitive Data / Key Leakage).


## 5. Remediation & Mitigation

Manage sensitive keys via secure vaults and automatically redact credentials before LLM interaction.


## 6. Associated CWE & Security Attributes


- **CWE-306**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/7e54b6c96feb1a5c30884f2b32037b8dadd0e532](https://github.com/openclaw/openclaw/commit/7e54b6c96feb1a5c30884f2b32037b8dadd0e532)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-pfv7-rr5m-qmv6](https://github.com/openclaw/openclaw/security/advisories/GHSA-pfv7-rr5m-qmv6)

