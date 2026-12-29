---
id: GHSA-6rmx-gvvg-vh6j
title: "OpenClaw's hooks count non-POST requests toward auth lockout"
framework: "OpenClaw"
package: "openclaw"
severity: MEDIUM
cvss_score: 5.3
cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"
category: "Sensitive Data / Key Leakage"
affected_versions: "Unknown"
fixed_versions: "2026.3.7"
published_date: "2026-03-09T19:52:47Z"
cwe: ["CWE-307", "CWE-799"]
sources: ["osv"]
---

# GHSA-6rmx-gvvg-vh6j: OpenClaw's hooks count non-POST requests toward auth lockout

> **Severity**: `MEDIUM` (CVSS 5.3) | **Framework**: `OpenClaw` | **Category**: `Sensitive Data / Key Leakage`




## 1. Overview
OpenClaw's hooks HTTP handler counted hook authentication failures before rejecting unsupported HTTP methods. An unauthenticated client could send repeated non-`POST` requests (for example `GET`) with an invalid token to consume the hook auth failure budget and trigger the temporary lockout window for that client key.

The fix moves the hook method gate ahead of auth-failure accounting so unsupported methods return `405 Method Not Allowed` without incrementing the hook auth limiter.

## Affected Packages / Versions

- Package: `openclaw` (npm)
- Affected versions: `<= 2026.3.2`
- Patched version: `2026.3.7`
- Latest published npm version at patch time: `2026.3.2`

## Impact

An unauthenticated network client that could reach `/hooks/*` could temporarily lock out legitimate webhook delivery when requests collapsed to the same hook auth client key, such as shared proxy or NAT topologies. Impact is limited to temporary availability loss for hook-triggered wake or automation delivery.

## Fix Commit(s)

- `44820dceadac65ac7c0ce8fc0ffba8c2bd9fae89`

## Verification

- `pnpm check` passed
- `pnpm test:fast` passed
- focused hook regression tests passed
- `pnpm exec vitest run --config vitest.gateway.config.ts` still has unrelated current-`main` failures in `src/gateway/server-channels.test.ts` and `src/gateway/server-methods/agents-mutate.test.ts`

## Release Process Note

npm `2026.3.7` was published on March 8, 2026. This advisory is fixed in the released package.

Thanks @JNX03 for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.3.7`

## 3. Root Cause Analysis

Environment variables, credentials, or sensitive memory data are placed unmasked in model context or logs.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Extracting or prompting model to print credentials, API keys, or conversation history


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Sensitive Data / Key Leakage).


## 5. Remediation & Mitigation

Manage sensitive keys via secure vaults and automatically redact credentials before LLM interaction.


## 6. Associated CWE & Security Attributes


- **CWE-307**

- **CWE-799**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/44820dceadac65ac7c0ce8fc0ffba8c2bd9fae89](https://github.com/openclaw/openclaw/commit/44820dceadac65ac7c0ce8fc0ffba8c2bd9fae89)

- [https://github.com/openclaw/openclaw/releases/tag/v2026.3.7](https://github.com/openclaw/openclaw/releases/tag/v2026.3.7)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-6rmx-gvvg-vh6j](https://github.com/openclaw/openclaw/security/advisories/GHSA-6rmx-gvvg-vh6j)

