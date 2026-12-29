---
id: GHSA-qj22-xqjr-v83v
title: "OpenClaw's Telegram message_reaction authorization bypass allows unauthorized system-event injection"
framework: "OpenClaw"
package: "openclaw"
severity: HIGH
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N"
category: "Improper Authorization / Access Control"
affected_versions: "Unknown"
fixed_versions: "2026.2.25"
published_date: "2026-03-03T18:09:08Z"
cwe: ["CWE-863"]
sources: ["osv"]
---

# GHSA-qj22-xqjr-v83v: OpenClaw's Telegram message_reaction authorization bypass allows unauthorized system-event injection

> **Severity**: `HIGH`  | **Framework**: `OpenClaw` | **Category**: `Improper Authorization / Access Control`




## 1. Overview
A missing sender-authorization check in Telegram `message_reaction` handling allowed unauthorized users to trigger reaction-derived system events.

## Affected Packages / Versions

- Package: `openclaw` (npm)
- Introduced: `2026.2.17`
- Affected: `>= 2026.2.17` and `<= 2026.2.24`
- Latest published at patch time: `2026.2.24`
- Patched in release: `2026.2.25`

## Impact

When reaction notifications are enabled, unauthorized Telegram senders could inject reaction system events despite configured DM/group authorization controls (`dmPolicy`, `allowFrom`, `groupPolicy`, `groupAllowFrom`).

## Fix Commit(s)

- `e56b0cf1a04f992ac6ebc775899f48ea31687640`

## Release Process Note

`patched_versions` is pre-set to the release (`2026.2.25`) so once npm release `2026.2.25` is published, this advisory can be published without further edits.

OpenClaw thanks @tdjackey for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.25`

## 3. Root Cause Analysis

Protected routes, tools, or admin operations lack strict authentication/authorization enforcement.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Bypassing authentication, approval checks, or access control boundaries


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Improper Authorization / Access Control).


## 5. Remediation & Mitigation

Require authenticated session/token verification and enforce least-privilege RBAC on every sensitive endpoint.


## 6. Associated CWE & Security Attributes


- **CWE-863**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/e56b0cf1a04f992ac6ebc775899f48ea31687640](https://github.com/openclaw/openclaw/commit/e56b0cf1a04f992ac6ebc775899f48ea31687640)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-qj22-xqjr-v83v](https://github.com/openclaw/openclaw/security/advisories/GHSA-qj22-xqjr-v83v)

