---
id: GHSA-4cqv-h74h-93j4
title: "OpenClaw has a Discord `allowFrom` slug-collision authorization bypass"
framework: "OpenClaw"
package: "openclaw"
severity: MEDIUM
cvss_score: 6.5
cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
category: "Improper Authorization / Access Control"
affected_versions: "Unknown"
fixed_versions: "2026.2.22"
published_date: "2026-03-03T21:49:41Z"
cwe: ["CWE-287"]
sources: ["osv"]
---

# GHSA-4cqv-h74h-93j4: OpenClaw has a Discord `allowFrom` slug-collision authorization bypass

> **Severity**: `MEDIUM` (CVSS 6.5) | **Framework**: `OpenClaw` | **Category**: `Improper Authorization / Access Control`




## 1. Overview
OpenClaw supports Discord allowlists using either user IDs or names/tags. Name/tag matching depends on slug normalization, so different user tags can collide to the same slug and unintentionally satisfy a name-based allowlist entry.

## Affected Packages / Versions
- Package: `openclaw` (npm)
- Affected versions: `<= 2026.2.21-2`
- Patched versions: >= 2026.2.22

## What Changed
- `openclaw security audit` now warns on Discord name/tag allowlist entries (DM allowlists, guild/channel `users`, and pairing-store entries).
- Runtime authorization now prefers resolved user IDs when a configured name/tag can be resolved, without rewriting config files on disk.
- Name-based entries remain supported for compatibility.

## Recommendations
- Prefer stable Discord user IDs for security-sensitive allowlists.
- Run `openclaw security audit` and address warnings where practical.

## Fix Commit(s)
- f97c45c5b5e0698b6667bb5f6badc0cac7dabd12
- 747bb581b3f2264495e1fec5a0727d9f2ca1b6f1

OpenClaw thanks @tdjackey for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.22`

## 3. Root Cause Analysis

Protected routes, tools, or admin operations lack strict authentication/authorization enforcement.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Bypassing authentication, approval checks, or access control boundaries


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Improper Authorization / Access Control).


## 5. Remediation & Mitigation

Require authenticated session/token verification and enforce least-privilege RBAC on every sensitive endpoint.


## 6. Associated CWE & Security Attributes


- **CWE-287**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/747bb581b3f2264495e1fec5a0727d9f2ca1b6f1](https://github.com/openclaw/openclaw/commit/747bb581b3f2264495e1fec5a0727d9f2ca1b6f1)

- [https://github.com/openclaw/openclaw/commit/f97c45c5b5e0698b6667bb5f6badc0cac7dabd12](https://github.com/openclaw/openclaw/commit/f97c45c5b5e0698b6667bb5f6badc0cac7dabd12)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-4cqv-h74h-93j4](https://github.com/openclaw/openclaw/security/advisories/GHSA-4cqv-h74h-93j4)

