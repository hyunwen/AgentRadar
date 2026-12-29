---
id: GHSA-hfpr-jhpq-x4rm
title: "OpenClaw: `operator.write` chat.send could reach admin-only config writes"
framework: "OpenClaw"
package: "openclaw"
severity: MEDIUM
cvss_score: 4.3
cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"
category: "Other Agent Vulnerability"
affected_versions: "Unknown"
fixed_versions: "2026.3.7"
published_date: "2026-03-09T19:54:41Z"
cwe: ["CWE-863"]
sources: ["osv"]
---

# GHSA-hfpr-jhpq-x4rm: OpenClaw: `operator.write` chat.send could reach admin-only config writes

> **Severity**: `MEDIUM` (CVSS 4.3) | **Framework**: `OpenClaw` | **Category**: `Other Agent Vulnerability`




## 1. Overview
### Summary
A gateway client authenticated with `operator.write` could route `/config set` or `/config unset` through `chat.send` and reach persistent config mutation even though direct config RPC methods are admin-scoped.

### Affected Packages / Versions
- Package: `openclaw` (npm)
- Latest published vulnerable version: `2026.3.2`
- Affected range: `<= 2026.3.2`
- Patched in: `2026.3.7`

### Details
Before the fix, `chat.send` ran slash commands in an internal gateway-chat context with `CommandAuthorized: true`, and `/config` write paths only checked command authorization plus `commands.config` / `channels.<provider>.configWrites` gates. That allowed an authenticated `operator.write` gateway client to bridge into persistent config writes even though direct `config.*` RPC methods remain `operator.admin` scoped.

The fix keeps command functionality intact while restoring the intended scope boundary:
- persistent `/config set|unset` writes routed through gateway `chat.send` now require `operator.admin`
- read-only `/config show` remains available to normal write-scoped gateway clients
- normal messaging-channel `/config` behavior remains unchanged

### Impact
This is a real authorization mismatch, but exploitability requires an already authenticated gateway client with `operator.write`, `chat.send` access, and `/config` command support enabled. Maintainer severity is set to medium because the bug is a scoped control-plane privilege mismatch rather than a broad unauthenticated or generic remote compromise. The main consequence is unintended persistent config mutation.

### Fix Commit(s)
- `5f8f58ae25e2a78f31b06edcf26532d634ca554e`

### Release Process Note
npm `2026.3.7` was published on March 8, 2026. This advisory is fixed in the released package.

Thanks @tdjackey for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.3.7`

## 3. Root Cause Analysis

Potential security flaw caused by insufficient input or execution context validation.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Attacker crafts malicious input


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Other Agent Vulnerability).


## 5. Remediation & Mitigation

Upgrade to the latest patched release, enforce strict input validation, and restrict component permissions.


## 6. Associated CWE & Security Attributes


- **CWE-863**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/5f8f58ae25e2a78f31b06edcf26532d634ca554e](https://github.com/openclaw/openclaw/commit/5f8f58ae25e2a78f31b06edcf26532d634ca554e)

- [https://github.com/openclaw/openclaw/releases/tag/v2026.3.7](https://github.com/openclaw/openclaw/releases/tag/v2026.3.7)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-hfpr-jhpq-x4rm](https://github.com/openclaw/openclaw/security/advisories/GHSA-hfpr-jhpq-x4rm)

