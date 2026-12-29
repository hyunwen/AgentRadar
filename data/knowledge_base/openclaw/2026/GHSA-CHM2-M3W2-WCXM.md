---
id: GHSA-chm2-m3w2-wcxm
title: "OpenClaw Google Chat spoofing access with allowlist authorized mutable email principal despite sender-ID mismatch"
framework: "OpenClaw"
package: "clawdbot"
severity: LOW
cvss_vector: "CVSS:4.0/AV:N/AC:H/AT:P/PR:H/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"
category: "Remote Code Execution (RCE) / Sandbox Escape"
affected_versions: "Unknown"
fixed_versions: "2026.2.14"
published_date: "2026-02-17T22:56:39Z"
cwe: ["CWE-290", "CWE-863"]
sources: ["osv"]
---

# GHSA-chm2-m3w2-wcxm: OpenClaw Google Chat spoofing access with allowlist authorized mutable email principal despite sender-ID mismatch

> **Severity**: `LOW`  | **Framework**: `OpenClaw` | **Category**: `Remote Code Execution (RCE) / Sandbox Escape`




## 1. Overview
### Summary
Google Chat allowlisting supports matching by sender email in addition to immutable sender resource name (`users/<id>`). This weakens identity binding if a deployment assumes allowlists are strictly keyed by immutable principals.

### Affected Packages / Versions
(As of 2026-02-14; based on latest published npm versions)
- `openclaw` (npm): `<= 2026.2.13`
- `clawdbot` (npm): `<= 2026.1.24-3`

### Details
Affected component:
- `extensions/googlechat/src/monitor.ts`

The `allowFrom` checks accept:
- Immutable sender id (`users/<id>`)
- Raw email (`alice@example.com`) for usability

Historically, `users/<email>` was also treated as an email allowlist entry. This is now deprecated because it looks like an immutable ID but is actually a mutable principal.

### Security Triage (2026-02-14)
Severity: **Low**

Rationale:
- Requests are authenticated as coming from Google Chat (token verification), so this is not a generic unauthenticated spoofing vector.
- A realistic exploit generally requires **Google Workspace / IdP administrative control** over identity lifecycle (e.g. reassigning an email address to a different underlying account) to obtain the same email with a different `users/<id>`.
- With that level of access, the attacker typically has broader compromise paths.

We still treat it as a valid defense-in-depth report because accepting mutable principals in authorization decisions can increase risk in chained-failure scenarios.

### Remediation / Behavior Changes
Goal: preserve usability while reducing footguns.
- Raw email allowlists remain supported.
- `users/<email>` is deprecated and treated as a **user id**, not as an email allowlist.
- Documentation recommends `users/<id>` when strict immutable binding is required.

### Fix Commit(s)
- `c8424bf29a921e25663b29f308640b3d91a49432` (PR #16243)

Thanks @vincentkoc for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `clawdbot`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.14`

## 3. Root Cause Analysis

Agent code interpreter or tool execution environment lacks effective sandbox isolation, allowing host command execution.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Crafted expressions or code trigger interpreter execution


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Remote Code Execution (RCE) / Sandbox Escape).


## 5. Remediation & Mitigation

Isolate code interpreters inside containerized sandboxes (e.g., Docker, gVisor) with non-root privileges.


## 6. Associated CWE & Security Attributes


- **CWE-290**

- **CWE-863**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/c8424bf29a921e25663b29f308640b3d91a49432](https://github.com/openclaw/openclaw/commit/c8424bf29a921e25663b29f308640b3d91a49432)

- [https://github.com/openclaw/openclaw/pull/16243](https://github.com/openclaw/openclaw/pull/16243)

- [https://github.com/openclaw/openclaw/releases/tag/v2026.2.14](https://github.com/openclaw/openclaw/releases/tag/v2026.2.14)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-chm2-m3w2-wcxm](https://github.com/openclaw/openclaw/security/advisories/GHSA-chm2-m3w2-wcxm)

