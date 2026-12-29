---
id: GHSA-hv93-r4j3-q65f
title: "OpenClaw Hook Session Key Override Enables Targeted Cross-Session Routing"
framework: "OpenClaw"
package: "openclaw"
severity: HIGH
cvss_score: 7.1
cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N"
category: "Prompt Injection / Jailbreak"
affected_versions: ">=2.0.0-beta3"
fixed_versions: "2026.2.12"
published_date: "2026-02-17T16:43:34Z"
cwe: ["CWE-330", "CWE-639"]
sources: ["osv"]
---

# GHSA-hv93-r4j3-q65f: OpenClaw Hook Session Key Override Enables Targeted Cross-Session Routing

> **Severity**: `HIGH` (CVSS 7.1) | **Framework**: `OpenClaw` | **Category**: `Prompt Injection / Jailbreak`




## 1. Overview
## Summary
The issue is not deterministic session keys by itself. The exploitable path was accepting externally supplied `sessionKey` values on authenticated hook ingress, allowing a hook token holder to route messages into chosen sessions.

## Affected Behavior
- `POST /hooks/agent` accepted payload `sessionKey` and used it directly for session routing.
- Common session-key shapes (for example `agent:main:dm:<peerId>`) were often derivable from known metadata, making targeted routing practical when request-level override was enabled.

## Attack Preconditions
- Attacker can call hook endpoints with a valid hook token.
- Hook ingress allows request-selected `sessionKey` values.
- Target session keys can be derived or guessed.

Without those preconditions, deterministic key formats alone do not provide access.

## Impact
- Integrity: targeted message/prompt injection into chosen sessions.
- Persistence: poisoned context can affect subsequent turns when the same session key is reused.
- Confidentiality impact is secondary and depends on additional weaknesses.

## Affected Versions
- `openclaw` `>= 2.0.0-beta3` and `< 2026.2.12`

## Patched Versions
- `openclaw` `>= 2026.2.12`

## Fix
OpenClaw now uses secure defaults for hook session routing:
- `POST /hooks/agent` rejects payload `sessionKey` unless `hooks.allowRequestSessionKey=true`.
- Added `hooks.defaultSessionKey` for fixed ingress routing.
- Added `hooks.allowedSessionKeyPrefixes` to constrain explicit routing keys.
- Security audit warns on unsafe hook session-routing settings.

## Recommended Configuration
```json
{
  "hooks": {
    "enabled": true,
    "token": "${OPENCLAW_HOOKS_TOKEN}",
    "defaultSessionKey": "hook:ingress",
    "allowRequestSessionKey": false,
    "allowedSessionKeyPrefixes": ["hook:"]
  }
}
```

## Credit
Thanks @alpernae for responsible reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `>=2.0.0-beta3`
- **Fixed in Version**: `2026.2.12`

## 3. Root Cause Analysis

Model directly concatenates and executes untrusted external prompt inputs without separation.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Attacker injects prompt instructions to bypass model guardrails


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Prompt Injection / Jailbreak).


## 5. Remediation & Mitigation

Enforce strict input pre-filtering, isolate user input from system instructions, and implement security guardrails.


## 6. Associated CWE & Security Attributes


- **CWE-330**

- **CWE-639**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/113ebfd6a23c4beb8a575d48f7482593254506ec](https://github.com/openclaw/openclaw/commit/113ebfd6a23c4beb8a575d48f7482593254506ec)

- [https://github.com/openclaw/openclaw/releases/tag/v2026.2.12](https://github.com/openclaw/openclaw/releases/tag/v2026.2.12)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-hv93-r4j3-q65f](https://github.com/openclaw/openclaw/security/advisories/GHSA-hv93-r4j3-q65f)

