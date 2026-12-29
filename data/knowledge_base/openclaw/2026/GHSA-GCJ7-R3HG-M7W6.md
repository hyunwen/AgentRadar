---
id: GHSA-gcj7-r3hg-m7w6
title: "OpenClaw's voice-call Twilio replay dedupe now bound to authenticated webhook identity"
framework: "OpenClaw"
package: "openclaw"
severity: LOW
cvss_score: 3.7
cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L"
category: "Sensitive Data / Key Leakage"
affected_versions: "Unknown"
fixed_versions: "2026.2.26"
published_date: "2026-03-03T22:25:37Z"
cwe: ["CWE-294", "CWE-345"]
sources: ["osv"]
---

# GHSA-gcj7-r3hg-m7w6: OpenClaw's voice-call Twilio replay dedupe now bound to authenticated webhook identity

> **Severity**: `LOW` (CVSS 3.7) | **Framework**: `OpenClaw` | **Category**: `Sensitive Data / Key Leakage`




## 1. Overview
### Summary
The voice-call Twilio webhook path accepted replay/dedupe identity from unsigned request metadata (`i-twilio-idempotency-token`), enabling replayed signed requests to bypass replay detection and manager dedupe by mutating only that header.

### Affected Packages / Versions
- Package: `openclaw` (npm)
- Affected versions: `<= 2026.2.25` (latest published npm version at triage time)
- Fixed on `main`: commit `1aadf26f9acc399affabd859937a09468a9c5cb4`
- Planned patched npm version: `2026.2.26`

### Impact
Deployments using the optional `voice-call` Twilio webhook path could accept replayed webhook events as fresh events when an attacker had one valid signed request and changed only the unsigned idempotency header.

### Technical Details
The fix removes unsigned-header trust from Twilio replay/dedupe identity and binds replay/manager dedupe to authenticated request material. It also threads a verified request identity through provider parsing so dedupe uses verification-derived identity rather than mutable headers.

### Fix Commit(s)
- `1aadf26f9acc399affabd859937a09468a9c5cb4`

### Release Process Note
`patched_versions` is pre-set to the planned next release (`2026.2.26`). After the npm release is published, this advisory can be published without additional version-field edits.

OpenClaw thanks @tdjackey for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.26`

## 3. Root Cause Analysis

Environment variables, credentials, or sensitive memory data are placed unmasked in model context or logs.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Extracting or prompting model to print credentials, API keys, or conversation history


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Sensitive Data / Key Leakage).


## 5. Remediation & Mitigation

Manage sensitive keys via secure vaults and automatically redact credentials before LLM interaction.


## 6. Associated CWE & Security Attributes


- **CWE-294**

- **CWE-345**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/1aadf26f9acc399affabd859937a09468a9c5cb4](https://github.com/openclaw/openclaw/commit/1aadf26f9acc399affabd859937a09468a9c5cb4)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-gcj7-r3hg-m7w6](https://github.com/openclaw/openclaw/security/advisories/GHSA-gcj7-r3hg-m7w6)

