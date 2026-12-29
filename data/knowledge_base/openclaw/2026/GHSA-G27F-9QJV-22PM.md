---
id: GHSA-g27f-9qjv-22pm
title: "OpenClaw log poisoning (indirect prompt injection) via WebSocket headers"
framework: "OpenClaw"
package: "openclaw"
severity: LOW
cvss_score: 3.1
cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"
category: "Prompt Injection / Jailbreak"
affected_versions: "Unknown"
fixed_versions: "2026.2.13"
published_date: "2026-02-17T21:31:39Z"
cwe: ["CWE-117"]
sources: ["osv"]
---

# GHSA-g27f-9qjv-22pm: OpenClaw log poisoning (indirect prompt injection) via WebSocket headers

> **Severity**: `LOW` (CVSS 3.1) | **Framework**: `OpenClaw` | **Category**: `Prompt Injection / Jailbreak`




## 1. Overview
### Summary
In `openclaw` versions prior to `2026.2.13`, OpenClaw logged certain WebSocket request headers (including `Origin` and `User-Agent`) without neutralization or length limits on the "closed before connect" path.

If an unauthenticated client can reach the gateway and send crafted header values, those values may be written into core logs. Under workflows where logs are later read or interpreted by an LLM (for example via AI-assisted debugging), this can increase the risk of indirect prompt injection (log poisoning).

### Affected Packages / Versions
- Package: `openclaw` (npm)
- Affected: `<= 2026.2.12`
- Fixed: `>= 2026.2.13`

### Details
- Component: `src/gateway/server/ws-connection.ts`
- Trigger: WebSocket connection closes before completing the connect/handshake; header values are included in the log message and structured context.

### Impact
This issue is primarily an indirect prompt injection risk and depends on downstream log consumption behavior. If you do not feed logs into an LLM or other automation, impact is limited.

### Fix
Header values written to gateway logs are now sanitized and truncated (including removal of control/format characters and length limiting).
- Fix commits: `d637a263505448bf4505b85535babbfaacedbaac`, `e84318e4bcdc948d92e57fda1eb763a65e1774f0` (PR #15592)

### Workarounds
- Upgrade to `openclaw@2026.2.13` or later.
- Treat logs as untrusted input when using AI-assisted debugging (sanitize/escape, and do not auto-execute instructions derived from logs).
- Restrict gateway network exposure; apply reverse-proxy limits on header size where applicable.

Thanks @pkerkhofs for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.13`

## 3. Root Cause Analysis

Model directly concatenates and executes untrusted external prompt inputs without separation.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Attacker injects prompt instructions to bypass model guardrails


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Prompt Injection / Jailbreak).


## 5. Remediation & Mitigation

Enforce strict input pre-filtering, isolate user input from system instructions, and implement security guardrails.


## 6. Associated CWE & Security Attributes


- **CWE-117**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/d637a263505448bf4505b85535babbfaacedbaac](https://github.com/openclaw/openclaw/commit/d637a263505448bf4505b85535babbfaacedbaac)

- [https://github.com/openclaw/openclaw/pull/15592](https://github.com/openclaw/openclaw/pull/15592)

- [https://github.com/openclaw/openclaw/releases/tag/v2026.2.13](https://github.com/openclaw/openclaw/releases/tag/v2026.2.13)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-g27f-9qjv-22pm](https://github.com/openclaw/openclaw/security/advisories/GHSA-g27f-9qjv-22pm)

