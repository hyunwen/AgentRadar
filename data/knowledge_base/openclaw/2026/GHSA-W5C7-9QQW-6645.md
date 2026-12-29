---
id: GHSA-w5c7-9qqw-6645
title: "OpenClaw inter-session prompts could be treated as direct user instructions"
framework: "OpenClaw"
package: "openclaw"
severity: HIGH
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N"
category: "Remote Code Execution (RCE) / Sandbox Escape"
affected_versions: "Unknown"
fixed_versions: "2026.2.13"
published_date: "2026-02-18T00:56:51Z"
cwe: ["CWE-345"]
sources: ["osv"]
---

# GHSA-w5c7-9qqw-6645: OpenClaw inter-session prompts could be treated as direct user instructions

> **Severity**: `HIGH`  | **Framework**: `OpenClaw` | **Category**: `Remote Code Execution (RCE) / Sandbox Escape`




## 1. Overview
## Summary

Inter-session messages sent via `sessions_send` could be interpreted as direct end-user instructions because they were persisted as `role: "user"` without provenance metadata.

## Affected Packages / Versions

- Package: `openclaw` (npm)
- Affected versions: `<= 2026.2.12` (i.e. `< 2026.2.13`)
- Fixed in: `2026.2.13` (patched versions `>= 2026.2.13`)

## Impact

A delegated or internal session could inject instructions into another session that appeared equivalent to externally-originated user input.

This is an instruction-provenance confusion issue (confused-deputy style), which can lead to unintended privileged behavior in workflows that trust `role: "user"` as a sole authority signal.

## Technical details

Before the fix, routed inter-session prompts were stored as regular user turns without a verifiable source marker.

As a result, downstream workers and transcript readers could not distinguish:
- External user input
- Internal inter-session routed input

## Fix

OpenClaw now carries explicit input provenance end-to-end for routed prompts.

Key changes:
- Added structured provenance model (`inputProvenance`) with `kind` values including `inter_session`.
- `sessions_send` and agent-to-agent steps now set inter-session provenance when invoking target runs.
- Provenance is persisted on user messages as `message.provenance.kind = "inter_session"` (role remains `user` for provider compatibility).
- Transcript readers and memory helpers were updated to respect provenance and avoid treating inter-session prompts as external user-originated input.
- Runtime context rebuilding now annotates inter-session turns with an explicit in-memory marker (`[Inter-session message]`) for clearer model-side disambiguation.
- Regression tests were added for transcript parsing, session tools flow, runner sanitization, and memory hook behavior.

## Fix Commit(s)

- `85409e401b6586f83954cb53552395d7aab04797`

## Workarounds

If immediate upgrade is not possible:
- Disable or restrict `sessions_send` in affected environments.
- Do not use role alone as an authority boundary; require provenance-aware checks in orchestration logic.

## Credit

Reported by @anbecker.

Thanks @anbecker for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.13`

## 3. Root Cause Analysis

Agent code interpreter or tool execution environment lacks effective sandbox isolation, allowing host command execution.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Crafted expressions or code trigger interpreter execution


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Remote Code Execution (RCE) / Sandbox Escape).


## 5. Remediation & Mitigation

Isolate code interpreters inside containerized sandboxes (e.g., Docker, gVisor) with non-root privileges.


## 6. Associated CWE & Security Attributes


- **CWE-345**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/85409e401b6586f83954cb53552395d7aab04797](https://github.com/openclaw/openclaw/commit/85409e401b6586f83954cb53552395d7aab04797)

- [https://github.com/openclaw/openclaw/releases/tag/v2026.2.12](https://github.com/openclaw/openclaw/releases/tag/v2026.2.12)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-w5c7-9qqw-6645](https://github.com/openclaw/openclaw/security/advisories/GHSA-w5c7-9qqw-6645)

