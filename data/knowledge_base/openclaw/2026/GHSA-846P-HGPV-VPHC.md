---
id: GHSA-846p-hgpv-vphc
title: "OpenClaw: QQ Bot structured payloads could read arbitrary local files"
framework: "OpenClaw"
package: "openclaw"
severity: MEDIUM
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
category: "Other Agent Vulnerability"
affected_versions: "Unknown"
fixed_versions: "2026.4.2"
published_date: "2026-04-07T18:15:00Z"
cwe: ["CWE-22"]
sources: ["osv"]
---

# GHSA-846p-hgpv-vphc: OpenClaw: QQ Bot structured payloads could read arbitrary local files

> **Severity**: `MEDIUM`  | **Framework**: `OpenClaw` | **Category**: `Other Agent Vulnerability`




## 1. Overview
## Summary

Before OpenClaw 2026.4.2, QQ Bot structured media payloads could read local files from attacker-chosen paths. A crafted structured payload could escape QQ Bot-owned media roots and cause arbitrary file reads on the host.

## Impact

Prompt-influenced structured payload output could exfiltrate any host file readable by the OpenClaw process through the QQ Bot media-send path. This was a real confidentiality bug on the host filesystem boundary.

## Affected Packages / Versions

- Package: `openclaw` (npm)
- Affected versions: `<= 2026.4.1`
- Patched versions: `>= 2026.4.2`
- Latest published npm version: `2026.4.1`

## Fix Commit(s)

- `2c45b06afdd6f7c621038b5419d8e661cff34a7f` — restrict QQ Bot structured payload local paths

## Release Process Note

The fix is present on `main` and is staged for OpenClaw `2026.4.2`. Publish this advisory after the `2026.4.2` npm release is live.

Thanks @feiyang666 of Tencent zhuque Lab (https://github.com/Tencent/AI-Infra-Guard) for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.4.2`

## 3. Root Cause Analysis

Potential security flaw caused by insufficient input or execution context validation.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Attacker crafts malicious input


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: Other Agent Vulnerability).


## 5. Remediation & Mitigation

Upgrade to the latest patched release, enforce strict input validation, and restrict component permissions.


## 6. Associated CWE & Security Attributes


- **CWE-22**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/2c45b06afdd6f7c621038b5419d8e661cff34a7f](https://github.com/openclaw/openclaw/commit/2c45b06afdd6f7c621038b5419d8e661cff34a7f)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-846p-hgpv-vphc](https://github.com/openclaw/openclaw/security/advisories/GHSA-846p-hgpv-vphc)

