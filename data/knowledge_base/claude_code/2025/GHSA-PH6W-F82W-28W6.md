---
id: GHSA-ph6w-f82w-28w6
title: "Claude Code Vulnerable to Arbitrary Code Execution Due to Insufficient Startup Warning"
framework: "Claude Code"
package: "@anthropic-ai/claude-code"
severity: HIGH
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
category: "Remote Code Execution (RCE) / Sandbox Escape"
affected_versions: "Unknown"
fixed_versions: "1.0.87"
published_date: "2025-09-03T18:06:31Z"
cwe: ["CWE-94"]
sources: ["osv"]
---

# GHSA-ph6w-f82w-28w6: Claude Code Vulnerable to Arbitrary Code Execution Due to Insufficient Startup Warning

> **Severity**: `HIGH`  | **Framework**: `Claude Code` | **Category**: `Remote Code Execution (RCE) / Sandbox Escape`




## 1. Overview
When Claude Code was started in a new directory, it displayed a warning asking, "Do you trust the files in this folder?". This warning did not properly document that selecting "Yes, proceed" would allow Claude Code to execute files in the folder without additional confirmation. This may not have been clear to a user so we have updated the warning to clarify this functionality. 

Users on standard Claude Code auto-update will have received this fix automatically. Users performing manual updates are advised to update to the latest version.

Thank you to https://hackerone.com/avivdon for reporting this issue!

## 2. Affected Components & Versions
- **Affected Package / Component**: `@anthropic-ai/claude-code`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `1.0.87`

## 3. Root Cause Analysis

Execution environment, deserializer, template engine, or file handler lacks sandboxing and input validation.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Crafted payloads trigger arbitrary code execution, unsafe deserialization, or filesystem escape


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: Claude Code, Category: Remote Code Execution (RCE) / Sandbox Escape).


## 5. Remediation & Mitigation

Upgrade to the patched version, replace pickle/eval/unsafe loaders with safe alternatives, and isolate execution inside containers.


## 6. Associated CWE & Security Attributes


- **CWE-94**



## 7. References & PoCs


- [https://github.com/anthropics/claude-code](https://github.com/anthropics/claude-code)

- [https://github.com/anthropics/claude-code/security/advisories/GHSA-ph6w-f82w-28w6](https://github.com/anthropics/claude-code/security/advisories/GHSA-ph6w-f82w-28w6)

