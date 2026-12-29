---
id: GHSA-h97f-6pqj-q452
title: "OpenClaw has a IPv6 multicast SSRF classifier bypass"
framework: "OpenClaw"
package: "openclaw"
severity: MEDIUM
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:N/SA:N"
category: "SSRF / Unrestricted Network Access"
affected_versions: "Unknown"
fixed_versions: "2026.2.25"
published_date: "2026-03-03T21:48:55Z"
cwe: ["CWE-918"]
sources: ["osv"]
---

# GHSA-h97f-6pqj-q452: OpenClaw has a IPv6 multicast SSRF classifier bypass

> **Severity**: `MEDIUM`  | **Framework**: `OpenClaw` | **Category**: `SSRF / Unrestricted Network Access`




## 1. Overview
### Summary
OpenClaw's SSRF IP classifier did not treat IPv6 multicast literals (`ff00::/8`) as blocked/private-internal. This allowed literal multicast hosts to pass SSRF preflight checks.

### Impact
A bypass in address classification existed for IPv6 multicast literals. OpenClaw's network fetch/navigation paths are constrained to HTTP/HTTPS and this was triaged as low-severity defense-in-depth hardening.

### Affected Packages / Versions
- Package: `openclaw` (npm)
- Affected versions: `<= 2026.2.24`
- Patched versions: `>= 2026.2.25` 

### Technical Details
The IPv6 private/internal range set omitted `multicast`, so addresses like `ff02::1` and `ff05::1:3` were not classified as blocked by the shared SSRF classifier.

### Fix Commit(s)
- `baf656bc6fd7f83b6033e6dbc2548ec75028641f`

### Release Process Note
`patched_versions` is pre-set to the planned next npm release (`2026.2.25`). Once that release is published on npm, the advisory is published.

OpenClaw thanks @zpbrent for reporting.

## 2. Affected Components & Versions
- **Affected Package / Component**: `openclaw`
- **Affected Version Range**: `Unspecified`
- **Fixed in Version**: `2026.2.25`

## 3. Root Cause Analysis

Agent network request tools do not restrict private intranet IP ranges or cloud metadata services.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Inducing agent web fetching or retrieval tools to access internal network addresses


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: OpenClaw, Category: SSRF / Unrestricted Network Access).


## 5. Remediation & Mitigation

Deploy outbound network firewalls and block private IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.0.0/16).


## 6. Associated CWE & Security Attributes


- **CWE-918**



## 7. References & PoCs


- [https://github.com/openclaw/openclaw](https://github.com/openclaw/openclaw)

- [https://github.com/openclaw/openclaw/commit/baf656bc6fd7f83b6033e6dbc2548ec75028641f](https://github.com/openclaw/openclaw/commit/baf656bc6fd7f83b6033e6dbc2548ec75028641f)

- [https://github.com/openclaw/openclaw/security/advisories/GHSA-h97f-6pqj-q452](https://github.com/openclaw/openclaw/security/advisories/GHSA-h97f-6pqj-q452)

