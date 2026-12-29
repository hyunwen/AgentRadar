---
id: GHSA-69x8-hrgq-fjj8
title: "LiteLLM: Password hash exposure and pass-the-hash authentication bypass"
framework: "LiteLLM"
package: "litellm"
severity: HIGH
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
category: "Improper Authorization / Access Control"
affected_versions: "0.1.0; 0.1.1; 0.1.2; 0.1.201; 0.1.202"
fixed_versions: "1.83.0"
published_date: "2026-04-08T00:04:12Z"
cwe: ["CWE-200", "CWE-327", "CWE-916"]
sources: ["osv"]
---

# GHSA-69x8-hrgq-fjj8: LiteLLM: Password hash exposure and pass-the-hash authentication bypass

> **Severity**: `HIGH`  | **Framework**: `LiteLLM` | **Category**: `Improper Authorization / Access Control`




## 1. Overview
### Impact

Three issues combine into a full authentication bypass chain:

1. Weak hashing: User passwords are stored as unsalted SHA-256 hashes, making them vulnerable to rainbow table attacks and trivially identifying users with identical passwords.
2. Hash exposure: Multiple API endpoints (/user/info, /user/update, /spend/users) return the password hash field in responses to any authenticated user regardless of role. Plaintext passwords could also potentially be exposed in certain scenarios.
4. Pass-the-hash: The /v2/login endpoint accepts the raw SHA-256 hash as a valid password without re-hashing, allowing direct login with a stolen

An already authenticated user can retrieve another user's password hash from the API and use it to log in as that user. This enables full privilege escalation in three HTTP requests.

### Patches

Fixed in v1.83.0. Passwords are now hashed with scrypt (random 16-byte salt, n=16384, r=8, p=1). Password hashes are stripped from all API responses. Existing SHA-256 hashes are transparently migrated on next login.

## 2. Affected Components & Versions
- **Affected Package / Component**: `litellm`
- **Affected Version Range**: `0.1.0; 0.1.1; 0.1.2; 0.1.201; 0.1.202`
- **Fixed in Version**: `1.83.0`

## 3. Root Cause Analysis

Protected routes, tools, or admin operations lack strict authentication/authorization enforcement.


## 4. Attack Vector & Exploitation Scenario

- **Attack Vector**: Bypassing authentication, approval checks, or access control boundaries


- **Context Analysis**: Classified via deterministic heuristic engine (Framework: LiteLLM, Category: Improper Authorization / Access Control).


## 5. Remediation & Mitigation

Require authenticated session/token verification and enforce least-privilege RBAC on every sensitive endpoint.


## 6. Associated CWE & Security Attributes


- **CWE-200**

- **CWE-327**

- **CWE-916**



## 7. References & PoCs


- [https://github.com/BerriAI/litellm](https://github.com/BerriAI/litellm)

- [https://github.com/BerriAI/litellm/security/advisories/GHSA-69x8-hrgq-fjj8](https://github.com/BerriAI/litellm/security/advisories/GHSA-69x8-hrgq-fjj8)

