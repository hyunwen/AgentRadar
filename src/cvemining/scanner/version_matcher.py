"""Version specification matcher for CVE vulnerability analysis."""

from __future__ import annotations

import re
from typing import Optional, Tuple
from packaging.version import Version, InvalidVersion
from packaging.specifiers import SpecifierSet, InvalidSpecifier


class VersionMatcher:
    """Matches package versions against CVE affected version intervals."""

    @classmethod
    def clean_version(cls, ver_str: Optional[str]) -> Optional[str]:
        """Normalize version string by removing leading 'v' and trailing metadata."""
        if not ver_str:
            return None
        v = ver_str.strip()
        if v.startswith("v") or v.startswith("V"):
            v = v[1:].strip()
        # Remove trailing git commit hashes or build info if present
        v = re.sub(r"\+.*$", "", v)
        return v

    @classmethod
    def normalize_specifiers(
        cls, affected_versions: Optional[str], fixed_versions: Optional[str]
    ) -> Optional[str]:
        """Convert affected_versions or fixed_versions into a normalized SpecifierSet string."""
        spec_parts = []

        if affected_versions and affected_versions.lower() not in ("unknown", "unspecified", "none", ""):
            # Handle common formats: "< 0.0.132", "<= 1.0.0", ">= 0.1.0, < 0.2.5", "< 0.1.0 ; < 0.2.0"
            raw = affected_versions.replace(";", ",")
            # Extract comparison patterns
            matches = re.findall(r"(<=|>=|<|>|==|!=)\s*([vV]?\d[\w\.\-\+]*)", raw)
            if matches:
                for op, val in matches:
                    clean_val = cls.clean_version(val)
                    if clean_val:
                        spec_parts.append(f"{op}{clean_val}")
            else:
                # E.g. "all versions before 0.0.132"
                before_match = re.search(r"before\s+([vV]?\d[\w\.\-\+]*)", raw, re.IGNORECASE)
                if before_match:
                    clean_val = cls.clean_version(before_match.group(1))
                    if clean_val:
                        spec_parts.append(f"<{clean_val}")

        # If no affected specs found, but fixed_versions exists, assume < fixed_version
        if not spec_parts and fixed_versions and fixed_versions.lower() not in ("none", "unknown", "unpatched", ""):
            clean_fixed = cls.clean_version(fixed_versions)
            if clean_fixed:
                spec_parts.append(f"<{clean_fixed}")

        return ",".join(spec_parts) if spec_parts else None

    @classmethod
    def is_affected(
        cls,
        installed_version: Optional[str],
        affected_versions: Optional[str],
        fixed_versions: Optional[str],
    ) -> Tuple[bool, str]:
        """
        Determine whether installed_version falls within affected_versions.
        Returns: (is_affected: bool, reason: str)
        """
        clean_installed = cls.clean_version(installed_version)
        if not clean_installed:
            return False, "Installed version is not pinned or cannot be determined"

        try:
            target_v = Version(clean_installed)
        except InvalidVersion:
            return False, f"Invalid installed version syntax: '{installed_version}'"

        spec_str = cls.normalize_specifiers(affected_versions, fixed_versions)
        if not spec_str:
            # If no version bounds are known, but fixed is explicitly unpatched/none
            if fixed_versions and "none" in fixed_versions.lower():
                return True, "All versions are currently unpatched"
            return False, "No valid affected version bounds specified in advisory"

        try:
            spec = SpecifierSet(spec_str)
            if target_v in spec:
                return True, f"Installed {clean_installed} satisfies affected range ({spec_str})"
            else:
                return False, f"Installed {clean_installed} is outside affected range ({spec_str})"
        except InvalidSpecifier:
            # Fallback simple regex parsing for single bounds like "< 0.0.132"
            lt_match = re.search(r"<\s*([vV]?\d[\w\.\-\+]*)", spec_str)
            if lt_match:
                try:
                    bound_v = Version(cls.clean_version(lt_match.group(1)))
                    if target_v < bound_v:
                        return True, f"Installed {clean_installed} < {bound_v}"
                    else:
                        return False, f"Installed {clean_installed} >= {bound_v}"
                except Exception:
                    pass
            return False, f"Could not parse version specifier: {spec_str}"
