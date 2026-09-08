"""Manifest parser for Python and Node.js dependency files."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

try:
    import tomllib
except ImportError:
    import tomli as tomllib  # type: ignore


@dataclass
class Dependency:
    """Represents a discovered software dependency."""

    name: str
    raw_spec: str
    version: Optional[str] = None  # Exact version if pinned
    source_file: Optional[str] = None
    line_number: Optional[int] = None

    @property
    def normalized_name(self) -> str:
        """Normalized package name (lowercase, hyphens converted to underscores)."""
        return self.name.strip().lower().replace("-", "_")


class ManifestParser:
    """Parses various dependency manifest files and runtime environments."""

    @classmethod
    def parse_requirements_txt(cls, content: str, file_path: Optional[str] = None) -> List[Dependency]:
        """Parse requirements.txt content."""
        deps: List[Dependency] = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, 1):
            raw_line = line.strip()
            # Skip empty lines, comments, and flags like -r or -i
            if not raw_line or raw_line.startswith("#") or raw_line.startswith("-"):
                continue

            # Remove inline comments
            clean_line = raw_line.split("#")[0].strip()
            if not clean_line:
                continue

            # Match package and version specifiers, e.g.:
            # langchain==0.0.130, langchain>=0.1.0,<0.2.0, requests~=2.28
            # or just 'langchain' without version
            match = re.match(r"^([a-zA-Z0-9_\-\.]+)\s*(.*)$", clean_line)
            if not match:
                continue

            pkg_name = match.group(1).strip()
            spec = match.group(2).strip()

            # Check if an exact pinned version (==) is specified
            exact_version = None
            pinned_match = re.match(r"^==\s*([a-zA-Z0-9_\-\.\+]+)", spec)
            if pinned_match:
                exact_version = pinned_match.group(1).strip()
            elif not spec:
                exact_version = None

            deps.append(
                Dependency(
                    name=pkg_name,
                    raw_spec=spec or "*",
                    version=exact_version,
                    source_file=file_path,
                    line_number=idx,
                )
            )

        return deps

    @classmethod
    def parse_pyproject_toml(cls, content: str, file_path: Optional[str] = None) -> List[Dependency]:
        """Parse pyproject.toml content for standard dependencies and Poetry dependencies."""
        deps: List[Dependency] = []
        try:
            data = tomllib.loads(content)
        except Exception:
            return deps

        # 1. PEP 621 dependencies: [project.dependencies]
        project_deps = data.get("project", {}).get("dependencies", [])
        if isinstance(project_deps, list):
            for item in project_deps:
                if not isinstance(item, str):
                    continue
                clean = item.split(";")[0].strip()  # remove environment markers
                match = re.match(r"^([a-zA-Z0-9_\-\.]+)\s*(.*)$", clean)
                if match:
                    pkg_name = match.group(1).strip()
                    spec = match.group(2).strip()
                    exact_version = None
                    pinned_match = re.match(r"^==\s*([a-zA-Z0-9_\-\.\+]+)", spec)
                    if pinned_match:
                        exact_version = pinned_match.group(1).strip()
                    deps.append(
                        Dependency(
                            name=pkg_name,
                            raw_spec=spec or "*",
                            version=exact_version,
                            source_file=file_path,
                        )
                    )

        # 2. Poetry dependencies: [tool.poetry.dependencies]
        poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        if isinstance(poetry_deps, dict):
            for pkg_name, val in poetry_deps.items():
                if pkg_name.lower() == "python":
                    continue
                exact_version = None
                spec = ""
                if isinstance(val, str):
                    spec = val.strip()
                    # e.g., "0.0.130" or "==0.0.130"
                    if re.match(r"^\d", spec):
                        exact_version = spec
                    elif spec.startswith("=="):
                        exact_version = spec[2:].strip()
                elif isinstance(val, dict):
                    spec = str(val.get("version", ""))
                    if re.match(r"^\d", spec):
                        exact_version = spec

                deps.append(
                    Dependency(
                        name=pkg_name,
                        raw_spec=spec or "*",
                        version=exact_version,
                        source_file=file_path,
                    )
                )

        return deps

    @classmethod
    def parse_package_json(cls, content: str, file_path: Optional[str] = None) -> List[Dependency]:
        """Parse Node.js package.json content."""
        deps: List[Dependency] = []
        try:
            data = json.loads(content)
        except Exception:
            return deps

        all_deps = {}
        if "dependencies" in data and isinstance(data["dependencies"], dict):
            all_deps.update(data["dependencies"])
        if "devDependencies" in data and isinstance(data["devDependencies"], dict):
            all_deps.update(data["devDependencies"])

        for pkg_name, spec_val in all_deps.items():
            spec = str(spec_val).strip()
            # Clean leading ^ or ~ to get clean baseline version
            clean_ver = re.sub(r"^[\^~>=<]+", "", spec).strip()
            exact_ver = clean_ver if re.match(r"^\d+(\.\d+)*", clean_ver) else None

            deps.append(
                Dependency(
                    name=pkg_name,
                    raw_spec=spec,
                    version=exact_ver,
                    source_file=file_path,
                )
            )

        return deps

    @classmethod
    def parse_environment(cls) -> List[Dependency]:
        """Inspect packages installed in the currently active Python runtime environment."""
        import importlib.metadata

        deps: List[Dependency] = []
        for dist in importlib.metadata.distributions():
            try:
                name = dist.metadata.get("Name") or dist.name
                version = dist.version
                if name:
                    deps.append(
                        Dependency(
                            name=name,
                            raw_spec=f"=={version}",
                            version=version,
                            source_file="<current-python-environment>",
                        )
                    )
            except Exception:
                continue
        return deps

    @classmethod
    def discover_and_parse(cls, target_path: Path) -> List[Dependency]:
        """Discover and parse manifest files in target_path or parse direct file."""
        if not target_path.exists():
            return []

        if target_path.is_file():
            name_lower = target_path.name.lower()
            content = target_path.read_text(encoding="utf-8", errors="ignore")
            if "requirements" in name_lower or name_lower.endswith(".txt"):
                return cls.parse_requirements_txt(content, str(target_path))
            elif name_lower.endswith(".toml"):
                return cls.parse_pyproject_toml(content, str(target_path))
            elif name_lower.endswith(".json"):
                return cls.parse_package_json(content, str(target_path))
            else:
                return cls.parse_requirements_txt(content, str(target_path))

        # Target is a directory: search for manifest files
        all_deps: List[Dependency] = []
        seen_packages = set()

        manifest_files: List[Path] = []
        # 1. Check root directory first
        manifest_files.extend(target_path.glob("requirements*.txt"))
        manifest_files.extend(target_path.glob("pyproject.toml"))
        manifest_files.extend(target_path.glob("package.json"))

        # 2. Discover subproject manifests (e.g. backend/, server/, agent/)
        ignored_dirs = [
            "/.venv/",
            "/venv/",
            "/env/",
            "/.git/",
            "/node_modules/",
            "/build/",
            "/dist/",
            "/__pycache__/",
        ]
        for p in target_path.rglob("*"):
            if not p.is_file():
                continue
            path_str = p.as_posix().lower()
            if any(x in path_str for x in ignored_dirs):
                continue
            name_lower = p.name.lower()
            if p not in manifest_files and (
                ("requirements" in name_lower and name_lower.endswith(".txt"))
                or name_lower in ("pyproject.toml", "package.json")
            ):
                manifest_files.append(p)

        for mf in manifest_files:
            try:
                content = mf.read_text(encoding="utf-8", errors="ignore")

                file_lower = mf.name.lower()
                if "requirements" in file_lower or file_lower.endswith(".txt"):
                    parsed = cls.parse_requirements_txt(content, str(mf))
                elif file_lower.endswith(".toml"):
                    parsed = cls.parse_pyproject_toml(content, str(mf))
                elif file_lower.endswith(".json"):
                    parsed = cls.parse_package_json(content, str(mf))
                else:
                    parsed = []

                for d in parsed:
                    key = d.normalized_name
                    if key not in seen_packages or (d.version and not any(x.name == d.name and x.version for x in all_deps)):
                        all_deps.append(d)
                        seen_packages.add(key)
            except Exception:
                continue

        return all_deps
