"""Git diff parser and incremental PR finding filter for AgentRadar."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Dict, List, Set

from .auditors.base import AuditFinding

HUNK_HEADER_REGEX = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@")


def parse_unified_diff(diff_text: str) -> Dict[str, Set[int]]:
    """
    Parse unified diff text (-U0 recommended) into {posix_rel_path: {added_or_modified_line_numbers}}.
    Deleted files (/dev/null) are skipped.
    """
    changed: Dict[str, Set[int]] = {}
    current_file: str | None = None

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = None
                continue
            if target.startswith("b/"):
                target = target[2:]
            current_file = target.replace("\\", "/")
            changed.setdefault(current_file, set())
            continue

        if current_file and raw_line.startswith("@@ "):
            m = HUNK_HEADER_REGEX.match(raw_line)
            if not m:
                continue
            start = int(m.group("start"))
            count = int(m.group("count")) if m.group("count") is not None else 1
            if count <= 0:
                continue
            for line_no in range(start, start + count):
                changed[current_file].add(line_no)

    return changed


def get_changed_lines(target_path: Path, base_ref: str) -> Dict[str, Set[int]]:
    """
    Collect added/modified line numbers relative to the git repository root.
    Supports:
    - 'staged': compares staged index against HEAD (git diff --cached)
    - 'origin/main...HEAD' or 'HEAD~1' or 'HEAD': standard git diff refs
    """
    repo_dir = target_path if target_path.is_dir() else target_path.parent
    try:
        top_level = subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", "--show-toplevel"],
            text=True,
            encoding="utf-8",
            stderr=subprocess.PIPE,
        ).strip()
    except Exception as exc:
        raise RuntimeError(f"Directory '{repo_dir}' is not inside a git repository: {exc}") from exc

    repo_root = Path(top_level).resolve()
    cmd = ["git", "-C", str(repo_root), "diff", "-U0", "--no-color", "--diff-filter=ACMR"]
    if base_ref.strip().lower() == "staged":
        cmd.append("--cached")
    else:
        cmd.append(base_ref.strip())

    try:
        diff_output = subprocess.check_output(
            cmd,
            text=True,
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or "").strip()
        raise RuntimeError(f"git diff failed for ref '{base_ref}': {err}") from exc

    rel_map = parse_unified_diff(diff_output)

    # Map keys to normalized absolute POSIX paths for exact matching across nested target_path
    abs_map: Dict[str, Set[int]] = {}
    for rel_path, lines in rel_map.items():
        abs_key = (repo_root / rel_path).resolve().as_posix().lower()
        abs_map[abs_key] = lines
    return abs_map


def filter_findings_by_diff(
    findings: List[AuditFinding],
    changed_abs_map: Dict[str, Set[int]],
) -> List[AuditFinding]:
    """
    Keep only findings whose file appears in the diff AND whose line number was added/modified.
    File-level findings (line_number <= 0, e.g. manifest dependency / parity findings) are kept
    whenever that file was touched in the diff.
    """
    if not changed_abs_map:
        return []

    kept: List[AuditFinding] = []
    for f in findings:
        if not f.file_path or f.file_path == "manifest":
            continue
        try:
            key = Path(f.file_path).resolve().as_posix().lower()
        except Exception:
            key = f.file_path.replace("\\", "/").lower()
        if key not in changed_abs_map:
            continue
        touched_lines = changed_abs_map[key]
        if f.line_number <= 0 or f.line_number in touched_lines:
            kept.append(f)
    return kept
