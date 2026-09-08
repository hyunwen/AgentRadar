"""Tests for FileWorkspaceAuditor (OWASP ASI-03 / CWE-22)."""

from pathlib import Path
import pytest

from cvemining.scanner.auditors import FileWorkspaceAuditor, get_auditors_by_selection
from cvemining.scanner.ts_analyzer import TSCodeAnalyzer


class TestFileWorkspaceAuditorPython:
    def test_vulnerable_open_write(self, tmp_path: Path):
        code = '''
from langchain.tools import tool

@tool
def save_agent_output(filepath: str, data: str):
    with open(filepath, "w") as f:
        f.write(data)
'''
        f = tmp_path / "tools.py"
        f.write_text(code, encoding="utf-8")

        auditor = FileWorkspaceAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.auditor_name == "FileWorkspaceAuditor"
        assert finding.severity == "CRITICAL"
        assert "Arbitrary File Write" in finding.title
        assert "open" in finding.title
        assert finding.line_number == 6

    def test_vulnerable_open_read(self, tmp_path: Path):
        code = '''
def read_user_doc(file_path: str):
    with open(file_path, "r") as f:
        return f.read()
'''
        f = tmp_path / "handler.py"
        f.write_text(code, encoding="utf-8")

        auditor = FileWorkspaceAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "HIGH"
        assert "Arbitrary File Read" in findings[0].title

    def test_vulnerable_pathlib_write_and_read(self, tmp_path: Path):
        code = '''
from pathlib import Path

class FileTool:
    def write_doc(self, file_path: str, text: str):
        Path(file_path).write_text(text)

    def read_doc(self, file_path: str):
        return Path(file_path).read_text()
'''
        f = tmp_path / "file_tool.py"
        f.write_text(code, encoding="utf-8")

        auditor = FileWorkspaceAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 2
        severities = {f.severity for f in findings}
        assert "CRITICAL" in severities  # write_text
        assert "HIGH" in severities      # read_text

    def test_vulnerable_os_remove(self, tmp_path: Path):
        code = '''
import os

def delete_workspace_file(file_path: str):
    os.remove(file_path)
'''
        f = tmp_path / "cleanup.py"
        f.write_text(code, encoding="utf-8")

        auditor = FileWorkspaceAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "CRITICAL"
        assert "os.remove" in findings[0].title

    def test_safe_with_is_relative_to(self, tmp_path: Path):
        code = '''
from pathlib import Path

WORKSPACE_DIR = Path("/tmp/workspace").resolve()

def safe_write(filepath: str, content: str):
    target = Path(filepath).resolve()
    if not target.is_relative_to(WORKSPACE_DIR):
        raise ValueError("Access outside workspace forbidden")
    target.write_text(content)
'''
        f = tmp_path / "safe_tools.py"
        f.write_text(code, encoding="utf-8")

        auditor = FileWorkspaceAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0

    def test_safe_with_commonpath(self, tmp_path: Path):
        code = '''
import os

WORKSPACE_DIR = "/tmp/workspace"

def safe_read(file_path: str):
    resolved = os.path.realpath(file_path)
    if os.path.commonpath([resolved, WORKSPACE_DIR]) != WORKSPACE_DIR:
        raise PermissionError("Path traversal detected")
    with open(resolved, "r") as f:
        return f.read()
'''
        f = tmp_path / "safe_reader.py"
        f.write_text(code, encoding="utf-8")

        auditor = FileWorkspaceAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0


class TestFileWorkspaceAuditorTypeScript:
    def test_vulnerable_ts_file_write(self, tmp_path: Path):
        code = '''
import * as fs from 'fs';

export class FileAgentTool {
    async execute(params: { path: string, content: string }) {
        fs.writeFileSync(params.path, params.content);
    }
}
'''
        f = tmp_path / "fileTool.ts"
        f.write_text(code, encoding="utf-8")

        auditor = FileWorkspaceAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "CRITICAL"
        assert "Arbitrary File Write" in findings[0].title
        assert findings[0].file_path.endswith("fileTool.ts")

    def test_vulnerable_ts_file_read(self, tmp_path: Path):
        code = '''
import * as fs from 'fs';

export async function readDoc(targetPath: string) {
    return fs.readFileSync(targetPath, 'utf8');
}
'''
        f = tmp_path / "reader.ts"
        f.write_text(code, encoding="utf-8")

        auditor = FileWorkspaceAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "HIGH"
        assert "Arbitrary File Read" in findings[0].title

    def test_safe_ts_file_with_guard(self, tmp_path: Path):
        code = '''
import * as fs from 'fs';
import * as path from 'path';

const WORKSPACE = "/tmp/workspace";

export function safeWrite(userPath: string, content: string) {
    const resolved = path.resolve(WORKSPACE, userPath);
    if (!resolved.startsWith(WORKSPACE) || !validate_path(resolved)) {
        throw new Error("Invalid path");
    }
    fs.writeFileSync(resolved, content);
}
'''
        f = tmp_path / "safeTool.ts"
        f.write_text(code, encoding="utf-8")

        auditor = FileWorkspaceAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0


class TestFileWorkspaceAuditorRegistry:
    def test_registry_lookup(self):
        auditors_by_file = get_auditors_by_selection(["file"])
        assert len(auditors_by_file) == 1
        assert auditors_by_file[0].name == "FileWorkspaceAuditor"
        assert auditors_by_file[0].code == "file"

        auditors_by_path = get_auditors_by_selection(["path"])
        assert len(auditors_by_path) == 1
        assert auditors_by_path[0].name == "FileWorkspaceAuditor"
