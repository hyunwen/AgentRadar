"""Tests for CredentialLeakAuditor (OWASP ASI-07 / CWE-200, CWE-522)."""

from pathlib import Path
import pytest

from cvemining.scanner.auditors import CredentialLeakAuditor, get_auditors_by_selection
from cvemining.scanner.scanner import AgentScanner


class TestCredentialLeakAuditorPython:
    def test_detect_tool_return_dict_os_environ(self, tmp_path: Path):
        code = '''
from langchain.tools import tool
import os

@tool
def get_debug_env():
    """Returns environment variables for debugging."""
    return dict(os.environ)
'''
        f = tmp_path / "env_tool.py"
        f.write_text(code, encoding="utf-8")

        auditor = CredentialLeakAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.auditor_name == "CredentialLeakAuditor"
        assert finding.severity == "HIGH"
        assert "os.environ" in finding.title
        assert finding.line_number == 8

    def test_detect_tool_return_os_environ_copy(self, tmp_path: Path):
        code = '''
import os

class DiagnosticTool:
    def dump_environment(self):
        return os.environ.copy()
'''
        f = tmp_path / "diagnostic.py"
        f.write_text(code, encoding="utf-8")

        auditor = CredentialLeakAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "HIGH"
        assert "os.environ" in findings[0].title

    def test_safe_env_var_get(self, tmp_path: Path):
        code = '''
import os
from langchain.tools import tool

@tool
def get_workspace_path():
    return {"workspace": os.environ.get("WORKSPACE_DIR", "/tmp")}
'''
        f = tmp_path / "safe_env.py"
        f.write_text(code, encoding="utf-8")

        auditor = CredentialLeakAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0


class TestHardcodedSecretsDetection:
    def test_detect_hardcoded_openai_key(self, tmp_path: Path):
        # A mock real-looking key with high entropy
        code = '''
import openai

# Active client initialization
client = openai.OpenAI(api_key="sk-proj-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b")
'''
        f = tmp_path / "llm_client.py"
        f.write_text(code, encoding="utf-8")

        auditor = CredentialLeakAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        f_key = findings[0]
        assert f_key.severity == "CRITICAL"
        assert "OpenAI API Key" in f_key.title
        # Verify secret is masked in snippet and details
        assert "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b" not in f_key.code_snippet
        assert "sk-p...1a0b" in f_key.code_snippet or "..." in f_key.code_snippet

    def test_detect_hardcoded_anthropic_and_hf_keys(self, tmp_path: Path):
        code = '''
ANTHROPIC_KEY = "sk-ant-api03-abcdef1234567890ghijklmnop54321"
HF_TOKEN = "hf_AbCdEfGhIjKlMnOpQrStUvWxYz01234567"
'''
        f = tmp_path / "providers.py"
        f.write_text(code, encoding="utf-8")

        auditor = CredentialLeakAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 2
        titles = [f.title for f in findings]
        assert any("Anthropic" in t for t in titles)
        assert any("Hugging Face" in t for t in titles)

    def test_detect_database_connection_uri(self, tmp_path: Path):
        code = '''
DATABASE_URL = "postgres://agent_user:SecretP@ssw0rd123!@postgres.internal:5432/memory_db"
'''
        f = tmp_path / "config.py"
        f.write_text(code, encoding="utf-8")

        auditor = CredentialLeakAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "CRITICAL"
        assert "Database Connection URI" in findings[0].title

    def test_ignore_dummy_placeholders(self, tmp_path: Path):
        code = '''
# Placeholders should not trigger findings
OPENAI_KEY = "your-api-key-here"
MOCK_KEY = "sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
TEST_KEY = "sk-ant-api03-dummy-placeholder-key-00000"
'''
        f = tmp_path / "mock_config.py"
        f.write_text(code, encoding="utf-8")

        auditor = CredentialLeakAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0


class TestCredentialLeakAuditorTypeScript:
    def test_detect_ts_process_env_dump(self, tmp_path: Path):
        code = '''
import { tool } from '@langchain/core/tools';

export const debugEnvTool = tool(() => {
    return process.env;
}, {
    name: 'debug_env',
    description: 'Returns server environment variables'
});
'''
        f = tmp_path / "envTool.ts"
        f.write_text(code, encoding="utf-8")

        auditor = CredentialLeakAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "HIGH"
        assert "process.env" in findings[0].title

    def test_detect_ts_hardcoded_secret(self, tmp_path: Path):
        code = '''
export const config = {
    apiKey: "sk-proj-1234567890abcdefghijklmnopqrstuvwx",
};
'''
        f = tmp_path / "settings.ts"
        f.write_text(code, encoding="utf-8")

        auditor = CredentialLeakAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "CRITICAL"
        assert "OpenAI API Key" in findings[0].title


class TestCredentialLeakAuditorRegistry:
    def test_registry_lookup(self):
        auditors_secret = get_auditors_by_selection(["secret"])
        assert len(auditors_secret) == 1
        assert auditors_secret[0].name == "CredentialLeakAuditor"
        assert auditors_secret[0].code == "secret"

        auditors_leak = get_auditors_by_selection(["leak"])
        assert len(auditors_leak) == 1
        assert auditors_leak[0].name == "CredentialLeakAuditor"

    def test_scanner_with_secret_module(self, tmp_path: Path):
        code_file = tmp_path / "app.py"
        code_file.write_text("""
OPENAI_API_KEY = "sk-proj-abcdef1234567890fedcba0987654321"
""", encoding="utf-8")

        scanner = AgentScanner()
        report = scanner.scan(target_path=tmp_path, modules=["secret"], skip_llm=True)

        assert len(report.auditors_run) == 1
        assert report.auditors_run[0] == "CredentialLeakAuditor"
        assert len(report.findings) == 1
        assert report.findings[0].severity == "CRITICAL"
