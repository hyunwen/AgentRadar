"""Tests for AgentAuthAuditor (OWASP ASI-08 / CWE-862, CWE-863)."""

from pathlib import Path
import pytest

from cvemining.scanner.auditors import AgentAuthAuditor, get_auditors_by_selection
from cvemining.scanner.scanner import AgentScanner


class TestAgentAuthAuditorFastAPI:
    def test_detect_unauthenticated_post_endpoint(self, tmp_path: Path):
        code = '''
from fastapi import FastAPI

app = FastAPI()

@app.post("/api/v1/chatflows")
def run_chatflow(payload: dict):
    return {"status": "running"}
'''
        f = tmp_path / "chatflow_api.py"
        f.write_text(code, encoding="utf-8")

        auditor = AgentAuthAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.auditor_name == "AgentAuthAuditor"
        assert finding.severity == "CRITICAL"
        assert "Unauthenticated Sensitive Agent Endpoint" in finding.title
        assert "/api/v1/chatflows" in finding.title
        assert finding.line_number == 6

    def test_detect_unauthenticated_get_endpoint(self, tmp_path: Path):
        code = '''
from fastapi import APIRouter

router = APIRouter()

@router.get("/agent/workflows")
def list_workflows():
    return []
'''
        f = tmp_path / "routes.py"
        f.write_text(code, encoding="utf-8")

        auditor = AgentAuthAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "HIGH"
        assert "/agent/workflows" in findings[0].title

    def test_safe_fastapi_with_depends_param(self, tmp_path: Path):
        code = '''
from fastapi import FastAPI, Depends

app = FastAPI()

def get_current_user():
    return "admin"

@app.post("/api/v1/chatflows")
def run_chatflow(payload: dict, user: str = Depends(get_current_user)):
    return {"status": "ok"}
'''
        f = tmp_path / "safe_api.py"
        f.write_text(code, encoding="utf-8")

        auditor = AgentAuthAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0

    def test_safe_fastapi_with_decorator_dependencies(self, tmp_path: Path):
        code = '''
from fastapi import APIRouter, Depends

router = APIRouter()

def verify_token():
    pass

@router.post("/tools/custom", dependencies=[Depends(verify_token)])
def register_tool():
    return {"status": "created"}
'''
        f = tmp_path / "tool_api.py"
        f.write_text(code, encoding="utf-8")

        auditor = AgentAuthAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0

    def test_safe_public_endpoints(self, tmp_path: Path):
        code = '''
from fastapi import FastAPI

app = FastAPI()

@app.get("/health")
def health_check():
    return {"status": "healthy"}

@app.post("/login")
def login():
    return {"token": "123"}
'''
        f = tmp_path / "public_routes.py"
        f.write_text(code, encoding="utf-8")

        auditor = AgentAuthAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0


class TestAgentAuthAuditorFlask:
    def test_detect_unauthenticated_flask_view(self, tmp_path: Path):
        code = '''
from flask import Flask

app = Flask(__name__)

@app.route("/agent/execute", methods=["POST"])
def execute_agent():
    return "ok"
'''
        f = tmp_path / "flask_app.py"
        f.write_text(code, encoding="utf-8")

        auditor = AgentAuthAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "CRITICAL"
        assert "/agent/execute" in findings[0].title

    def test_safe_flask_view_with_login_required(self, tmp_path: Path):
        code = '''
from flask import Flask
from flask_login import login_required

app = Flask(__name__)

@app.route("/agent/execute", methods=["POST"])
@login_required
def execute_agent():
    return "ok"
'''
        f = tmp_path / "safe_flask.py"
        f.write_text(code, encoding="utf-8")

        auditor = AgentAuthAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0


class TestAgentAuthAuditorTypeScript:
    def test_detect_ts_unauthenticated_express_route(self, tmp_path: Path):
        code = '''
import { Router } from 'express';

const router = Router();

router.post('/api/v1/chatflows', (req, res) => {
    res.json({ status: 'running' });
});

export default router;
'''
        f = tmp_path / "chatflowRoute.ts"
        f.write_text(code, encoding="utf-8")

        auditor = AgentAuthAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "CRITICAL"
        assert "/api/v1/chatflows" in findings[0].title

    def test_safe_ts_express_route_with_middleware(self, tmp_path: Path):
        code = '''
import { Router } from 'express';
import { verifyToken } from '../middleware/auth';

const router = Router();

router.post('/api/v1/chatflows', verifyToken, (req, res) => {
    res.json({ status: 'running' });
});

export default router;
'''
        f = tmp_path / "safeChatflowRoute.ts"
        f.write_text(code, encoding="utf-8")

        auditor = AgentAuthAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0


class TestAgentAuthAuditorRegistry:
    def test_registry_lookup(self):
        auditors_auth = get_auditors_by_selection(["auth"])
        assert len(auditors_auth) == 1
        assert auditors_auth[0].name == "AgentAuthAuditor"
        assert auditors_auth[0].code == "auth"

        auditors_rbac = get_auditors_by_selection(["rbac"])
        assert len(auditors_rbac) == 1
        assert auditors_rbac[0].name == "AgentAuthAuditor"

    def test_scanner_with_auth_module(self, tmp_path: Path):
        code_file = tmp_path / "app.py"
        code_file.write_text("""
from fastapi import FastAPI
app = FastAPI()

@app.post("/prompt/run")
def run():
    return {}
""", encoding="utf-8")

        scanner = AgentScanner()
        report = scanner.scan(target_path=tmp_path, modules=["auth"], skip_llm=True)

        assert len(report.auditors_run) == 1
        assert report.auditors_run[0] == "AgentAuthAuditor"
        assert len(report.findings) == 1
        assert report.findings[0].severity == "CRITICAL"
