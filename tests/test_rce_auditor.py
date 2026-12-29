"""Tests for RCEAuditor (torch.load, unsafe deserialization, ZMQ IPC, SSTI, dynamic loading)."""

from __future__ import annotations

from pathlib import Path

from cvemining.scanner.auditors import RCEAuditor, get_all_auditors, get_auditors_by_selection
from cvemining.scanner.scanner import AgentScanner


class TestRCEAuditorDeserialization:
    def test_torch_load_weights_only_false_critical(self, tmp_path: Path):
        f = tmp_path / "loader.py"
        f.write_text("import torch\ndef load_model(p):\n    return torch.load(p, weights_only=False)\n", encoding="utf-8")
        findings = RCEAuditor().audit(target_path=tmp_path)
        assert len(findings) == 1
        assert findings[0].severity == "CRITICAL"
        assert "torch.load" in findings[0].title

    def test_torch_load_missing_weights_only_high(self, tmp_path: Path):
        f = tmp_path / "ckpt.py"
        f.write_text("import torch\ndef load(p):\n    return torch.load(p)\n", encoding="utf-8")
        findings = RCEAuditor().audit(target_path=tmp_path)
        assert len(findings) == 1
        assert findings[0].severity == "HIGH"

    def test_torch_load_weights_only_true_safe(self, tmp_path: Path):
        f = tmp_path / "safe_ckpt.py"
        f.write_text("import torch\ndef load(p):\n    return torch.load(p, weights_only=True)\n", encoding="utf-8")
        assert RCEAuditor().audit(target_path=tmp_path) == []

    def test_pickle_and_numpy_and_yaml_unsafe(self, tmp_path: Path):
        f = tmp_path / "deser.py"
        f.write_text(
            """
import pickle, numpy as np, yaml
def bad(raw, path):
    a = pickle.loads(raw)
    b = np.load(path, allow_pickle=True)
    c = yaml.load(raw, Loader=yaml.FullLoader)
    return a, b, c
""",
            encoding="utf-8",
        )
        findings = RCEAuditor().audit(target_path=tmp_path)
        titles = " ".join(x.title for x in findings)
        assert "pickle.loads" in titles
        assert "numpy.load" in titles
        assert "yaml.load" in titles

    def test_yaml_safe_loader_is_clean(self, tmp_path: Path):
        f = tmp_path / "safe_yaml.py"
        f.write_text(
            "import yaml\ndef ok(raw):\n    return yaml.load(raw, Loader=yaml.SafeLoader)\n",
            encoding="utf-8",
        )
        assert RCEAuditor().audit(target_path=tmp_path) == []


class TestRCEAuditorZMQAndSSTI:
    def test_zmq_wildcard_bind_and_recv_pyobj(self, tmp_path: Path):
        f = tmp_path / "scheduler.py"
        f.write_text(
            """
import zmq
ctx = zmq.Context()
sock = ctx.socket(zmq.ROUTER)
sock.bind("tcp://0.0.0.0:5555")
msg = sock.recv_pyobj()
""",
            encoding="utf-8",
        )
        findings = RCEAuditor().audit(target_path=tmp_path)
        assert any("recv_pyobj" in x.title and x.severity == "CRITICAL" for x in findings)
        assert any("Wildcard ZMQ" in x.title and x.severity == "CRITICAL" for x in findings)

    def test_zmq_localhost_ipc_safe(self, tmp_path: Path):
        f = tmp_path / "safe_ipc.py"
        f.write_text(
            """
import zmq
ctx = zmq.Context()
sock = ctx.socket(zmq.PULL)
sock.bind("tcp://127.0.0.1:5555")
msg = sock.recv_json()
""",
            encoding="utf-8",
        )
        assert RCEAuditor().audit(target_path=tmp_path) == []

    def test_jinja2_unsandboxed_ssti_detected(self, tmp_path: Path):
        f = tmp_path / "rerank.py"
        f.write_text(
            """
from jinja2 import Environment
env = Environment()
def render(chat_template: str, data: dict):
    return env.from_string(chat_template).render(**data)
""",
            encoding="utf-8",
        )
        findings = RCEAuditor().audit(target_path=tmp_path)
        assert len(findings) >= 1
        assert any("SSTI" in x.title and x.severity == "CRITICAL" for x in findings)

    def test_jinja2_sandboxed_env_safe(self, tmp_path: Path):
        f = tmp_path / "safe_tpl.py"
        f.write_text(
            """
from jinja2.sandbox import SandboxedEnvironment
env = SandboxedEnvironment()
def render(chat_template: str, data: dict):
    return env.from_string(chat_template).render(**data)
""",
            encoding="utf-8",
        )
        assert RCEAuditor().audit(target_path=tmp_path) == []


class TestRCEAuditorDynamicExecAndTS:
    def test_dynamic_import_and_eval_in_server_context(self, tmp_path: Path):
        f = tmp_path / "server.py"
        f.write_text(
            """
import importlib
def load_processor(module_name: str):
    return importlib.import_module(module_name)
def calc(expr: str):
    return eval(expr)
""",
            encoding="utf-8",
        )
        findings = RCEAuditor().audit(target_path=tmp_path)
        assert any("import_module" in x.title and x.severity == "CRITICAL" for x in findings)
        assert any("eval()" in x.title and x.severity == "CRITICAL" for x in findings)

    def test_ts_ssti_and_zmq_wildcard(self, tmp_path: Path):
        f = tmp_path / "handler.ts"
        f.write_text(
            """
import ejs from 'ejs';
import zmq from 'zeromq';
export function renderPage(userTpl: string) {
    return ejs.render(userTpl, {});
}
const sock = new zmq.Pull();
sock.bind('tcp://*:5556');
""",
            encoding="utf-8",
        )
        findings = RCEAuditor().audit(target_path=tmp_path)
        assert any("ejs.render" in x.title for x in findings)
        assert any("ZMQ" in x.title for x in findings)

    def test_registry_and_scanner_integration(self, tmp_path: Path):
        assert any(a.code == "rce" for a in get_all_auditors())
        selected = get_auditors_by_selection(["rce"])
        assert len(selected) == 1 and isinstance(selected[0], RCEAuditor)
        assert len(get_auditors_by_selection(["ssti"])) == 1
        assert len(get_auditors_by_selection(["deser"])) == 1
        assert len(get_auditors_by_selection(["zmq"])) == 1

        f = tmp_path / "model.py"
        f.write_text("import torch\nx = torch.load('m.pt', weights_only=False)\n", encoding="utf-8")
        report = AgentScanner().scan(target_path=tmp_path, modules=["rce"], skip_llm=True)
        assert "RCEAuditor" in report.auditors_run
        assert report.critical_count >= 1
