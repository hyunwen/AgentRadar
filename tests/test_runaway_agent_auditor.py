"""Tests for RunawayAgentAuditor (OWASP ASI-09 / CWE-400)."""

from pathlib import Path
import pytest

from cvemining.scanner.auditors import RunawayAgentAuditor, get_auditors_by_selection
from cvemining.scanner.scanner import AgentScanner


class TestRunawayAgentAuditorPython:
    def test_detect_unbounded_agent_executor_call(self, tmp_path: Path):
        code = '''
from langchain.agents import AgentExecutor

def build_agent(agent, tools):
    return AgentExecutor(agent=agent, tools=tools)
'''
        f = tmp_path / "agent_runner.py"
        f.write_text(code, encoding="utf-8")

        auditor = RunawayAgentAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        f_res = findings[0]
        assert f_res.auditor_name == "RunawayAgentAuditor"
        assert f_res.severity == "HIGH"
        assert "AgentExecutor" in f_res.title
        assert "max_iterations" in f_res.title

    def test_detect_agent_executor_with_none_bound(self, tmp_path: Path):
        code = '''
from langchain.agents import AgentExecutor

executor = AgentExecutor.from_agent_and_tools(
    agent=my_agent,
    tools=tools,
    max_iterations=None,
)
'''
        f = tmp_path / "executor.py"
        f.write_text(code, encoding="utf-8")

        auditor = RunawayAgentAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "HIGH"

    def test_safe_agent_executor_with_max_iterations(self, tmp_path: Path):
        code = '''
from langchain.agents import AgentExecutor

def build_safe_agent(agent, tools):
    return AgentExecutor(agent=agent, tools=tools, max_iterations=15, max_execution_time=60.0)
'''
        f = tmp_path / "safe_agent.py"
        f.write_text(code, encoding="utf-8")

        auditor = RunawayAgentAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0

    def test_detect_unbounded_while_true_agent_loop(self, tmp_path: Path):
        code = '''
def run_agent_workflow(task_prompt: str):
    state = init_state(task_prompt)
    while True:
        action = model.predict(state)
        state = execute_action(action)
        if state.is_finished:
            return state.result
'''
        f = tmp_path / "autonomous_agent.py"
        f.write_text(code, encoding="utf-8")

        auditor = RunawayAgentAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "HIGH"
        assert "while True" in findings[0].title

    def test_safe_while_loop_with_counter(self, tmp_path: Path):
        code = '''
def run_bounded_agent(task_prompt: str):
    step = 0
    max_steps = 10
    while True:
        step += 1
        if step > max_steps:
            break
        execute_action()
'''
        f = tmp_path / "bounded_agent.py"
        f.write_text(code, encoding="utf-8")

        auditor = RunawayAgentAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0


class TestRunawayAgentAuditorTypeScript:
    def test_detect_ts_unbounded_agent_executor(self, tmp_path: Path):
        code = '''
import { AgentExecutor } from "langchain/agents";

export const executor = new AgentExecutor({
    agent: myAgent,
    tools: myTools,
});
'''
        f = tmp_path / "agentExecutor.ts"
        f.write_text(code, encoding="utf-8")

        auditor = RunawayAgentAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].severity == "HIGH"
        assert "maxIterations" in findings[0].title

    def test_safe_ts_agent_executor(self, tmp_path: Path):
        code = '''
import { AgentExecutor } from "langchain/agents";

export const executor = new AgentExecutor({
    agent: myAgent,
    tools: myTools,
    maxIterations: 10,
});
'''
        f = tmp_path / "safeExecutor.ts"
        f.write_text(code, encoding="utf-8")

        auditor = RunawayAgentAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 0


class TestRunawayAgentAuditorRegistry:
    def test_registry_lookup(self):
        auditors_loop = get_auditors_by_selection(["loop"])
        assert len(auditors_loop) == 1
        assert auditors_loop[0].name == "RunawayAgentAuditor"
        assert auditors_loop[0].code == "loop"

        auditors_dos = get_auditors_by_selection(["dos"])
        assert len(auditors_dos) == 1
        assert auditors_dos[0].name == "RunawayAgentAuditor"

    def test_scanner_with_loop_module(self, tmp_path: Path):
        code_file = tmp_path / "agent.py"
        code_file.write_text("""
from langchain.agents import AgentExecutor
executor = AgentExecutor(agent=None, tools=[])
""", encoding="utf-8")

        scanner = AgentScanner()
        report = scanner.scan(target_path=tmp_path, modules=["loop"], skip_llm=True)

        assert len(report.auditors_run) == 1
        assert report.auditors_run[0] == "RunawayAgentAuditor"
        assert len(report.findings) == 1
        assert report.findings[0].severity == "HIGH"
