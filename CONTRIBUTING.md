# Contributing to AgentRadar

Thank you for helping improve LLM Agent security intelligence and scanning!

## Development Setup

```bash
git clone https://github.com/hyunwen/AgentRadar.git
cd AgentRadar
pip install -e ".[dev]"
pytest -q
```

## 1. Add a New AI Agent Framework (5 Minutes)

1. Edit [`config/packages.json`](config/packages.json) and add the framework under the matching group (`frameworks`, `platforms`, `orchestration_and_rag`, or `coding_and_developer_agents`):
   ```json
   {
     "name": "ExampleAgent",
     "ecosystems": ["pypi"],
     "packages": ["example-agent"],
     "repos": ["org/example-agent"]
   }
   ```
2. Optionally add matching keywords in [`config/keywords.json`](config/keywords.json).
3. Add the display name to `_heuristic_fallback` in `src/cvemining/pipeline/llm_judge.py` if needed.
4. Initialize the local DB and sync only the whitelisted OSV/targeted NVD sources:
   ```bash
   agentradar seed --skip-llm --skip-index
   agentradar sync --sources osv
   agentradar sync --sources nvd --keyword example-agent
   ```
5. Run `pytest -q` and submit a PR.

## 2. Add a New Modular Auditor

1. Create `src/cvemining/scanner/auditors/<name>_auditor.py` subclassing `BaseAuditor`.
2. Return `List[AuditFinding]` using `self.find_python_files()` / `self.find_ts_files()` / `self.find_ui_files()` so `.agentradarignore` and `--exclude` work automatically.
3. Register the auditor class and short code(s) in `src/cvemining/scanner/auditors/__init__.py`.
4. Add both **vulnerable (positive)** and **hardened (negative)** unit tests under `tests/test_<name>_auditor.py`.
5. Run `pytest -q`.

## 3. Add a Custom YAML Rule (No Python Needed)

See [`config/custom_rules.example.yaml`](config/custom_rules.example.yaml):

```bash
agentradar scan ./target --rules my_rules.yaml
```

## Pull Request Checklist

- All tests pass locally (`pytest -q`).
- Do **not** commit `.env`, API keys, `data/cve.db`, or `data/vector_store/`.
- For NVD syncs, always pass `--keyword` or a recent watermark to avoid pulling unrelated legacy CVEs.
