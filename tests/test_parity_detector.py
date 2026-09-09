"""Tests for AgentRadar ParityGapDetector (Monorepo Security Baseline & Watermark Discrepancies)."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from cvemining.scanner.auditors import (
    ParityGapDetector,
    get_all_auditors,
    get_auditors_by_selection,
)
from cvemining.scanner.scanner import AgentScanner


class TestParityGapDetector:
    def test_detect_monorepo_sanitizer_discrepancy(self, tmp_path: Path):
        # Monorepo setup: package A (ui) has dompurify, package B (web) renders markdown but omits dompurify
        pkg_a_dir = tmp_path / "packages" / "ui"
        pkg_a_dir.mkdir(parents=True)
        (pkg_a_dir / "package.json").write_text(
            json.dumps({
                "name": "@project/ui",
                "dependencies": {
                    "dompurify": "^3.0.0",
                    "react": "^18.0.0",
                }
            }),
            encoding="utf-8",
        )

        pkg_b_dir = tmp_path / "packages" / "web"
        pkg_b_dir.mkdir(parents=True)
        (pkg_b_dir / "package.json").write_text(
            json.dumps({
                "name": "@project/web",
                "dependencies": {
                    "marked": "^11.0.0",
                    "react": "^18.0.0",
                }
            }),
            encoding="utf-8",
        )
        (pkg_b_dir / "Renderer.tsx").write_text(
            "export const MarkdownView = () => <div />;",
            encoding="utf-8",
        )

        detector = ParityGapDetector()
        findings = detector.detect_dependency_parity(tmp_path)

        assert len(findings) == 1
        f = findings[0]
        assert "Security Parity Gap" in f.title
        assert "dompurify" in f.title
        assert "@project/web" in f.title
        assert f.severity == "HIGH"
        assert "Security Parity Gap & Inconsistent Baseline" in f.category

    def test_consistent_monorepo_no_gap(self, tmp_path: Path):
        # Both packages have dompurify or safe dependencies
        pkg_a_dir = tmp_path / "packages" / "ui"
        pkg_a_dir.mkdir(parents=True)
        (pkg_a_dir / "package.json").write_text(
            json.dumps({
                "name": "@project/ui",
                "dependencies": {
                    "dompurify": "^3.0.0",
                }
            }),
            encoding="utf-8",
        )

        pkg_b_dir = tmp_path / "packages" / "web"
        pkg_b_dir.mkdir(parents=True)
        (pkg_b_dir / "package.json").write_text(
            json.dumps({
                "name": "@project/web",
                "dependencies": {
                    "dompurify": "^3.0.0",
                    "marked": "^11.0.0",
                }
            }),
            encoding="utf-8",
        )

        detector = ParityGapDetector()
        findings = detector.detect_dependency_parity(tmp_path)
        assert len(findings) == 0

    def test_detect_daemon_cors_auth_parity(self, tmp_path: Path):
        # Daemon file exposes PTY / execution with wildcard CORS and no auth
        daemon_dir = tmp_path / "packages" / "daemon"
        daemon_dir.mkdir(parents=True)
        (daemon_dir / "daemon_server.ts").write_text("""
import express from 'express';
import cors from 'cors';
import { spawn } from 'child_process';

const app = express();
app.use(cors({ origin: '*' }));

app.post('/api/pty/exec', (req, res) => {
    const p = spawn(req.body.command, { shell: true });
    res.json({ status: 'spawned' });
});

app.listen(4096);
""", encoding="utf-8")

        detector = ParityGapDetector()
        findings = detector.detect_cors_auth_parity(tmp_path)

        assert len(findings) >= 1
        f = findings[0]
        assert "Auth & CORS Parity Gap" in f.title
        assert f.severity == "CRITICAL"
        assert "RCE" in f.details or "pivot" in f.details

    def test_safe_daemon_with_auth_token(self, tmp_path: Path):
        daemon_dir = tmp_path / "daemon"
        daemon_dir.mkdir(parents=True)
        (daemon_dir / "safe_server.ts").write_text("""
import express from 'express';
import cors from 'cors';

const app = express();
app.use(cors({ origin: 'http://localhost:3000' }));

app.use((req, res, next) => {
    const token = req.headers.authorization;
    if (token !== process.env.LOCAL_AUTH_TOKEN) {
        return res.status(401).send('Unauthorized');
    }
    next();
});
""", encoding="utf-8")

        detector = ParityGapDetector()
        findings = detector.detect_cors_auth_parity(tmp_path)
        assert len(findings) == 0

    def test_auditor_registry_integration(self):
        all_auditors = get_all_auditors()
        assert any(isinstance(a, ParityGapDetector) for a in all_auditors)

        selected = get_auditors_by_selection(["parity"])
        assert len(selected) == 1
        assert isinstance(selected[0], ParityGapDetector)
