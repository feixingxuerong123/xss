# -*- coding: utf-8 -*-
"""CLI contract smoke tests (Phase 254).

Why this file exists: ``python -m xssentinel --version`` was measured
returning exit code 2 ("unrecognized arguments") -- a basic contract no
test had asserted.  ``--help`` appeared in a few input-format tests only as
a setup check, never as a contract on exit code/output.  These tests keep
the zero-side-effect CLI surface honest so packaging smoke tests and
scripts can rely on it.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run_cli(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "xssentinel", *args],
        cwd=str(ROOT), env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=30)


def test_version_flag_prints_version_and_exits_zero():
    from xssentinel import __version__
    r = _run_cli("--version")
    assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
    assert r.stdout.strip() == f"xssentinel {__version__}", r.stdout


def test_help_flag_prints_usage_and_exits_zero():
    r = _run_cli("--help")
    assert r.returncode == 0, (r.returncode, r.stderr)
    assert "usage: xssentinel" in r.stdout.lower(), r.stdout[:200]
    assert "--version" in r.stdout


def test_unknown_flag_exits_two_with_unrecognized_argument():
    r = _run_cli("--definitely-not-a-flag")
    assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
    assert "unrecognized arguments" in r.stderr.lower(), r.stderr
