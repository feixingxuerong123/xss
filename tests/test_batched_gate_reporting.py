# -*- coding: utf-8 -*-
"""Locks for the batched gate's own reporting (Phase 254).

The 2026-12-24 full gate printed "208/208 files green" while one file
(test_engine_parity_gate.py) had actually failed attempt 0 and only passed
the automatic retry.  The runner now writes the retried files into both
its summary and _timings.txt.  These tests pin that evidence path and the
timeout override needed when nightly enables XSSENTINEL_PARITY_FULL=1.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tests" / "run_all_batched.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("xss_run_all_batched",
                                                  str(RUNNER))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_timing_report_names_retried_files(tmp_path, monkeypatch):
    mod = _load_runner()
    monkeypatch.setattr(mod, "LOG_DIR", str(tmp_path))
    monkeypatch.setattr(mod, "RUN_TS", "run")
    out = mod._write_timing_report(
        timings=[("test_b.py", 12.0), ("test_a.py", 3.0)],
        failures=[],
        dt=15.0,
        retried=[("test_b.py", 2)],
    )
    text = Path(out).read_text(encoding="utf-8")
    assert "retried 1" in text.splitlines()[0]
    assert "retry  test_b.py  attempts=2" in text


def test_timing_report_without_retries_says_zero(tmp_path, monkeypatch):
    mod = _load_runner()
    monkeypatch.setattr(mod, "LOG_DIR", str(tmp_path))
    monkeypatch.setattr(mod, "RUN_TS", "run")
    out = mod._write_timing_report([("test_a.py", 2.0)], [], 2.0)
    text = Path(out).read_text(encoding="utf-8")
    assert "retried 0" in text.splitlines()[0]
    assert "retry  " not in text


def test_parity_full_opt_in_has_timeout_for_nightly():
    mod = _load_runner()
    budget = mod.PER_FILE_TIMEOUT_OVERRIDES.get("test_parity_full_matrix.py", 0)
    assert budget >= 1200, (
        "XSSENTINEL_PARITY_FULL=1 measured ~1065s in Phase 251; an override "
        "below 1200s would report a false timeout when nightly enables it")
