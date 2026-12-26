"""Coverage gate for the five core helper modules (Phase 257).

Runs a curated, fast (~2s) slice of unit tests under ``coverage`` and enforces
line-coverage floors for the five modules that previously had zero direct
test references:

  import_map_xss, mxss_verify, parser_utils, sandbox_common, sandbox_parser

Measured on 2026-12-24: total 91% (100 / 99 / 100 / 96 / 86).  Floors leave a
small margin for interpreter/plugin differences while still failing if a new
untested branch or a deleted test erases a module's coverage.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CORE_MODULES = [
    "xssentinel.core.import_map_xss",
    "xssentinel.core.mxss_verify",
    "xssentinel.core.parser_utils",
    "xssentinel.core.sandbox_common",
    "xssentinel.core.sandbox_parser",
]
GATE_TEST_FILES = [
    "test_import_map_xss.py",
    "test_mxss_verify.py",
    "test_parser_utils.py",
    "test_sandbox_common.py",
    "test_sandbox_parser.py",
    "test_sandbox.py",
]
MIN_TOTAL = 88.0
MIN_PER_FILE = {
    "import_map_xss.py": 95.0,
    "mxss_verify.py": 95.0,
    "parser_utils.py": 100.0,
    "sandbox_common.py": 90.0,
    "sandbox_parser.py": 80.0,
}


def test_core_helper_coverage_gate(tmp_path):
    cov_file = tmp_path / ".coverage"
    json_out = tmp_path / "coverage.json"
    env = os.environ.copy()
    env["COVERAGE_FILE"] = str(cov_file)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(ROOT)] + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
    test_paths = [str(ROOT / "tests" / name) for name in GATE_TEST_FILES]
    run = subprocess.run(
        [sys.executable, "-m", "coverage", "run",
         "--source=" + ",".join(CORE_MODULES),
         "-m", "pytest", *test_paths, "-q", "--timeout=120",
         # Local hosts may have pytest-benchmark installed; its xdist
         # warning is promoted to an error under this repo's warning policy.
         # Disabling an absent plugin is a harmless no-op.
         "-p", "no:benchmark"],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=180,
    )
    assert run.returncode == 0, (
        f"coverage slice failed (rc={run.returncode}):\n"
        f"{run.stdout[-2000:]}\n{run.stderr[-2000:]}"
    )
    report = subprocess.run(
        [sys.executable, "-m", "coverage", "json", "-o", str(json_out)],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
    )
    assert report.returncode == 0, (
        f"coverage json failed: {report.stdout[-1000:]}\n{report.stderr[-1000:]}"
    )
    data = json.loads(json_out.read_text(encoding="utf-8"))
    total = float(data["totals"]["percent_covered"])
    assert total >= MIN_TOTAL, (
        f"core helper coverage {total:.1f}% is below gate {MIN_TOTAL:.1f}%"
    )
    files = {key.replace("\\", "/"): val
             for key, val in data["files"].items()}
    for filename, floor in MIN_PER_FILE.items():
        matches = [val for key, val in files.items()
                   if key.endswith("/" + filename)]
        assert matches, f"{filename} missing from coverage report: {list(files)}"
        pct = float(matches[0]["summary"]["percent_covered"])
        assert pct >= floor, (
            f"{filename} coverage {pct:.1f}% is below gate {floor:.1f}% "
            f"(missing lines: {matches[0].get('missing_lines')})"
        )
