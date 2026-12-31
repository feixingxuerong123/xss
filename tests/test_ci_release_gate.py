"""Release-preflight gate: v* tags must run the full CI matrix.

Push CI is intentionally a fast slice.  Release tags (v*) must also run
benchmark-full, parity-full and nightly-gate, and ``release-gate`` must
wait for all nine jobs so a GitHub Release is cut only after full evidence.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

FULL_JOBS = ("benchmark-full", "parity-full", "nightly-gate")
RELEASE_NEEDS = {
    "tests",
    "acceptance",
    "windows-smoke",
    "windows-dom-smoke",
    "python-matrix",
    "nuclei-replay",
    "benchmark-full",
    "parity-full",
    "nightly-gate",
}


def _job_block(name: str) -> str:
    pattern = re.compile(
        rf"^  {re.escape(name)}:\s*\n(.*?)(?=^  [A-Za-z0-9_-]+:\s*$|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    m = pattern.search(CI)
    assert m, f"job {name} missing from ci.yml"
    return m.group(1)


def test_v_star_tags_trigger_ci_alongside_main_branches():
    assert re.search(
        r"^  push:\s*\n(?:    .*\n)*?    tags:\s*\[\"v\*\"\]",
        CI,
        re.MULTILINE,
    )
    assert "branches: [main, master]" in CI


def test_full_jobs_run_on_release_tags():
    for job in FULL_JOBS:
        block = _job_block(job)
        assert "startsWith(github.ref, 'refs/tags/v')" in block, job
        assert "workflow_dispatch" in block, job
        assert "schedule" in block, job


def test_release_gate_needs_all_nine_jobs_and_only_runs_on_tags():
    block = _job_block("release-gate")
    assert "startsWith(github.ref, 'refs/tags/v')" in block
    needs_match = re.search(r"    needs:\n((?:      - \S+\n)+)", block)
    assert needs_match, "release-gate needs list missing"
    needs = set(re.findall(r"- (\S+)", needs_match.group(1)))
    assert needs == RELEASE_NEEDS


def test_contributing_documents_release_preflight_flow():
    doc = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "release-gate" in doc
    assert "vX.Y.Z" in doc
    assert "workflow_dispatch" in doc
