# -*- coding: utf-8 -*-
"""Phase 273: nightly/parity CI split wiring.

The full sync/async parity matrix used to run inside nightly-gate and timed
out twice at 1800s on a 2-vCPU runner (60 min burned, nightly red).  These
cheap text-level assertions pin the CI shape: a dedicated 3-shard parity-full
job exists, and nightly-gate excludes the file instead of setting the opt-in
env that made it run again.
"""
from __future__ import annotations

import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CI = os.path.join(ROOT, ".github", "workflows", "ci.yml")


def _text():
    with open(CI, encoding="utf-8") as fh:
        return fh.read()


def _job_block(text: str, name: str, next_name: str) -> str:
    start = text.index(f"\n  {name}:\n")
    end = text.index(f"\n  {next_name}:\n", start + 1)
    return text[start:end]


def test_dedicated_parity_full_job_exists_with_three_shards():
    text = _text()
    block = _job_block(text, "parity-full", "nightly-gate")
    assert "XSSENTINEL_PARITY_FULL: \"1\"" in block
    assert "XSSENTINEL_PARITY_SHARDS: \"3\"" in block
    assert "XSSENTINEL_PARITY_SHARD: ${{ matrix.shard }}" in block
    assert "shard: [0, 1, 2]" in block
    assert "timeout-minutes: 45" in block


def test_nightly_excludes_parity_matrix_and_does_not_opt_in():
    text = _text()
    block = _job_block(text, "nightly-gate", "windows-smoke")
    assert "--exclude test_parity_full_matrix.py" in block
    assert "XSSENTINEL_PARITY_FULL" not in block, (
        "nightly-gate must not enable the parity opt-in; that file is owned by "
        "the dedicated parity-full matrix job now")
