"""Phase 278: keep --fuzz triage inside the global request budget.

Regression: ``--fuzz --max-requests 200`` spent 700 triage requests (100
candidates x 7), exhausted the shared Budget inside the fuzzer, and then
the main scan sent zero requests and reported zero findings with exit 0.
"""
from __future__ import annotations

from types import SimpleNamespace

from xssentinel.cli_runner import _fuzz_triage_budget
from xssentinel.core.budget import Budget, BudgetExhausted


def _req(budget):
    return SimpleNamespace(budget=budget)


def test_budget_remaining_total_and_endpoint():
    b = Budget(max_total=100, max_per_endpoint=30)
    assert b.remaining("http://t/a") == 30
    for _ in range(10):
        b.spend("http://t/a")
    assert b.remaining("http://t/a") == 20
    assert b.remaining("http://t/b") == 30


def test_budget_remaining_none_when_unlimited():
    assert Budget().remaining("http://t/a") is None


def test_fuzz_budget_caps_triage_and_reserves_half():
    b = Budget(max_total=200)
    max_params, remaining, reserve = _fuzz_triage_budget(
        _req(b), "http://t/echo?q=1", requested=100, per_param=7)
    assert remaining == 200
    assert reserve == 100
    assert max_params == 14  # (200 - 100) // 7
    assert max_params * 7 <= 200 - reserve


def test_fuzz_budget_skips_triage_when_too_small():
    b = Budget(max_total=5)
    max_params, remaining, _ = _fuzz_triage_budget(
        _req(b), "http://t/echo", requested=100, per_param=7)
    assert remaining == 5
    assert max_params == 0


def test_fuzz_budget_honours_per_endpoint_cap():
    b = Budget(max_total=1000, max_per_endpoint=70)
    b.spend("http://t/echo")
    max_params, remaining, _ = _fuzz_triage_budget(
        _req(b), "http://t/echo?q=1", requested=100, per_param=7)
    assert remaining == 69
    assert max_params == (69 - 34) // 7


def test_budget_not_exhausted_after_reserved_triage():
    b = Budget(max_total=200)
    max_params, _, _ = _fuzz_triage_budget(
        _req(b), "http://t/echo", requested=100, per_param=7)
    for _ in range(max_params * 7):
        b.spend("http://t/echo")
    assert b.remaining() == 200 - max_params * 7 >= 100
    # Main scan can still spend requests instead of hitting BudgetExhausted.
    b.spend("http://t/echo")
    assert b.total == max_params * 7 + 1
    try:
        b.spend("http://t/other")
    except BudgetExhausted:
        raise AssertionError("unexpected exhaustion with reserved budget")
