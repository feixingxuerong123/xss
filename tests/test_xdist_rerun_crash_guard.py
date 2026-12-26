# -*- coding: utf-8 -*-
"""Phase 271: worker crashes under xdist loadfile must fail loudly.

pytest-rerunfailures' xdist crash hook calls ``sched.mark_test_pending``, but
xdist's loadfile/loadscope scheduler raises NotImplementedError for it.  A
dying Windows worker therefore aborted the whole session with INTERNALERROR
and dropped ~70 tests from the summary.  The conftest guard catches that
specific failure and leaves the crash report as a normal failed test; a
scheduler that *can* requeue (load/worksteal) keeps its rerun behaviour.
"""
from __future__ import annotations

import types

import pytest


class _DB:
    def __init__(self):
        self.failures = []

    def get_test_reruns(self, item):
        return 1

    def get_test_failures(self, item):
        return 0

    def add_test_failure(self, item):
        self.failures.append(item)


def _config():
    # pytest-rerunfailures >=16.7 reads config.option.max_suite_reruns and
    # handles the loadscope NotImplementedError itself; older versions raise
    # straight into the conftest guard.  Both paths must pass this test.
    return types.SimpleNamespace(
        failures_db=_DB(),
        option=types.SimpleNamespace(max_suite_reruns=None),
    )


def _hooks():
    pytest.importorskip("pytest_rerunfailures")
    from tests.conftest import _install_rerunfailures_crash_guard
    _install_rerunfailures_crash_guard()
    from pytest_rerunfailures import XDistHooks
    return XDistHooks


def test_loadfile_crash_is_recorded_as_failure_not_internalerror():
    XDistHooks = _hooks()

    class Sched:
        def __init__(self):
            self.config = _config()

        def mark_test_pending(self, item):
            raise NotImplementedError()

    sched = Sched()
    report = types.SimpleNamespace(outcome="failed")
    XDistHooks().pytest_handlecrashitem(
        "tests/test_x.py::test_a", report, sched)

    assert report.outcome == "failed"
    assert sched.config.failures_db.failures == ["tests/test_x.py::test_a"]


def test_worksteal_scheduler_still_gets_its_rerun():
    XDistHooks = _hooks()

    class Sched:
        def __init__(self):
            self.config = _config()
            self.pending = []

        def mark_test_pending(self, item):
            self.pending.append(item)

    sched = Sched()
    report = types.SimpleNamespace(outcome="failed")
    XDistHooks().pytest_handlecrashitem(
        "tests/test_x.py::test_b", report, sched)

    assert sched.pending == ["tests/test_x.py::test_b"]
    assert report.outcome == "rerun"
    assert sched.config.failures_db.failures == ["tests/test_x.py::test_b"]
