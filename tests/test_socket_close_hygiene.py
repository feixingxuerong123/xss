"""Static guard: every TCPServer.shutdown() in tests must close its socket.

Phase 255: 98 historical `.shutdown()` calls lacked a matching
`.server_close()`, leaking the listening socket until GC and causing port
reuse / cross-test interference under repeated runs.  This test keeps the
pattern from returning.  A matching `server_close()` must appear within the
next two non-empty non-comment lines.  Test wrappers that close the socket
inside their own ``shutdown()`` (e.g. ``StdlibServer``) are exempted
explicitly with the ``# socket-closed-by-wrapper`` comment on the shutdown
line.
"""
from __future__ import annotations

import pathlib
import re

TESTS_DIR = pathlib.Path(__file__).resolve().parent
_SHUTDOWN = re.compile(r"^(\s*)([\w.]+)\.shutdown\(\s*\)\s*(?:#.*)?$")


def _missing_server_close() -> list[str]:
    missing: list[str] = []
    for f in sorted(TESTS_DIR.glob("test_*.py")):
        lines = f.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            if "# socket-closed-by-wrapper" in line:
                continue
            m = _SHUTDOWN.match(line)
            if not m:
                continue
            var = m.group(2)
            window: list[str] = []
            for nxt in lines[i + 1:]:
                stripped = nxt.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                window.append(stripped)
                if len(window) == 2:
                    break
            close_re = re.compile(
                r"(?<![\w.])" + re.escape(var) + r"\.server_close\s*\("
            )
            if not any(close_re.search(w) for w in window):
                missing.append(f"{f.name}:{i + 1} {var}.shutdown()")
    return missing


def test_every_shutdown_has_matching_server_close():
    missing = _missing_server_close()
    assert not missing, (
        "tests leave listening sockets open after shutdown(); add "
        "<server>.server_close() right after each shutdown():\n  "
        + "\n  ".join(missing)
    )


def test_guard_detects_a_regression(tmp_path):
    # Sanity-check the scanner itself against a synthetic bad file.
    bad = tmp_path / "test_bad_example.py"
    bad.write_text(
        "def test_x(srv):\n"
        "    srv.shutdown()\n"
        "    assert True\n",
        encoding="utf-8",
    )
    lines = bad.read_text(encoding="utf-8").splitlines()
    m = _SHUTDOWN.match(lines[1])
    assert m is not None
    assert m.group(2) == "srv"
    good = tmp_path / "test_good_example.py"
    good.write_text(
        "def test_x(srv):\n"
        "    srv.shutdown()\n"
        "    srv.server_close()\n",
        encoding="utf-8",
    )
    good_lines = good.read_text(encoding="utf-8").splitlines()
    var = _SHUTDOWN.match(good_lines[1]).group(2)
    close_re = re.compile(r"(?<![\w.])" + re.escape(var) + r"\.server_close\s*\(")
    assert close_re.search(good_lines[2].strip())
