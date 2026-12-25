#!/usr/bin/env python
"""Parallel batch wrapper for the XSSMaze benchmark custom-scanner contract.

XSSMaze's benchmark.py runs a custom scanner either once per URL or once over
a URL list (batch mode).  The historical per-URL run took ~85 minutes for
~1040 endpoints because every scan was serial.  This wrapper keeps the exact
same scan configuration -- it simply invokes ``dev/xssmaze_scan.py URL`` from
a bounded worker pool and re-emits that wrapper's JSON lines on stdout.

Usage:
    python dev/xssmaze_batch_scan.py URLFILE
    python dev/xssmaze_batch_scan.py < urls.txt

Environment:
    XSSMAZE_WORKERS            concurrent scanner processes (default 8)
    XSSMAZE_WRAPPER_TIMEOUT    per-URL timeout passed to xssmaze_scan.py (240)
    XSSMAZE_RETRY_TIMEOUT      timeout for a retry after timeout/no_output (90)
    XSSMAZE_RETRIES            extra attempts for timeout/no_output (default 1)
    XSSMAZE_PROGRESS_FILE      optional progress log path (appended)
"""
import concurrent.futures
import json
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCAN_PY = os.path.join(HERE, "xssmaze_scan.py")
WORKERS = max(1, int(os.environ.get("XSSMAZE_WORKERS", "8")))
PER_URL_TIMEOUT = int(os.environ.get("XSSMAZE_WRAPPER_TIMEOUT", "240"))
RETRY_TIMEOUT = int(os.environ.get("XSSMAZE_RETRY_TIMEOUT", "90"))
RETRIES = max(0, int(os.environ.get("XSSMAZE_RETRIES", "1")))
PROGRESS_FILE = os.environ.get("XSSMAZE_PROGRESS_FILE", "")
_LOCK = threading.Lock()
_DONE = 0
_TOTAL = 0
_T0 = time.time()


def _progress(msg):
    if not PROGRESS_FILE:
        return
    try:
        with open(PROGRESS_FILE, "a", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (time.strftime("%H:%M:%S"), msg))
    except OSError:
        pass


def _run_attempt(url, timeout_s):
    """Run xssmaze_scan.py once.  Return (lines, err, timed_out)."""
    env = dict(os.environ)
    env["XSSMAZE_WRAPPER_TIMEOUT"] = str(timeout_s)
    lines = []
    err = ""
    timed_out = False
    try:
        proc = subprocess.run(
            [sys.executable, SCAN_PY, url],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout_s + 60, env=env)
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                json.loads(line)
            except ValueError:
                continue
            lines.append(line)
        if proc.returncode not in (0, 1):
            err = "exit=%s" % proc.returncode
    except subprocess.TimeoutExpired:
        err = "timeout"
        timed_out = True
    except OSError as e:
        err = "oserror=%s" % e
    if lines:
        try:
            first = json.loads(lines[0])
            if first.get("error"):
                err = str(first.get("error"))
                if "timeout" in err.lower():
                    timed_out = True
        except ValueError:
            pass
    return lines, err, timed_out


def _scan_one(url):
    global _DONE
    t0 = time.time()
    lines, err, timed_out = _run_attempt(url, PER_URL_TIMEOUT)
    attempt = 0
    while attempt < RETRIES and (timed_out or not lines):
        attempt += 1
        _progress("retry %d %s after %s" % (attempt, url, err or "no_output"))
        rlines, rerr, rto = _run_attempt(url, RETRY_TIMEOUT)
        if rlines:
            lines, err, timed_out = rlines, rerr, rto
        elif not err:
            err = rerr
        if lines and not err:
            break
    if not lines:
        err = err or "no_output"
        lines.append(json.dumps({"url": url, "findings": [],
                                 "error": err}, ensure_ascii=True))
    with _LOCK:
        _DONE += 1
        if _DONE % 25 == 0 or err:
            _progress("%d/%d %.1fs %s %s" % (
                _DONE, _TOTAL, time.time() - _T0, url, err or "ok"))
        for line in lines:
            sys.stdout.write(line + "\n")
        sys.stdout.flush()
    return time.time() - t0


def main():
    global _TOTAL
    if len(sys.argv) > 1:
        with open(sys.argv[1], encoding="utf-8") as fh:
            raw = fh.read()
    else:
        raw = sys.stdin.read()
    urls = [u.strip() for u in raw.splitlines() if u.strip()]
    _TOTAL = len(urls)
    _progress("start total=%d workers=%d timeout=%ds" % (
        _TOTAL, WORKERS, PER_URL_TIMEOUT))
    if not urls:
        return 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futs = [pool.submit(_scan_one, u) for u in urls]
        for f in concurrent.futures.as_completed(futs):
            try:
                f.result()
            except Exception as e:  # keep the batch alive; count as miss
                _progress("worker exception: %s" % e)
    _progress("done total=%d %.1fs" % (_TOTAL, time.time() - _T0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
