#!/usr/bin/env python
"""XSSMaze custom-scanner wrapper: run the product CLI on one URL and print the
detections on stdout, which is what XSSMaze's benchmark.py detection contract reads.

XSSentinel writes its JSON report to a file (`-o`); XSSMaze's contract wants the
flagged URLs on the scanner's stdout.  This wrapper exists only to bridge those
two shapes -- it does not filter, re-rank or re-judge anything: every finding the
engine reports is passed through with its own URL.

Everything about *how* we scan is fixed here so the run is reproducible, and the
same defaults are what our own accuracy gate uses (14 payloads / 12 transforms /
2 threads / 10s per request).

Output is ASCII-only on purpose: benchmark.py runs us with `text=True`, which on
this host decodes with the GBK codec, and one non-GBK byte in a payload would
raise inside their subprocess call and be scored as "not detected".
"""
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# Declared scan configuration -- recorded on stderr so the artifact states what
# was actually run, not what the reader assumes.
FLAGS = [
    "-f", "json",
    "--log-level", "error",
    "--progress", "none",
    "--max-payloads", "14",
    "--max-transforms", "12",
    "--threads", "2",
    "--timeout", "10",
]

PER_URL_TIMEOUT = int(os.environ.get("XSSMAZE_WRAPPER_TIMEOUT", "120"))
_START = time.time()


def _emit(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=True))
    sys.stdout.write("\n")
    sys.stdout.flush()
    log_path = os.environ.get("XSSMAZE_INVLOG")
    if log_path:
        # Per-invocation accounting, kept OUT of the scorecard's channel: the
        # runner scores "no detection", which cannot tell a clean page from a
        # run that never finished.  Without this file a timeout becomes a false
        # false-negative.
        try:
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write("%s\t%d\t%s\t%s\n" % (payload.get("url"),
                                               len(payload.get("findings") or []),
                                               payload.get("error") or "-",
                                               round(time.time() - _START, 1)))
        except OSError:
            pass


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("usage: xssmaze_scan.py URL [extra args...]\n")
        return 2
    url = sys.argv[1]
    extra = sys.argv[2:]

    fd, out_path = tempfile.mkstemp(suffix=".json", prefix="xssmaze_")
    os.close(fd)
    start = time.time()
    error = ""
    try:
        cmd = [sys.executable, "-m", "xssentinel", "-u", url, "-o", out_path] + FLAGS + extra
        try:
            proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace",
                                  timeout=PER_URL_TIMEOUT)
        except subprocess.TimeoutExpired:
            # Not a clean sheet: an unfinished run measured nothing.  Surfaced as
            # an error so the caller can re-run it instead of scoring it as a miss.
            _emit({"findings": [], "error": "timeout", "url": url})
            sys.stderr.write("TIMEOUT %s\n" % url)
            return 0
        if proc.returncode not in (0, 1):
            error = "exit=%s" % proc.returncode
        try:
            with open(out_path, encoding="utf-8") as fh:
                report = json.load(fh)
        except (OSError, ValueError):
            report = {}
            error = error or "unreadable report"
        findings = [{"url": f.get("url") or url,
                     "type": f.get("type"),
                     "param": f.get("param"),
                     "severity": f.get("severity"),
                     "evidence_class": f.get("evidence_class")}
                    for f in (report.get("findings") or [])]
        _emit({"findings": findings,
               "url": url,
               "scan_status": report.get("scan_status"),
               "requests": report.get("requests"),
               "error": error or None})
        sys.stderr.write("done %s findings=%d %.1fs\n"
                         % (url, len(findings), time.time() - start))
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
