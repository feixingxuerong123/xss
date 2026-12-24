# -*- coding: utf-8 -*-
"""Packaging and secret hygiene gates (Phase 254).

Two concrete near-misses motivated this file:

1. ``xssentinel/data/llm_providers.example.json`` is tracked and shipped.
   For a while its AMD and NVIDIA ``keys`` entries were real-looking
   credentials while the other two providers used ``sk-PLACEHOLDER-...``.
   A template that ships must contain placeholders only.
2. ``pyproject.toml`` declared ``xssentinel = ["data/*.json"]``.  That glob
   matches gitignored files in the working tree too, so building a wheel
   from a developer machine could sweep ``llm_providers.json`` (live keys)
   and ``llm_state.json`` into the artifact.  The allowlist is now
   explicit; the tests below pin both the rule and the shipped example.

The secret scan reads ``git ls-files -z`` so ignored live credentials on
the developer's disk never cause a false positive -- only files that can
actually be committed/shipped are scanned.  Tokens with obvious synthetic
markers (PLACEHOLDER / synthetic / dummy ...) are allowed; everything else
is reported masked (never echoed in full).
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "xssentinel" / "data"
PYPROJECT = ROOT / "pyproject.toml"


SECRET_PATTERNS = [
    ("nvidia", re.compile(r"nvapi-[A-Za-z0-9_-]{30,}")),
    ("amd", re.compile(r"rc-[0-9a-fA-F]{24,}")),
    ("sk-key", re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
]
PLACEHOLDER_MARKERS = (
    "placeholder", "rotate-me", "synthetic", "example", "dummy",
    "fake", "your-", "xxx", "test",
)
TEXT_SUFFIXES = {
    ".py", ".json", ".md", ".yml", ".yaml", ".toml", ".txt", ".cfg",
    ".ini", ".sh", ".html", ".js",
}


def _tracked_files() -> list[str]:
    """Tracked paths, or [] when git is unavailable (tests still run)."""
    try:
        raw = subprocess.check_output(
            ["git", "-c", "core.quotepath=false", "ls-files", "-z"],
            cwd=str(ROOT), stderr=subprocess.DEVNULL)
    except Exception:
        return []
    return [p for p in raw.decode("utf-8").split("\0") if p]


def _iter_scan_files():
    for rel in _tracked_files():
        path = ROOT / rel
        if not path.is_file():
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            if path.stat().st_size > 2_000_000:
                continue
        except OSError:
            continue
        yield rel, path


def _is_allowed_placeholder(token: str) -> bool:
    low = token.lower()
    return any(marker in low for marker in PLACEHOLDER_MARKERS)


def _extract_package_data_block() -> str:
    text = PYPROJECT.read_text(encoding="utf-8")
    m = re.search(
        r"^\[tool\.setuptools\.package-data\]\s*$(.*?)(?=^\[|\Z)",
        text, re.MULTILINE | re.DOTALL)
    assert m, "pyproject.toml lost [tool.setuptools.package-data]"
    # Drop comments first: the rationale comment itself quotes the old
    # "data/*.json" glob, which must not trip the wildcard assertion.
    return "\n".join(line.split("#", 1)[0]
                     for line in m.group(1).splitlines())


# ---------------------------------------------------------------------------
# 1. no un-placeholdered credential-shaped token in tracked files
# ---------------------------------------------------------------------------
def test_no_key_like_secrets_in_tracked_files():
    hits = []
    for rel, path in _iter_scan_files():
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for label, pat in SECRET_PATTERNS:
            for m in pat.finditer(text):
                token = m.group(0)
                if _is_allowed_placeholder(token):
                    continue
                # Never echo the token itself -- only its shape.
                hits.append(
                    f"{rel}: {label} token len={len(token)} "
                    f"prefix={token[:4]}...")
    assert not hits, (
        "credential-shaped strings found in tracked files:\n  "
        + "\n  ".join(hits))


def test_shipped_example_provider_config_contains_placeholders_only():
    cfg = json.loads(
        (DATA_DIR / "llm_providers.example.json").read_text(encoding="utf-8"))
    assert cfg.get("providers"), "example config has no providers"
    for provider in cfg["providers"]:
        keys = list(provider.get("keys") or [])
        if provider.get("api_key"):
            keys.append(provider["api_key"])
        for key in keys:
            assert _is_allowed_placeholder(str(key)), (
                f"provider {provider.get('id')!r}: example config carries a "
                f"non-placeholder key (len={len(str(key))}, "
                f"prefix={str(key)[:4]}...)")


# ---------------------------------------------------------------------------
# 2. package-data is an explicit allowlist, never data/*.json
# ---------------------------------------------------------------------------
def test_package_data_is_explicit_allowlist_without_live_config():
    block = _extract_package_data_block()
    assert "data/*.json" not in block, (
        "package-data regressed to the wildcard that sweeps gitignored "
        "llm_providers.json into wheels")
    assert "*" not in block, (
        "package-data must not contain any glob; list shipped files by name")
    listed = set(re.findall(r'"([^"]+)"', block))
    forbidden = {
        "data/llm_providers.json",
        "data/llm_providers.json.bak",
        "data/llm_state.json",
    }
    assert not (listed & forbidden), (
        f"live/secret data file is listed in package-data: "
        f"{sorted(listed & forbidden)}")
    # Every listed entry must exist, and the shipped example must be present.
    for rel in listed:
        assert (ROOT / "xssentinel" / rel).is_file(), (
            f"package-data names a missing file: {rel}")
    assert "data/llm_providers.example.json" in listed
    assert "data/payloads.json" in listed


def test_local_build_tree_has_no_live_llm_config():
    """A stale build/lib from an older build must not be silently shipped.

    Measured while fixing this: after the allowlist was added, a wheel
    rebuilt on the dev machine still contained llm_providers.json and
    llm_state.json because build/lib held copies left over from a build
    made before the gitignore/allowlist existed.  A clean build (removing
    build/ and *.egg-info/) produced zero secret-named entries.  This test
    catches the stale-artifact case on machines where build/ exists.
    """
    build_data = ROOT / "build" / "lib" / "xssentinel" / "data"
    if not build_data.is_dir():
        return  # clean checkout / CI: nothing stale to inspect
    leaked = sorted(
        p.name for p in build_data.iterdir()
        if p.name in {"llm_providers.json", "llm_providers.json.bak",
                      "llm_state.json"})
    assert not leaked, (
        f"stale build artifact would ship live config: {leaked}; "
        f"remove build/ and *.egg-info/ and rebuild")
