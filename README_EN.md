<p align="center">
  <a href="README.md">简体中文</a> · <b>English</b>
</p>

<div align="center">
  <img src="docs/assets/banner.svg" alt="XSSentinel — Context-aware XSS Detection Framework" width="100%" />
</div>

<p align="center">
  <a href="https://github.com/feixingxuerong123/xss/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/feixingxuerong123/xss/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/feixingxuerong123/xss?style=for-the-badge" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.9+" />
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-1.2.0-2ea44f?style=for-the-badge" alt="version 1.2.0" /></a>
  <a href="benchmark/results/xssmaze_server_20261226_phase268.json"><img src="https://img.shields.io/badge/XSSMaze-1016%2F1016%20TP%20%C2%B7%200%20FP%20%C2%B7%200%20FN-16a34a?style=for-the-badge" alt="XSSMaze server reach: 1016/1016 TP, 0 FP, 0 FN" /></a>
</p>

<h1 align="center">XSSentinel</h1>
<p align="center">
  <strong>A multi-layer, evidence-verifiable XSS detection framework</strong><br/>
  Context-aware reflection · adaptive WAF evasion · DOM taint + browser confirmation · stored XSS · blind OOB · reproducible PoCs
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#capabilities">Capabilities</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#inputs--reports">Inputs &amp; reports</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

XSSentinel is built for **authorized web security testing**. It combines reflected, context-aware, WAF-evading, DOM-taint/browser-verified, stored, and blind-OOB XSS checks in one configurable pipeline, and delivers semantically verified findings with reproducible PoCs and multi-format reports. Runtime dependencies are only `requests`, `beautifulsoup4`, and `lxml`; Python 3.9+ is supported.

> [!WARNING]
> **Use it only on systems you own or are explicitly authorized to test in writing.** Unauthorized scanning may be illegal. The bundled fixtures (`tests/`, `range3/`–`range6/`) bind to loopback only and are meant for local self-tests and regression runs.

## At a glance

| XSSMaze v0.3.0 · server reach | Control-case false positives | Detection pipeline | Report formats |
|:---:|:---:|:---:|:---:|
| **1016 / 1016** TP<br/>0 FP · 0 FN · F1 **1.000** | **0**<br/>28 controls | **6 layers**<br/>L1–L6 individually toggleable | **8 formats**<br/>HTML · JSON · CSV · MD · SARIF · JUnit · Burp · Nuclei |

<sub>Measured on a specific target set, configuration, and date; see [Benchmarks](#benchmarks) for scope and evidence.</sub>

## Demo

<img src="docs/assets/demo-report.png" alt="XSSentinel HTML report preview from the bundled local fixture" width="100%" />

<p align="center">
  <sub>Real HTML report from the bundled vulnerable fixture (<code>tests/demo_scan.py</code>: 29 findings / 11 high / 779 requests) · full sample: <a href="tests/demo_report.html"><code>tests/demo_report.html</code></a></sub>
</p>

## Capabilities

| Capability | What you get |
|---|---|
| **6-layer pipeline** | L1 context-aware reflection probe → L2 adaptive WAF evasion → L3 DOM static/AST taint analysis → L4 stored/second-order confirmation → L5 blind OOB callback confirmation → L6 Playwright real-browser execution confirmation. Layers can be enabled or degraded independently. |
| **Context-aware payload generation** | Recognizes 20+ reflection contexts (HTML elements, attributes, script strings, event handlers, `javascript:` URIs, SVG/MathML, CDATA, template `{{}}`, meta-refresh, HTML comments, etc.) and builds payloads from the characters the filter actually leaves alive. |
| **Adaptive WAF evasion** | On a block, generates variants from 23 transform/encoding families (case mixing, HTML/JS/CSS/UTF-7 entities, comment breaking, null bytes, full-width characters, duplicate attributes, etc.) within a bounded request budget. |
| **Two-stage DOM confirmation** | Static taint analysis plus esprima ESTree AST data-flow tracking; in Playwright mode, dangerous sinks are instrumented with a unique marker and only confirmed as high confidence when the marker actually reaches the sink. |
| **Stored XSS & blind OOB** | Re-visits display pages to confirm persisted execution; supports a self-hosted listener (`--oob self`) and interactsh (`--oob interactsh`), confirming only on beacon receipt. Same-page forms and passive-proxy traffic can feed second-order observation. |
| **Low-noise confirmation & deduplication** | Semantic confirmation (does the token land in a real execution sink, rather than an `html.escape` false positive), dedupe by type/URL/param/context, and confidence reduction/dropping for non-HTML reflections. Each finding can produce a curl command, payload URL, and self-contained HTML PoC. |
| **Many entry points** | Single URL/GET/POST, batch files/stdin, raw HTTP, HAR, OpenAPI/Swagger, Sitemap, Wayback, GraphQL, authenticated crawling, passive proxy (optional HTTPS MITM), and an MCP stdio server. |
| **Engineering-ready output** | HTML / JSON / CSV / Markdown / SARIF 2.1.0 / JUnit / Burp XML / Nuclei templates with severity, CVSS, evidence snippets, and compliance mapping; checkpoint/resume, `--verify-fix`, and `--diff` report comparison. |

## Architecture

```mermaid
flowchart TD
    IN["Input: URL / form / batch / HAR / OpenAPI / Sitemap / passive proxy / MCP"] --> L1["L1 Context-aware reflection probe"]
    IN --> L3["L3 DOM taint / JS AST"]
    IN --> L4["L4 Stored / second-order confirmation"]
    IN --> L5["L5 Blind OOB callback confirmation"]

    L1 --> L2["L2 Adaptive WAF evasion (23 transform families)"]
    L1 --> V["Semantic confirmation + dedupe"]
    L2 --> V
    L3 --> L6["L6 Playwright real-browser confirmation"]
    L6 --> V
    L4 --> V
    L5 --> V

    V --> POC["Finding + reproducible PoC (curl / URL / HTML)"]
    POC --> REP["HTML / JSON / CSV / SARIF / JUnit / Markdown / Burp / Nuclei"]

    classDef input fill:#e0f2fe,stroke:#0284c7,stroke-width:1.5px,color:#0c4a6e
    classDef layer fill:#f1f5f9,stroke:#475569,stroke-width:1.5px,color:#0f172a
    classDef verify fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px,color:#14532d
    classDef output fill:#ede9fe,stroke:#7c3aed,stroke-width:1.5px,color:#4c1d95
    class IN input
    class L1,L2,L3,L4,L5,L6 layer
    class V verify
    class POC,REP output
```

## Installation

**Requirements:** Python 3.9+. Core dependencies are only `requests`, `beautifulsoup4`, and `lxml`; no Node.js or browser is needed for the core install.

```bash
git clone https://github.com/feixingxuerong123/xss.git
cd xss
python -m venv .venv

# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -e .
```

Optional extras:

| Extra | Install | Enables |
|---|---|---|
| Async engine | `pip install -e ".[async]"` | aiohttp dual engine (`--async`) |
| JS AST | `pip install -e ".[ast]"` | esprima ESTree data-flow analysis |
| REST API | `pip install -e ".[api]"` | Flask API service |
| Headless browser | `pip install -e ".[headless]"` + `playwright install chromium` | L6 real-browser confirmation / `--discover` |

Or install them together: `pip install -e ".[async,ast,api,headless]"`. Without Playwright, the DOM layer falls back to static heuristics and the other layers keep working; `--mcp` works with the core install. The DOM engine defaults to Chromium; set `XSSENTINEL_DOM_BROWSER=firefox` or `webkit` to switch engines (`playwright install firefox` / `playwright install webkit`; all three engines are covered by the Windows CI smoke matrix).

## Quick start

```bash
# 1) Single URL: parameters are extracted automatically
python -m xssentinel -u "https://example.com/search?q=test" -o report.html

# 2) POST form / crawling / policy preset
python -m xssentinel -u "https://example.com/comment" -m POST -d "name=x&bio=y"
python -m xssentinel -u "https://example.com/app" -c --scan-policy normal

# 3) Browser confirmation + SARIF report (CI / code scanning platforms)
python -m xssentinel -u "https://example.com/search?q=test" --headless -f sarif -o report.sarif
```

More entry points:

```bash
python -m xssentinel --batch urls.txt -o reports/              # batch URL file
python -m xssentinel --har capture.har -o reports/ -f json     # browser / Burp / ZAP export
python -m xssentinel --openapi openapi.json -o reports/ -f json
python -m xssentinel --passive --proxy-port 8080               # passive proxy scan
python -m xssentinel --mcp                                     # MCP stdio server for LLM agents
```

<img src="docs/assets/terminal-demo.svg" alt="XSSentinel CLI demo against the local fixture" width="100%" />

<p align="center">
  <sub>Actual CLI output against the bundled local fixture <code>tests/vuln_server.py</code> (2026-12-26)</sub>
</p>

Verify the environment locally without touching external targets:

```bash
# Terminal 1: start the loopback-only fixture at http://127.0.0.1:8899
python tests/vuln_server.py

# Terminal 2: layer-by-layer self-test; the /safe control must produce 0 findings
python tests/run_self_test.py
```

## Benchmarks

| Benchmark | Scope and scale | Result | Artifacts |
|---|---|---|---|
| **Third-party XSSMaze v0.3.0** (2026-12-26, Phase 268) | `--reach server`: 1016 server-reachable exploitable cases + 28 controls, 176 categories | **TP 1016 / FN 0 / FP 0**; Precision / Recall / F1 all **1.000**; 865.8s; 1141 reported findings; 0 control false positives | [JSON](benchmark/results/xssmaze_server_20261226_phase268.json) · [per-case TSV](benchmark/results/xssmaze_inv_20261226_phase268.tsv) |
| **Dual-engine full strict gate** (2026-12-28, Phase 275) | 193-case manifest (114 vulnerable / 79 safe), sync + async, serial | sync 193 scored (TP 113 / TN 80); async 183 scored + 10 cross-engine-equivalent SKIP (TP 108 / TN 75); both **FP 0 / FN 0 / ERROR 0** | [sync JSON](benchmark/results/benchmark_20261228_phase275_full_sync.json) · [async JSON](benchmark/results/benchmark_20261228_phase275_full_async.json) |
| **Push CI quick slice** | 64-case stratified slice (one representative per ground-truth × context pair), both engines with `--strict-gate` | sync 64 scored / 0 SKIP; async 63 scored / 1 SKIP; both **FP0 / FN0 / ERROR0** | [manifest](benchmark/manifest.json) · [runner](benchmark/runner.py) |
| **Independent app fixtures** | Range #2 / #4 (React/Vue) / #5 (Lit) / #6 (DOMPurify), both engines | Each fixture must reach 100% / 100% to pass the push gate | [range4/](range4) · [range5/](range5) · [range6/](range6) |

> [!NOTE]
> These numbers are scoped to the listed target set, configuration, and date; they do not claim universal superiority over arbitrary sites or commercial products. The XSSMaze result uses the `server` reach bucket and excludes client-only cases; “1141 reported findings” includes raw report items before deduplication, while scoring follows the official benchmark JSON. Full methodology, historical runs, and per-phase fixes live in [docs/README_FULL.md](docs/README_FULL.md).

### Who it fits

| Need | Fit |
|---|---|
| XSS regression in CI with low false positives, SARIF/JUnit reports, and reproducible PoCs | ✅ Good fit |
| DOM browser confirmation, stored-XSS replay, and blind OOB in one pipeline | ✅ Good fit |
| Scanning driven by HAR / OpenAPI / passive-proxy traffic or an LLM agent (MCP) | ✅ Good fit |
| Rust-level single-host speed or massive URL concurrency | ⚠️ Not the focus (Python implementation, optimized for verifiability and low noise) |
| A general-purpose template ecosystem for every vulnerability class | ⚠️ Use nuclei; XSSentinel can export Nuclei templates |
| Targets you are not authorized to test | ❌ Do not use |

## Inputs & reports

| Input surface | Entry points |
|---|---|
| Single target / form / auth | `-u` `-m` `-d` `-H` `-b`, `--login-*`, `--oauth-*`, `--checkpoint/--resume` |
| Batch and recon | `--batch urls.txt`, `--batch-stdin`, `--raw-request` |
| Traffic and specs | `--har`, `--openapi`, `--sitemap`, `--wayback`, `--gql`, `--passive` |
| Discovery and extensions | `-c/--crawl`, `--discover`, `--headless`, `--mcp`, `--scenarios` |

| Output format | Use |
|---|---|
| HTML / Markdown | Human review and delivery; evidence snippets, PoCs, compliance mapping, filters |
| JSON / CSV | Automation and post-processing |
| SARIF 2.1.0 / JUnit | GitHub Code Scanning, DefectDojo, Jira, or CI test reports |
| Burp XML / Nuclei templates | Import into Burp Suite or turn into replayable templates |

## Documentation

The detailed project documentation is currently maintained in Chinese:

| Document | Contents |
|---|---|
| [README.md](README.md) | 中文主页 |
| [docs/README_FULL.md](docs/README_FULL.md) | Full 36-item capability list, all CLI flags, historical calibration, and per-phase fix log |
| [docs/TESTING_REPORT_2026.md](docs/TESTING_REPORT_2026.md) | 2026 test and verification report |
| [docs/COMPETITORS.md](docs/COMPETITORS.md) | Capability comparison and boundaries versus open-source peers |
| [docs/OPTIMIZATION.md](docs/OPTIMIZATION.md) | Optimization and engineering log |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, batched test gates, fixture regressions, architecture conventions |
| [SECURITY.md](SECURITY.md) | Private vulnerability reporting and authorized-use boundary |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |

## Contributing & license

See [CONTRIBUTING.md](CONTRIBUTING.md) for development, testing, and commit conventions. Report vulnerabilities in XSSentinel itself privately via [SECURITY.md](SECURITY.md), not a public issue. Licensed under the [MIT License](LICENSE); for authorized security testing only.