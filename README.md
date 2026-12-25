<div align="center">
  <img src="docs/assets/banner.svg" alt="XSSentinel — Context-aware XSS Detection Framework" width="100%" />
</div>

<p align="center">
  <a href="https://github.com/feixingxuerong123/xss/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/feixingxuerong123/xss/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/feixingxuerong123/xss?style=for-the-badge" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.9+" />
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-1.1.0-2ea44f?style=for-the-badge" alt="version 1.1.0" /></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen?style=for-the-badge" alt="PRs welcome" /></a>
</p>

<h1 align="center">XSSentinel</h1>
<p align="center">
  <strong>多层级、可验证的 XSS 检测框架</strong><br/>
  上下文感知反射探测 · WAF 自适应绕过 · DOM 污点 / 浏览器确认 · 存储型 · 盲打 OOB · 可复现 PoC
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="#核心能力">核心能力</a> ·
  <a href="#实测成绩">实测成绩</a> ·
  <a href="#输入方式与报告">输入与报告</a> ·
  <a href="#文档导航">文档导航</a> ·
  <a href="CONTRIBUTING.md">参与开发</a>
</p>

XSSentinel 面向**获得授权的 Web 安全测试**：把反射型、上下文感知、WAF 绕过、DOM 污点/浏览器确认、存储型与盲打 OOB 整合进同一条可配置流水线，并以语义确认、可复现 PoC 与多格式报告交付可复核的结果。核心运行依赖仅 `requests`、`beautifulsoup4`、`lxml`，支持 Python 3.9+。

> [!WARNING]
> **只对你拥有或已获得书面授权的系统使用。** 未经授权扫描他人系统可能违法。仓库内自带靶场（`tests/`、`range3/`–`range6/`）只监听本地回环地址，仅用于自测与回归。

## 报告与演示

<img src="docs/assets/demo-report.png" alt="XSSentinel HTML 报告预览（本地内置靶场）" width="100%" />

<p align="center">
  <sub>本地内置脆弱靶场的真实 HTML 报告（<code>tests/demo_scan.py</code>：29 findings / 11 high / 779 requests）</sub>
</p>

## 核心能力

- **6 层检测流水线**：L1 上下文感知反射探测 → L2 WAF 自适应绕过 → L3 DOM 静态/AST 污点分析 → L4 存储型/二阶确认 → L5 盲打 OOB 回调确认 → L6 Playwright 真浏览器执行确认；各层可独立启用或降级。
- **上下文感知 + 生成式 payload**：识别 HTML 元素、属性、脚本字符串、事件处理器、`javascript:` URI、SVG/MathML、CDATA、模板 `{{}}`、meta-refresh、HTML 注释等 20+ 种反射上下文；结合反射画像与字符过滤反馈，用存活字符现场构造 payload。
- **WAF 自适应绕过**：命中拦截后按 `core/transform.py` 的 23 类变形/编码家族生成变体（大小写混合、HTML/JS/CSS/UTF-7 实体、注释打断、空字节、全角、重复属性等），并按预算收敛。
- **DOM XSS 双重确认**：静态污点分析之外，支持 esprima ESTree AST 数据流跟踪；Playwright 模式下对危险 sink 插桩并注入唯一标记，标记真实流入 sink 才判为 high confidence。
- **存储型 / 盲打闭环**：存储型注入后回访展示页确认持久化执行；盲打支持自托管监听器（`--oob self`）与 interactsh（`--oob interactsh`），收到 beacon 才确认；同页表单与被动代理流量可自动进入二阶观察。
- **低噪声确认与去重**：语义确认（token 是否落入真实可执行汇聚点，识别 `html.escape` 伪漏洞）+ 发现去重（按 type/URL/param/context）+ 非 HTML 反射降置信/丢弃；每个发现可生成 curl、含 payload URL 与自包含 HTML PoC。
- **多入口，不只单 URL**：单 URL/GET/POST、批量文件/stdin 管道、Raw HTTP 请求、HAR、OpenAPI/Swagger、Sitemap、Wayback、GraphQL、认证感知爬取、被动代理（可选 HTTPS MITM）、MCP stdio server。
- **工程化交付**：HTML / JSON / CSV / Markdown / SARIF 2.1.0 / JUnit / Burp XML / Nuclei 模板；含严重级别、CVSS、证据片段与合规映射；支持断点续扫、`--verify-fix` 修复复测、`--diff` 报告对比。

## 检测架构

```mermaid
flowchart TD
    IN["输入：URL / 批量 / HAR / OpenAPI / Sitemap / 被动代理 / MCP"] --> L1["L1 上下文感知反射探测"]
    IN --> L3["L3 DOM 污点 / JS AST"]
    IN --> L4["L4 存储型 / 二阶"]
    IN --> L5["L5 盲打 OOB 回调确认"]

    L1 --> L2["L2 WAF 自适应绕过（23 类变形）"]
    L1 --> V["语义确认 + 去重"]
    L2 --> V
    L3 --> L6["L6 Playwright 真浏览器确认"]
    L6 --> V
    L4 --> V
    L5 --> V

    V --> POC["Finding + 可复现 PoC（curl / URL / HTML）"]
    POC --> REP["HTML / JSON / CSV / SARIF / JUnit / Markdown / Burp / Nuclei"]
```

## 安装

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

可选扩展（按需安装）：

```bash
pip install -e ".[async,ast,api,headless]"   # 异步引擎 / JS AST / API 服务 / 无头浏览器
playwright install chromium                  # 仅 L6 真浏览器确认需要
```

未安装 Playwright 时，DOM 层自动退化为静态启发式，其余检测层不受影响。核心安装不需要浏览器或 Node.js。

## 快速开始

```bash
# 1) 单 URL：自动从 ?q= 提取参数
python -m xssentinel -u "https://example.com/search?q=test" -o report.html

# 2) POST 表单 / 爬取与策略预设
python -m xssentinel -u "https://example.com/comment" -m POST -d "name=x&bio=y"
python -m xssentinel -u "https://example.com/app" -c --scan-policy normal

# 3) 浏览器确认 + SARIF 报告（接入 CI / 代码扫描平台）
python -m xssentinel -u "https://example.com/search?q=test" --headless -f sarif -o report.sarif
```

更多入口：

```bash
python -m xssentinel --batch urls.txt -o reports/              # 批量 URL 文件
python -m xssentinel --har capture.har -o reports/ -f json     # 浏览器 / Burp / ZAP 导出
python -m xssentinel --openapi openapi.json -o reports/ -f json
python -m xssentinel --passive --proxy-port 8080               # 被动代理扫描
python -m xssentinel --mcp                                     # 暴露给 LLM Agent 的 MCP stdio server
```

<img src="docs/assets/terminal-demo.svg" alt="XSSentinel CLI 本地靶场演示" width="100%" />

<p align="center">
  <sub>CLI 实际输出：本地内置脆弱靶场 <code>tests/vuln_server.py</code>（2026-12-26）</sub>
</p>

不访问外部目标也能验证环境：

```bash
# 终端 1：启动仅监听本地回环的自带靶场 http://127.0.0.1:8899
python tests/vuln_server.py

# 终端 2：逐层自检；/safe 对照必须 0 命中
python tests/run_self_test.py
```

## 实测成绩

| 基准 | 口径与规模 | 结果 | 产物 |
|---|---|---|---|
| **第三方 XSSMaze v0.3.0**（2026-12-26，Phase 268） | `--reach server`，1016 个 server-reachable 可利用用例 + 28 个控制例，176 个类别 | **TP 1016 / FN 0 / FP 0**；Precision / Recall / F1 均为 **1.000**；865.8s；reported findings 1141；控制例 0 误报 | [JSON](benchmark/results/xssmaze_server_20261226_phase268.json) · [逐例 TSV](benchmark/results/xssmaze_inv_20261226_phase268.tsv) |
| **内部回归矩阵** | 193 用例 manifest（114 vulnerable / 79 safe），sync + async 双引擎 | push CI 跑 64 例分层快速切片（两引擎 `--strict-gate`：FP0/FN0/ERROR0） | [manifest](benchmark/manifest.json) · [runner](benchmark/runner.py) |
| **独立应用靶场** | Range #2 / #4（React/Vue）/ #5（Lit）/ #6（DOMPurify）双引擎 | 各靶场要求 100% / 100% 才通过 push 门禁 | [range4/](range4) · [range5/](range5) · [range6/](range6) |

> [!NOTE]
> 上述数字限定于对应的目标集、配置与时间点，不代表对任意真实站点或商业产品的全面超越。XSSMaze 结果是 `server` reach 口径，不包含 client-only 分群；“reported findings 1141” 包含去重前的原始报告项，计分以官方 benchmark JSON 为准。完整标定口径、历史跑分与逐 Phase 修复记录见 [docs/README_FULL.md](docs/README_FULL.md)。

## 输入方式与报告

| 输入面 | 入口 |
|---|---|
| 单目标 / 表单 / 认证 | `-u` `-m` `-d` `-H` `-b`，`--login-*`、`--oauth-*`、`--checkpoint/--resume` |
| 批量与侦察链 | `--batch urls.txt`、`--batch-stdin`、`--raw-request` |
| 流量与契约 | `--har`、`--openapi`、`--sitemap`、`--wayback`、`--gql`、`--passive` |
| 发现与扩展 | `-c/--crawl`、`--discover`、`--headless`、`--mcp`、`--scenarios` |

| 输出格式 | 用途 |
|---|---|
| HTML / Markdown | 人工复核、交付报告；含证据片段、PoC、合规映射与筛选器 |
| JSON / CSV | 自动化处理与二次分析 |
| SARIF 2.1.0 / JUnit | 接入 GitHub Code Scanning、DefectDojo、Jira 或 CI 测试报告 |
| Burp XML / Nuclei 模板 | 导入 Burp Suite 或转成可重放模板 |

## 项目结构

```text
xssentinel/          # 扫描引擎（sync / async、DOM、WAF、OOB、报告）
benchmark/           # 193 用例内部矩阵、外部基准产物与结果
range3/ ~ range6/    # 应用 / React·Vue / Lit / Sanitizer 独立靶场
tests/               # 单元、集成、契约与回归门禁
docs/                # 完整能力清单、竞品对照、优化记录与测试报告
.github/workflows/   # CI / 全量基准 / nightly 门禁
```

## 文档导航

| 文档 | 内容 |
|---|---|
| [docs/README_FULL.md](docs/README_FULL.md) | 完整 36 项能力清单、全部 CLI 参数、历史标定与 Phase 修复记录（原 README 全文归档） |
| [docs/TESTING_REPORT_2026.md](docs/TESTING_REPORT_2026.md) | 2026 测试与验证报告 |
| [docs/COMPETITORS.md](docs/COMPETITORS.md) | 与同类开源工具的能力对照与边界说明 |
| [docs/OPTIMIZATION.md](docs/OPTIMIZATION.md) | 优化与工程改进记录 |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 开发环境、分批测试门禁、靶场回归与架构约定 |
| [SECURITY.md](SECURITY.md) | 扫描器自身漏洞的私密报告渠道与授权使用边界 |
| [CHANGELOG.md](CHANGELOG.md) | 版本变更记录 |
| [AGENTS.md](AGENTS.md) | 迭代决策与实现记录（维护者参考） |

## 贡献与许可

开发、测试与提交约定见 [CONTRIBUTING.md](CONTRIBUTING.md)；发现 XSSentinel 自身的漏洞请按 [SECURITY.md](SECURITY.md) 走私密安全通告，不要公开提交 issue。本项目采用 [MIT License](LICENSE)，仅限授权安全测试用途。