# 参与开发

围绕 XSSentinel 做开发的实操指引。安装与使用见 [README](README.md);当前迭代
进度与历史决策记录见 [AGENTS.md](AGENTS.md)。

## 开发环境

```bash
git clone https://github.com/feixingxuerong123/xss.git && cd xss
python -m venv .venv && .venv/Scripts/pip install -U pip   # Windows; POSIX 用 .venv/bin/
pip install -e ".[dev,async,ast,headless,api]"
playwright install chromium        # 仅 headless 确认层需要
```

- Python >= 3.9(主套件在 CI 跑 3.11；3.9 / 3.12 有独立 smoke 矩阵)。
- core 仅依赖 requests / beautifulsoup4 / lxml,其余能力全部走 extras,按需安装。

## 测试

单进程裸跑全量 pytest 时，个别长预算文件会互相拖垮；本地全量请用逐文件分批
runner（或显式按文件并行）：

```bash
python tests/run_all_batched.py --quiet   # 全量逐文件门禁(本机约 60-75 分钟)
python -m pytest tests/ -q --ignore=tests/test_benchmark.py --timeout=120 \
  -n 4 --dist loadfile --cov=xssentinel --cov-report=term:skip-covered \
  --cov-fail-under=75                   # 快速全量（等同 CI tests job）
python -m pytest tests/test_report.py -q  # 单文件快速迭代
```

CI 的 `tests` job 使用 xdist 4 worker + `loadfile` 分片（同一文件落在同一
worker，避免固定端口/模块级 fixture 冲突）；`pytest-xdist` 已写入 `dev` extra。

- runner 对每个文件独立 540s 预算(可覆盖),失败/超时才写日志到
  `benchmark/results/regression_logs/<时间戳>/`。
- 全量 sync/async parity 矩阵不在 nightly 的分批 runner 里（Phase 273）：它在
  2-vCPU CI 上 1800s × 2 超时，现由独立 `parity-full` job 以 3 个 shard 并行执行。
  本地可 `XSSENTINEL_PARITY_FULL=1 python -m pytest tests/test_parity_full_matrix.py -q`
  或设 `XSSENTINEL_PARITY_SHARDS=3 XSSENTINEL_PARITY_SHARD=0/1/2` 分片运行；
  `run_all_batched.py` 支持 `--exclude FILE`。
- `tests/test_benchmark.py` 在部分 Windows 机器会挂满 2×540s 预算(安全软件
  间歇性掐 loopback TCP,见 `dev/WEDGE_test_benchmark_20260927.md`);runner
  按失败记账。CI 的干净 runner 上它正常通过——以 CI 为准,本机红灯先判断
  是否为环境伪影(复跑、隔离跑)。
- `pyproject.toml` 已配置 pytest-timeout / rerunfailures(本机 loopback 抖动
  由一次自动重跑吸收;真回归会连续两次失败)。
- xdist `loadfile` 下 worker 崩溃时，`pytest-rerunfailures` 的默认 crash 钩子会
  把整场会话变成 `INTERNALERROR` 并漏报其余用例；`tests/conftest.py` Phase 271
  的 guard 会把它记为一次正常失败并保持非零退出码，本机/CI 出现 `node down`
  时应把它当红灯修。`test_engine_parity_gate.py`（420s）与
  `test_benchmark_fp.py`（360s）用文件级 timeout 覆盖全局 120s，避免重跑掩盖。

## 回归靶场(改判定层必跑)

```bash
python -m benchmark.runner --quick   # 64 例分层切片(每个 ground_truth×context 一条,覆盖全检测面;双引擎口径见 --engine)
python range3/runner.py --engine both    # 异形应用靶场,ground truth 独立撰写
python range4/runner.py --engine both    # React/Vue 真实框架 SPA 靶场(FN/FP/ERROR ⇒ exit 1)
```

改动上下文分类、payload 选择、判定/评分路径时，这些靶场是行为契约；
只改报告 UI / 导出格式时跑 `tests/test_report*.py` 系列即可。CI 额外覆盖
`range5`（Lit）与 `range6`（DOMPurify 净化器）双引擎门禁。

## 架构约定(改代码前必读)

- **scanner.py 已 Mixin 拆分**(主文件 + `scanner_layers` / `scanner_crawl` /
  `scanner_stored`):新增检测能力进对应 Mixin,不要堆回主文件。主文件顶部的
  层模块导入看似 F401,是 Mixin 运行时引用的故意导入,不要"清理"。
- **多步检测优先写场景 DSL**(`scenarios.py`),而非过程式代码。
- **fix_advice.py 数据化**(引擎 + JSON 语料):改修复建议优先改
  `xssentinel/data/fix_advice.json` 语料。
- **HTML 交付物统一走 `core/report_theme.py`**(主报告 / verify-fix / diff /
  benchmark 四处共享):改 UI 改主题模块,不要在报告生成器里内嵌样式拷贝。
- **报告自身的 XSS 安全契约**:所有动态内容必须 `_esc()` 转义;URL 只有
  http(s) 才渲染为链接(`_safe_url`);客户端 JS 全静态、零数据插值。
  `tests/test_report.py` / `test_p23.py` / `test_report_formats.py` 锁住这些,
  改报告必跑。
- 主流程里任何"看起来没用"的调用可能是诚实话术的一部分(scan_status /
  BOUNDED READ / coverage 失败路径),动手前先读注释——这个仓库的注释写的
  都是"为什么",不是"是什么"。

## 仓库约定

- `_` 前缀文件/目录 = 探针 / 日志 / 一次性产物,不入库(根目录与 dev/ 同规)。
- `benchmark/results/*.json` 历史跑分证据保留入库;新的跑分产物自行决定是否提交。
- LLM provider 配置带密钥:**绝不入库**,模板是
  `xssentinel/data/llm_providers.example.json`(运行期状态 `llm_state.json`
  同样被忽略)。
- 提交信息:一行主题说清"什么 + 结果",正文列要点(参考 `git log`)。

## CI

`.github/workflows/ci.yml` 九个 job:

| job | 触发 | 内容 |
|---|---|---|
| tests | push / PR | ruff + 全量 pytest（opt-in 验收门全开，xdist 4 worker 按文件分片）；上传 `coverage.xml`，全仓覆盖率底线 75%（Phase 271 本机基线 80%） |
| acceptance | push / PR | 64 例快速精度矩阵（sync/async 双引擎 `--strict-gate`）+ Range #2 / #4 / #5 / #6 |
| windows-smoke | push / PR | Windows 端口/并发/CLI/打包卫生轻量回归 |
| windows-dom-smoke | push / PR | Windows + 真实 Chromium / Firefox / WebKit 三引擎：async DOM 确认、HTML-unsafe sink、CLI 契约（`XSSENTINEL_DOM_BROWSER=chromium\|firefox\|webkit`） |
| python-matrix | push / PR | Python 3.9 / 3.12 smoke（CLI 契约、打包/NoQA 卫生、核心单测） |
| nuclei-replay | push / PR | 固定 nuclei v3.11.1（SHA-256 校验）+ 3 个 live 回放测试（header / cookie / path 模板必须真实命中本地靶场） |
| benchmark-full | 手动 / 定时 / `v*` 标签 | 完整 193 例双引擎矩阵（sync/async 均 `--strict-gate`） |
| parity-full | 手动 / 定时 / `v*` 标签 | 全量 sync/async parity 矩阵，3 个 shard 各自独立 runner（`XSSENTINEL_PARITY_SHARDS=3`，每个 45 分钟超时） |
| nightly-gate | 每日定时 / 手动 / `v*` 标签 | 全量分批门禁（与本地 `run_all_batched` 同口径，`--exclude test_parity_full_matrix.py`；parity 由独立 job 负责） |
| release-gate | 仅 `v*` 标签 | 汇总以上 9 个 job；全绿才创建 GitHub Release |

`tests`、`acceptance`、`windows-smoke`、`windows-dom-smoke`、`python-matrix`、
`nuclei-replay` 并行；`benchmark-full`、`parity-full`、`nightly-gate` 在
schedule / dispatch / `v*` 标签时并行；PR 需前六项全部绿。nightly 红灯先看是否为已知环境问题。

**发版前全量复跑**：在待发版 commit 上推送 `vX.Y.Z` 标签会自动触发全部 job，
包括完整 benchmark、全量 parity 与 nightly 分批门禁；等 `release-gate`（汇总
全部 9 项）变绿后再创建 GitHub Release。若只是想在打标签前预跑，可在
Actions → CI 手动 `Run workflow`（`workflow_dispatch`），三个全量 job 同样会执行。
