# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 格式;
版本号遵循语义化版本。详细的迭代决策记录见 [AGENTS.md](AGENTS.md)。

## [Unreleased]

### Added

- **Phase 271 测试基建与 CI 门禁加固**:① `tests/conftest.py` 新增
  `_install_rerunfailures_crash_guard()`：xdist `loadfile`/`loadscope` 调度器不
  支持 `mark_test_pending`，worker 崩溃时原本会把整场会话变成 `INTERNALERROR`
  并漏报剩余用例；现在记录为正常失败并保持非零退出码（worksteal/load 仍保留
  重跑行为），`tests/test_xdist_rerun_crash_guard.py` 2 例锁定；②
  `test_engine_parity_gate.py` / `test_benchmark_fp.py` 加文件级 timeout
  420s/360s，避免 4-vCPU CI 上 120s 全局超时把重测试变成静默 rerun；③
  `test_coverage_gate.py` 内层 pytest 加 `-p no:benchmark`，避免本机装有
  pytest-benchmark 时 xdist 警告升级为失败；④ CI `tests` job 增加
  `--cov=xssentinel --cov-report=xml:coverage.xml --cov-fail-under=75` 并上传
  `coverage-xml` artifact（本机 Py3.9 基线 80.35%，21576 statements / 4239
  missed；CLI 子进程代码未计入）；⑤ `benchmark-full` 的 sync/async 全量 193
  例矩阵均改为 `--strict-gate`；⑥ 新增 `windows-dom-smoke`（Windows + 真实
  Chromium：`test_async_dom_live.py`、`test_phase251_htmlunsafe_sinks.py`、
  `test_cli_contract.py`）与 `python-matrix`（Python 3.9 / 3.12 无浏览器 smoke；
  3.9 固定 `ubuntu-22.04`，因 `ubuntu-latest` 已切到 26.04 且 setup-python 无
  3.9 构建）；
  ⑦ CONTRIBUTING 同步 7 job 表与排查说明。

- **Phase 272 Nuclei live 回放纳入 push CI**:新增 `nuclei-replay` job，安装
  固定版本 nuclei `v3.11.1`（校验 SHA-256
  `ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6`），运行
  `tests/test_nuclei_replay_live.py` 3 个 live 回放测试（header / cookie / path
  模板必须真实命中本地 echo 靶场），并加 preflight 断言 binary 存在——此前三个
  用例在所有 runner 上因 `shutil.which("nuclei") is None` 静默跳过；顺带修正
  `ci.yml` 中 benchmark-full 仍写着“未 strict-gate”的过期注释。

- **Phase 273 全量门禁红灯收口（benchmark 夹具/契约、async 非 HTML 对齐、parity
  CI 分片）**:① `benchmark/server.py` 新增 `_strip_tags_safe()`，修复
  `m_case_lower_strip` / `m_null_byte_strip` / `m_clobber_safe` 只删完整标签、
  留下未闭合 `<img ...` 被外层 `</div>` 的 `>` 补全为可执行标签的问题；三个
  "safe" 夹具此前在 Chromium 中真的执行了 `onerror`，被 scanner 正确报成 FP；
  ② `benchmark/manifest.json` 将历史 `pos-jsonct-01`（真实
  `application/json` 响应）改为 `ground_truth=safe` +
  `expect_no_findings=true`，`benchmark/runner.py` 的 safe 评分支持该严格契约，
  锁定 Phase 267“非 HTML 反射直接不报，而非保留 low/low”的现行行为；
  ③ `xssentinel/core/async_scanner_common.py` 新增
  `_non_html_reflection_suppressed()` 并对齐 sync 的 HTML/XML MIME 白名单
  （`text/xml`、`application/xml`），`async_scanner_layers.py` 在 pre-encoded /
  variant / concat / position-shift 四个 yield 点抑制非 HTML 反射（保留
  JavaScript MIME 的 `js_response` JSONP），修复 `/r/jsonct01` 的
  sync/async 分歧并把它放回 `test_engine_parity_gate.py` 双引擎 parity slice；
  ④ `.github/workflows/ci.yml` 新增第 9 个 job `parity-full`（schedule/dispatch，
  3 shard 矩阵、45 分钟超时），`nightly-gate` 不再设
  `XSSENTINEL_PARITY_FULL=1` 并通过 `run_all_batched.py --exclude
  test_parity_full_matrix.py` 排除该文件，消除 2-vCPU runner 上 1800s × 2
  超时拖垮 nightly 的问题；`tests/run_all_batched.py` 新增 `--exclude` 解析；
  ⑤ 新增 `tests/test_phase273_benchmark_contract.py`、
  `tests/test_phase273_ci_parity_split.py`，更新 `test_parity_full_matrix.py`
  的 shard 分区测试、`test_batched_gate_reporting.py` 及 parity mutation 测试；
  ⑥ `test_parity_full_matrix.py` 新增 `_case_engine_kwargs()`，把 manifest
  声明的 `--crawl` / `--audit-xs-leaks` 传给两个引擎（此前 parity 门禁忽略
  `extra_args`，拿 sync 默认的 Phase-259 同页表单发现对比 async 的无 crawl 默认，
  造出 pos-formmine-01 假分歧）；`scanner.py` 在隐藏参数挖掘补全 endpoint 后
  重新执行 Phase-32 签名去重，修复 crawl 同时得到 `/form?` 与 `/form?q=` 时同一
  endpoint 被扫两次、sync 报出两条重复 reflected 的问题；
  CONTRIBUTING 同步 9 job 表。

- **Phase 274 async 默认扫描补齐同页表单/JSON 发现与存储回查（sync
  Phase 259/265/268 对齐）**:① `scanner_crawl.py` 抽出共享纯核心
  `same_page_form_candidates()` / `discover_same_page_json_apis()` 与
  `UNSAFE_FORM_ACTION_RE`，sync 两个发现方法改为调用共享核心，安全过滤、
  同源/scope、危险 action、password/file 字段、hidden-only 表单、深层页 `/`
  action 跳过、跨路径 action 404 预探等规则今后不会在双引擎间漂移；② async
  `_scan_raw` 在 GET 入口页的默认单 URL 扫描中新增 Phase 274 同页链路：
  `_discover_same_page_forms_async()` 复用已获取的入口页 HTML（不再重复 GET
  页面）并用带预算/限速/计数的异步 404 预探过滤跨路径 action；
  `_scan_form_endpoint_async()` 对发现到的 GET/POST 表单端点执行 L1 反射探针
  与 `_crawl_page_layers` 页面层；`_scan_json_endpoint_async()` 临时切换
  `json_body` 载体验证内联 XHR/fetch 或可见文本 `POST JSON` 发现的 API；
  `_try_same_page_form_stored_async()` 以私有临时 aiohttp session 做最多
  2 表单 × 2 字段 × 3 payload 的提交→回访 `verify_semantic` 存储型确认，
  finding 落在查看页、`proof.inject_url` 指向写入 action。因 aiohttp 的
  stdlib CookieJar 在 IP 字面量主机（如 127.0.0.1 本地靶场）会拒绝无 Domain
  的 Set-Cookie，私有 session 使用 `DummyCookieJar` 并显式携带 POST 返回的
  Set-Cookie 到配对的 GET，与 sync `req.clone()` 行为一致；③ 该链路仅在
  非 `--crawl`、GET 入口、非跨文档重定向时运行；发现端点按 sync 规则与已有
  入口签名去重（最多 4 表单 / 4 JSON API），BudgetExhausted/CircuitOpen
  继续向上传播以保持既有早停语义；④ 新增
  `tests/test_phase274_async_same_page_discovery.py`（10 例）覆盖 async 同页
  表单反射、跨路径 405 action 保留、JSON XHR 反射、存储型 roundtrip、safe
  转义对照、logout/password/hidden-only/404 decoy 跳过，以及 sync/async 同页
  表单与 JSON 结果对齐；新增全量异步证据
  `benchmark/results/benchmark_20261228_phase274_full_async.json`。

- **Phase 275 async 补齐 Phase 262-268 L1 参数级回退与 JS 字符串误报修复**:
  ① 新增 `xsssentinel/core/async_scanner_fallbacks.py`（`AsyncParamFallbackMixin`），
  把 sync 的 L1 回退族完整镜像到 async：quote-free JS、8 类编码/解码反射栈
  （fullwidth_angles/fullwidth_markup/triple_url_encode/html_entity_selective/
  b64_url_encode/b64_encode/double_url_encode/b64x2_encode）、unterminated tag、
  bare event attr、filter bypass、CSP `*`/`'self'` external script、JS MIME JSONP
  （`alert\`T\`//` / `alert('T')//`）、HPP first-wins、10 位数字前缀窗口与无字母
  JSFuck；全部候选仍过 `verify_semantic` + `payload_survived` + 非 HTML 抑制；
  ② `async_scanner.py` marker 未反射分支新增 base64(marker)/double-base64/
  前缀/字母剥离探针链，marker 已反射分支新增 `tail_confirmed` 门控，CSP 头
  大小写兼容；`cli_runner.py` 保存入口重复 query pairs（批量 `targets` 扩为
  5 元组并修复结果 shim 解包 `ValueError`）供 HPP 使用；③
  `async_scanner_common.py` 新增 `_read_text()`（`errors="replace"` + 测试替身
  无参回退），修复真实 XSSMaze `decode-level1` / `realworld-encoding-level4`
  非 UTF-8 响应让 strict `.text()` 抛错并被 `except Exception: return` 吞掉、
  整参数探针静默放弃的缺陷；真实靶场 async 复测 18/18 命中；④
  `verifier.py` 新增 `_js_code_state_at()`，JS/JSONP MIME 仅确认 code 状态下的
  danger call，字符串字面量内的 `alert('token')` 不再误报 `js_response`；
  ⑤ 新增 `tests/test_phase275_async_l1_fallbacks.py`（44 例，含正/安全对照与
  非 UTF-8 裸响应 fixture）；`async_scanner_layers.py` 的 `_fire_probe_variants`
  对完全相同的 variant 跨候选去重（消除重复 polyglot 请求，escaped 预算 15≤16），
  `test_async_phase196_hpp_body_parity.py` 桩按 aiohttp 语义对 dict body 做
  `urlencode`；新增全量双引擎证据
  `benchmark/results/benchmark_20261228_phase275_full_async.json` /
  `benchmark_20261228_phase275_full_sync.json`，双引擎 full strict gate 均
  FP0/FN0/ERROR0，parity 3 shard 全绿。

- **Phase 276 GitHub 展示面优化（README / 英文入口 / 视觉素材）**:① 根
  `README.md` 重排首屏：新增中英文切换入口、XSSMaze 实测徽章、四格「一眼看重点」
  指标表、能力说明改为 8 行能力矩阵、Mermaid 架构图加分层配色、安装区补可选扩展
  表、实测成绩表新增 Phase 275 双引擎全量 strict gate 行（sync 193 scored /
  async 183 scored + 10 SKIP，均 FP0/FN0/ERROR0）与「适用边界」选型表；保留
  `64` 例 push 切片表述与所有原始证据链接；② 新增 `README_EN.md` 英文主页，
  与中文首屏结构对齐并注明详细文档以中文维护；③ `docs/assets/banner.svg` 与
  重新生成的 `docs/assets/social-preview.png`（1280×640）把过期版本号 `v1.1.0`
  更新为 `v1.2.0`，社交预览补充 XSSMaze 1016/1016 TP · 0 FP · 0 FN 实测行。
  无功能代码变更。

- **Phase 277 全功能可用性验证与 3 个真实缺陷修复**:① `code_context.code_projection`
  此前把 Svelte 文本节点里的 `{@html ...}` 当普通正文清空，导致
  `/fw-svelte-store` 与 L8 Svelte 用例漏报；新增 `keep_svelte_raw_html` 选项，
  仅在 `framework_xss.detect_framework` 已确认 Svelte 标记时保留文本节点里的
  `{@html ...}` 指令，文档页 `<code>` 示例仍保持静默；② REST API
  `GET /api/v1/metrics` 的 `Response(...)` 调用把 body/headers 位置参数写反，
  所有请求必然 500，改为 `Response.text(...)` 并补 `TestMetricsEndpoint`；
  ③ `--use-flask` 包装层对 `/health`、`/info`、`/metrics` 也强制 `X-API-Key`，
  与默认 stdlib 服务及 metrics 注释约定不一致，改为与 stdlib 相同的三端点免
  鉴权，其余路由仍需 key，并补 Flask/stdlib 对照测试。新增
  `tests/test_phase252_prose_is_not_code.py` 的 Svelte 正/负例与
  `tests/test_p27_api.py` 的 metrics/Flask 回归测试。

- **Phase 278 `--fuzz` 请求预算防饿死主扫描**:`--fuzz` 预检每个候选参数
  发 1 次基线 + 6 次探针（共 7 次请求），此前在 `--max-requests 200` 下
  100 个候选先耗尽共享 `Budget`，异常被 fuzzer 内部吞掉后主扫描 0 请求、
  静默输出 0 findings 且退出码 0。`Budget.remaining()` 现可返回总预算与
  单端点预算的较小剩余值；`cli_runner._fuzz_triage_budget()` 将预检候选
  数限制在剩余预算的一半以内，为正式扫描预留额度，额度不足时显式跳过并
  输出警告，预检中途触发 `BudgetExhausted` 也会打印停止原因。新增
  `tests/test_phase278_fuzz_budget.py` 6 例回归测试。

- **Phase 279 发版前全量复跑机制（`v*` 标签门禁）**:① `.github/workflows/ci.yml`
  的 `push` 新增 `tags: ["v*"]`，使发版标签自动跑完整 CI；`benchmark-full`、
  `parity-full`、`nightly-gate` 的 `if` 条件加入
  `startsWith(github.ref, 'refs/tags/v')`；新增 `release-gate` job 仅对 `v*`
  标签触发并 `needs` 汇总全部 9 个 job，全绿后才允许创建 GitHub Release；
  ② `CONTRIBUTING.md` 补充 CI 触发表与「发版前全量复跑」流程（含
  `workflow_dispatch` 预跑）；③ 新增 `tests/test_ci_release_gate.py` 4 例，
  锁定标签触发、三个全量 job 条件、`release-gate` 依赖集合与文档说明。

- **Phase 280 DOM 引擎跨浏览器支持（Chromium / Firefox / WebKit）**:①
  `xssentinel/core/dom_engine.py` 新增 `dom_browser_name()`，读取环境变量
  `XSSENTINEL_DOM_BROWSER`（默认 `chromium`，可选 `firefox` / `webkit`，
  非法值告警并回退 Chromium）；`get_shared_browser()` 按所选引擎启动并在引擎
  切换时重建线程内共享浏览器，Chromium 继续传 `--no-sandbox`；②
  `.github/workflows/ci.yml` 的 `windows-dom-smoke` 改为
  `[chromium, firefox, webkit]` 三引擎矩阵，安装对应 Playwright 浏览器并在
  对应环境变量下跑 async DOM、HTML-unsafe sink 与 CLI contract；③
  `README.md` / `README_EN.md` / `CONTRIBUTING.md` 补充引擎选择说明；④ 新增
  `tests/test_phase280_dom_browser.py` 5 例（默认值/合法值/非法回退/空值/CI
  矩阵锁定）。

- **Phase 281 严格 WAF 实弹验收（列表型绕过 + 通用型零误报对照）**:新增
  `tests/test_phase281_waf_acceptance.py`，内置本地 `ThreadingHTTPServer`
  两档 WAF：`/list-waf` 只封 `<script`、常见事件名、`javascript:` 与
  `alert(`，存在真实绕过路径，要求 CLI normal policy 在 sync/async 双引擎都
  必须命中；`/generic-waf` 封所有标签、所有 `on*` 属性、`javascript:`、
  `data:text/html` 与 `alert(`，要求双引擎 0 findings（FP 对照）。测试同时
  断言服务端确实观察到了 WAF 拦截与存活标签请求，防止测试空转。

- **Phase 282 DOM 浏览器探测按源裁剪 + 存储型基线单次加载（性能）**:
  ① `xssentinel/core/dom_engine.py` 新增 `dom_probe_sources(html)`：
  无外部脚本时从内联脚本 / 事件属性 / `javascript:` 文本识别页面真正引用的
  DOM 源（hash/search/href/pathname/referrer/cookie/window.name/postMessage），
  `_probes()` 据此只发相关投递通道；静态 `onmouseover="literal"` 这类无源
  页面直接零探测返回，不再空跑 9 通道 ~10s；存在外部脚本或页面 HTML 未知时
  保持全量探测（不降级覆盖）；sync/async 扫描层把已抓取的 `page_html` 传入
  `analyze()`。② 存储型 `scan_stored_dom` 改传 `baseline_only=True`：只按
  精确 `view_url` 加载一次，靠已有 sink hook / `dialog_token` 观察持久化
  payload，不再附带无关源投递探测。③ 新增
  `tests/test_phase282_dom_probe_prune.py` 7 例并更新
  `tests/test_stored_dom.py` 假引擎契约。

### Changed

## [1.2.0] - 2026-12-26

收口自 1.1.0(2026-10-09)以来的 Phase 208–270 工作：XSSMaze 外部基准达到
1016/1016 TP、0 FP、F1 1.000；补齐 XSSMaze 剩余 FN/FP 修复、CSP/JSONP/Cookie/
表单与存储型链路；重做 GitHub 展示面；同时修复 CI 12 个失败用例并把 50+ 分钟
串行门禁拆成并行 job。

### Added

- **Phase 270 CI 修复、并行化与报告截图收口**:① `coverage.LAYERS` 补登记 5 个
  已实际 `touch_layer()` 却从未进入覆盖率表的 layer_id（`L1_key_reflected`、
  `L1_csp_external_script`、`L4_stored_form`、`L9_same_page_forms`、
  `L9_same_page_json`），并同步 `benchmark/layer_coverage.py` 的矩阵映射，修复
  `test_every_touch_layer_id_is_registered`、覆盖率统计漏报与
  `test_coverage_map_covers_every_registered_layer`；② `test_auth_sink_gate.py` /
  `test_stored_e2e_acceptance.py` 在写 CLI JSON 输出前创建 `dev/_js_out`，修复
  fresh clone CI 的 `FileNotFoundError`；③ `test_nuclei_replay_live.py` 恢复
  `_HAS_NUCLEI` skip 条件，未安装 nuclei 的环境不再 3 例误失败；④ CSP gadget 链
  不再把 Phase 267 的 `external_script` 静态判定当作 JSONP gadget 已执行，恢复
  “无浏览器保持沉默、有浏览器由 headless 确认”的契约（sync/async 同步）；
  ⑤ 新增 `_HeadlessExecutor`，async 浏览器确认的 worker 线程退出前在自身线程调用
  `shutdown_thread_browser()`，修复每个 headless async 扫描泄漏一个 Chromium
  进程的问题；⑥ `test_range5.py` 的 live fixture 改为按路径加载
  `range5/server.py`，不再用裸 `from server import`——`test_quick_gate_slice.py`
  导入 `benchmark.runner` 后会在 `sys.modules['server']` 留下 benchmark 的同名
  模块，range5 实测因此起错靶场服务器（正例空扫描、安全孪生假绿）；构造有效性
  测试同时断言响应含 `Range5` 壳页做敏感度锚点；⑦ `tests/demo_scan.py` 的 meta
  补 `requests_attempted` / `requests_failed` / `responses_truncated`，重拍
  `docs/assets/demo-report.png`，报告顶部 `Status: unknown` 改为
  `Status: completed`。
- **Phase 269 GitHub 展示面整理**:根 `README.md` 重做为短首屏门面（banner、统一
  for-the-badge 徽章、一句话定位、报告截图与 CLI 终端演示、核心能力、Mermaid 架构图、
  安装/快速开始、实测成绩表、输入与报告矩阵、文档导航），完整 36 项能力清单与历史
  标定归档到 `docs/README_FULL.md`；新增 `docs/assets/banner.svg`、
  `terminal-demo.svg`、`demo-report.png`（内置靶场真实扫描报告截图）、
  `social-preview.png`；补齐 GitHub Issue 表单（bug / feature / config）与 PR 模板；
  `CONTRIBUTING.md` 修正仓库地址、CI job 说明与 193 例矩阵口径，`SECURITY.md`
  补齐私密安全通告直达链接与支持版本。未改动扫描逻辑与测试判定。
- **Phase 257 覆盖率门禁**:新增 `tests/test_coverage_gate.py`,在临时目录用
  `coverage run` 跑精选快速切片(`test_import_map_xss/test_mxss_verify/
  test_parser_utils/test_sandbox_common/test_sandbox_parser/test_sandbox`),
  对 5 个 core helper 模块强制行覆盖底线:总覆盖 ≥88%,单文件 import_map_xss≥95%、
  mxss_verify≥95%、parser_utils=100%、sandbox_common≥90%、sandbox_parser≥80%。
  本机实测总覆盖 **91%**(100/99/100/96/86),门禁测试耗时 ~5s,随普通 pytest 自动执行。
- **Phase 256 剩余零测试模块补测**:`tests/test_parser_utils.py` 3 例(lxml 优先与缓存、
  lxml 缺失回退 `html.parser`、BeautifulSoup 接受返回值)、
  `tests/test_sandbox_common.py` 8 例(Node 树/属性/repr、Doc、`serialize_text`
  普通/无转义/foreign 行为)、`tests/test_sandbox_parser.py` 14 例
  (`decode_entities` 命名/数字/无分号/非法码点、foreign 属性大小写、
  `_Parser` 的 rawtext/RCDATA/plaintext/void/p 自动闭合/foreignObject 集成点/
  隐式 tbody/comment)。至此评审指出的 5 个零直接测试 core 模块全部有直接测试。
- **Phase 255 测试补测**:新增 `tests/test_import_map_xss.py` 14 例(Import Map 静态
  分析:http 源、跨源、坏 JSON、多 map、module 后置、URL/extra_markers 反射、
  PoC 形态)、`tests/test_mxss_verify.py` 11 例(向量语料契约、静态执行上下文判定、
  event-loop/无浏览器降级、verify_vector_set 接线)、
  `tests/test_socket_close_hygiene.py` 2 例(扫描全部测试的 shutdown/server_close
  配对并带合成样本自检)。
- **测试契约与报告护栏(Phase 254)**:`tests/test_packaging_hygiene.py` 4 例(git 跟踪文件
  密钥形状扫描、example 模板仅占位符、`package-data` 显式白名单、残留 `build/lib` 不得
  含 live 配置);`tests/test_cli_contract.py` 3 例(`--version` / `--help` / 未知参数退出
  码);`tests/test_batched_gate_reporting.py` 3 例(重试文件进入摘要与 `_timings.txt`、
  parity-full 超时预算)。`xssentinel --version` 首次可用(旧行为 exit 2)。
- **CI Windows 轻量回归 job(Phase 254)**:`windows-smoke` 跑 fixture 离线、服务器并发、
  端口卫生、CLI 契约、打包卫生与纯 DOM 探针测试,覆盖 Ubuntu job 看不见的
  backlog / `SO_REUSEADDR` / 固定端口问题。
- **外部效度:采纳第三方 XSS 基准 XSSMaze(Phase 251)** —— `hahwul/xssmaze` v0.3.0(MIT)
  1064 端点 / 175 类别,**分母、对照例、检出契约全部用靶作者自己的** `scripts/benchmark.py`
  (入库为 `dev/xssmaze_benchmark.py`,加来源与许可头,逻辑一字未改),并用它自带的
  `/beacon` **执行神谕**与 `/solutions.json` 答案键。`dev/xssmaze_scan.py` 只做形状桥接
  (我们把 JSON 写文件、契约读 stdout),**不筛不判不改档**;逐例 findings/错误/耗时另落
  `XSSMAZE_INVLOG`,避免"超时没测成"被读成"测过且干净"。本机实测:
  **server 群 1013 例 F1 0.942(P 0.986 / R 0.901),client 群 24 例 R 1.000 / F1 0.787**。
- **stored 管线的 CLI 级验收门(Phase 247,opt-in `XSSENTINEL_STORED_E2E=1`)**:整条
  现代应用 stored 链(写面观测 → 认证桥接 → 多视图 → 浏览器臂)第一次放进产品
  自己的 CLI 里端到端跑通——`stored`/high/proof 指向查看页/`browser-executed`。
  附带**修正 Phase 242 的一个负结果**:写面收割此前只作用于基页,而操作者对
  SPA 指向的是**应用根**、写面在路由上 ⇒ 基页收割完全失明;现在收割范围 =
  基页 + 发现到的路由(前 5 条,每条一次渲染)。

- **基准边界用例 `pos-dom-09`(decode 兄弟页,Phase 228)**:`innerHTML =
  decodeURIComponent(location.hash.slice(1))`——与 pos-dom-01 只差一行,实测档位
  **翻转**:raw-read = Tier-2 投递档(现代 Chromium 在三条投递路径上强制编码
  fragment 里的 `<`),decode 后 = **Tier-1 browser-executed**(html 载波真执行,
  双引擎实测)。这把“pos-dom-01/04/05 的 Tier-2 是浏览器的回答、不是引擎漏检”
  变成矩阵自己锁定的边界(`dev/_p228_decode_premise.py` 前提实验)。矩阵 192 → 193 例。

### Changed

- **CI 拆分与提速(Phase 270)**:原 `tests` job 串行跑 3410 例 pytest（50:44）再加
  64 例双引擎基准与 Range #2/#4/#5/#6，超过 60 分钟上限；现拆为两个并行 job：
  `tests` 只跑 ruff + pytest（`-n 4 --dist loadfile`，同一文件固定落一个 worker，
  `--durations=25` 暴露慢用例），`acceptance` 跑 64 例双引擎 `--strict-gate` 与
  Range #2/#4/#5/#6，预算分别为 45/60 分钟；顶层增加 `permissions: contents: read`，
  push/PR 增加同分支并发取消（schedule 独立分组不受影响）；`dev` extra 新增
  `pytest-xdist>=3.5`。版本号升至 **1.2.0**，README 徽章与 CHANGELOG 同步。
- **CI 门禁环境统一(Phase 254)**:`tests` / `benchmark-full` / `nightly-gate` 全部改用
  `pip install -e ".[dev,async,ast,api,headless]"` + `playwright install chromium
  --with-deps` 并加 preflight(导入 + 真实启动 Chromium,失败即红而不是静默 skip);
  `tests` job 打开 `XSSENTINEL_AUTH_SINK_GATE` / `XSSENTINEL_STORED_E2E` /
  `XSS_DOM_LIVE`,nightly 再打开 `XSSENTINEL_PARITY_FULL`;`requirements.txt` 同步委托
  `headless`,`dev` extra 补 `cryptography>=41.0`。修掉“nightly 没装 Playwright 却在
  声称全量门禁”的盲区。`benchmark-full` 的 strict-gate/基线对比仍未接线(未结)。
- **分批门禁显式报告重试(Phase 254)**:`tests/run_all_batched.py` 在摘要与
  `_timings.txt` 写出 `retried: ...` / `attempts=N`,不再把“重试才过”洗成普通绿色;
  为 nightly 的 `test_parity_full_matrix.py` 增加 1800s 超时预算。
- **`--version` 回归修正(Phase 254)**:`xssentinel --version` 此前是未识别参数(exit 2),
  现在输出 `xssentinel 1.1.0` 并 exit 0。
- **三个 raw-read hash 用例的标签:决定保持 `vulnerable` 不重定(Phase 228)**:
  盘点 113 个 TP 的计分证据强度(85 强 / 23 中 / 5 仅低),确认“仅低档 TP”恰为
  pos-dom-01/04/05(另两个仅低档用例 pos-jsonct-01/pos-xs-01 按其设计本就低档),
  无其他同类。决定不重定标签:被浏览器挡死的是**投递**不是**代码模式**(一行 decode
  重构即变可利用),诚实的输出是引擎的投递档而非沉默;且静态层无法可靠证明“中间没有
  decode”(藏在变量/helper 后),照此降级会在真可执行页面造 FN——**静态给模式、
  运行时给档位**的分工不破(详见 OPTIMIZATION 3.6.8)。三例 manifest note 已记上
  实测档位。

- **SPA hash 路由发现(Phase 209)**:`js_miner.spa_query_params()` /
  `hash_route_urls()` 从应用自己的 bundle 里配对
  `navigate([/route], {queryParams:{…}})` → 产出 `origin/#/route?param=x` 端点
  (上限 12),接线到三条发现路径(sync 静态爬虫、sync SPA 爬虫、async 爬虫);
  端点签名去重把 **fragment 纳入**(否则同 host+path 的 45 条路由塌成 1 条)。
  动因是真实靶场实测:OWASP Juice Shop 20.2.0 上 `-u <origin> -c` 得到 74 端点、
  **0 个带 fragment**,而手工给 `/#/search?q=apple --headless` 11.4s 即拿到
  browser-executed high —— 缺的是可发现性,不是检测能力。
- **真实应用外部效度驱动 `dev/juiceshop_external.py`**:起服 / 表面探针 /
  写面探针 / 扫描矩阵;ground truth 取上游 `challenges.yml`(9 XSS / 69 non-XSS)。
  Phase 200 记的"外部效度需要一个本仓不具备的驱动器"至此结案。
- 新门 35 例(逐文件 `--collect-only` 实测):`tests/test_phase209_template_control.py`(9)、
  `tests/test_phase209_spa_hash_routes.py`(17)、
  `tests/test_phase209_spa_route_delivery.py`(4,**双引擎** × 阳性/safe 孪生,
  真 Chromium + 变异对照)、`tests/test_phase209_accept_encoding.py`(5,含反向对照)。

- **SPA 路由进入 Agent 面与 `--discover`(Phase 210)**:`harvest()` 从渲染后的 DOM 收
  `a[href^="#/"]`,`_normalize_harvest` 新增 `routes`(**fragment 原样保留**,与
  `resource_urls` 相反 —— 剥掉 fragment 就退回 Phase 209 那个"把路由当服务端路径"的错);
  `xssentinel_discover` 的 payload 多一个 `spa_routes` 字段。扫描集按**可探测性排序**
  (fragment 带 query 的路由 > 同源端点 > 无参路由;后者仍返回,只是不占 10 槽预算),
  并让 `--discover` 复用爬取侧的 bundle 矿机,于是
  `xssentinel -u <origin> --discover --headless`(**不带 `-c`**)在真实靶上给出
  `dom_dynamic` high/high **browser-executed**(`#/search?q=`)。
  新增 12 例(纯函数 5 + 真浏览器 1 + 排序 5 + MCP 链 1)+ 排序规则变异对照
  (退回"路由一律靠前" → 5 例里 4 例红)。

### Fixed

- **Phase 268 补齐最后 5 条真实 XSSMaze FN，官方全量 1016/1016 TP / 0 FP / F1 1.000**:
  真实 `hahwul/xssmaze:main` 容器 1068 端点（1016 计分 + 28 controls + 24 client）
  官方 benchmark 实测 **`TP 1016 / FN 0 / FP 0`，precision / recall / f1 = 1.000000，
  865.8s，reported findings 1141**（Phase 267 基线 TP 1011 / FN 5 / FP 0）。
  ① `cookie_xss`：`INJECTABLE_COOKIES` 前 8 个加入 `uid`/`next`，`COOKIE_PAYLOADS`
  增加裸 JS `alert(1)` 与 `javascript:alert(1)`，修 `cookiectx-level2/3`，
  `level4` 转义控制例零检出；② `scanner`：新增无字母 JSFuck 构造
  `_letter_free_alert_js`（`[]()!+` + 数字 token 调用 `alert(<token>)`）与
  `_try_letter_stripped_js`（独立纯数字探针确认 `script_block` 后发 JSFuck），
  修 `jf-xss-level1`；第一遍全量因旧残留长度门槛随机漏 jf（1015/1/0）改为数字探针后
  单例 10/10，第二遍全量 1016/0/0；③ `verifier._external_script_allowed` 支持
  CSP `'self'`（`response_url` 解析相对 src，且要求已有同源 `<script src>` anchor），
  `scanner._try_csp_external_script` 扩到 attr/url_href 并做双/单引号 breakout，
  修 `nonce-level3` 且守住 strict-CSP 空页 FP 守卫，`nonce-level2` 控制例仍静默；
  ④ `scanner_crawl._try_same_page_form_stored` 用私有会话 clone 提交同页 POST 表单并
  回访原页面确认 stored 渲染，修 `modern-bypass-level1`，finding 落在预览页、
  proof.inject_url 指向保存接口；⑤ `dev/xssmaze_batch_scan.py` 增加超时自动重试一次
  （`XSSMAZE_RETRY_TIMEOUT=90`、`XSSMAZE_RETRIES=1`），本次 4 条首试超时端点全部恢复。
  新增 `tests/test_phase268_xssmaze_remaining_fns.py`（11 passed in 12.47s）；
  28 条真实 controls 复测 0 检出；13 个相关测试文件 212 passed in 463.49s；
  `ruff check .` 通过。async engine 未同步本轮改动；未 push。
- **Phase 267 真实 XSSMaze 容器闭环：过滤器绕过回退 / JSONP / CSP 外部脚本 / 控制例 FP 清零**:
  官方 `hahwul/xssmaze:main` 容器全量复跑（1068 端点 / 1016 计分），相对 Phase 266
  基线 `TP 987 / FN 29 / FP 13` 修到有效口径 **`TP 1011 / FN 5 / FP 0`**
  （precision 1.000000 / recall 0.995079 / f1 0.997533；+24 TP、−24 FN、−13 FP）。
  ① `scanner` 过滤器/上下文回退：`fullwidth_angles` NFKC、swapcase/uppercase、
  `--!>` 注释闭合、无引号 `alert`/`script_throw_alert`、NUL/100 字节窗口 padding、
  `iframe srcdoc` 实体、嵌套 `javascript:`/`alert`、attrname breakout、HPP first-wins
  （新增 `_try_filter_bypass_fallbacks` / `_try_csp_external_script` /
  `_try_prefix_window_payload` / `_try_hpp_first_wins`；`cli_runner` 保存入口重复
  query pairs 供 HPP）；② JSONP/JS MIME：`verifier` 支持 `application/javascript`
  的 `alert\`tok\`` / `alert('tok')` 与 JSONP 包装形态；`_record` 信任
  `js_response` 确认，新增 `_try_js_mime_jsonp`；③ `_record` 丢弃
  `application/json` / `text/plain` 等非 HTML 反射（4 个控制例 FP 归零），放行
  XML 并恢复 `ctype-level1`；`scanner_layers._scan_polyglot` 跳过非 HTML；
  `verifier` 的 meta CSP 只约束反射点之后、external script 按 CSP source list
  判定；④ `dom` 只在真实 start tag 匹配 handler/uri（修 `stored-level2` FP），
  SINKS 补 `innerText=` / `execCommand('insertHTML'` / `Object.assign(location` /
  `location.assign|replace` / 动态 `import(`；⑤ `scanner_crawl` 跨路径 form
  预探 404 跳过、可见文本 `POST JSON {...}` 发现、跨文档重定向清缓存并跳过
  表单/JSON 发现（`is_cross_document_redirect` 改传带 params 完整 URL，修
  `multipart-level1` 回归，同时消除 redirect 控制例把 `/` 误当入口扫描的 FP）。
  新增 `tests/test_phase267_xssmaze_filter_bypasses.py`（28 passed in 34.11s）；
  `test_redteam_independent.py` JSON 反射改断言静默（15 passed）；
  `test_xssmaze_control_fp.py` JSON/plain 控制例改零检出；
  `test_engine_parity_gate.py` 移除 `/r/jsonct01` parity slice 并记录 sync/async
  非 HTML 分歧；定向回归 50 passed，批 B 153 passed in 279.74s，`ruff` 通过。
  全量批 8 workers 1109.5s 中 10 个慢端点遇瞬时单 URL 超时，原始 JSON 记录
  `TP 1001 / FN 15 / FP 0`（无 FP）；10 条超时端点另批 8 workers 23.3s 复测
  全部命中，有效口径计入 TP，不把超时当漏送。剩余 5 条真实 FN：
  `cookiectx-level2/3`、`jf-xss-level1`、`modern-bypass-level1`、`nonce-level3`。
  async engine 未同步本轮过滤器/JS MIME/XML 改动；未 push。
- **Phase 266 `<noscript>` 原始文本突破 / 事件属性过滤绕过 server FN 修复**:
  ① `reflection_profile` 将 `noscript` 纳入 `RCDATA_TAGS`，`breakout_prefix`
  返回大写 `</NOSCRIPT>`，`surface_rcdata_breakouts` /
  `surface_rcdata_breakout_strs` 前置固定突破 payload
  `</NOSCRIPT><img src=x onerror=alert(1)>` 与 svg 形态，修掉
  `noscript-level1/3/4`（level3 只删精确小写 `</noscript>` 一次，大写闭合
  绕过；level4 的 `<meta refresh>` 位于 raw text 中本就不执行，固定 img 标签
  在关闭 noscript 后执行）；② `scanner` 新增 `_EVENT_ATTR_FALLBACKS` +
  `_try_event_attr_fallbacks`，当标记位于打开的标签内部（`<div REFLECTION>`）
  且常规候选失败后，有界补发 `ondblclick` / `onpointerover` /
  `ononclickclick` 三个裸事件属性，修掉 `eventhandler-xss-level3/4`；
  对单遍 denylist 把 `ononclickclick` 重整为 `onclick` 的 level5，存活校验
  只接受精确重整后的 `onclick` 形态并记录 `denylist_rejoin` transform，修掉
  `eventhandler-xss-level5`。新增
  `tests/test_phase266_noscript_and_event_attrs.py`（12 passed in 22.50s，含
  noscript 检测/突破单测、3 个 noscript 正例、3 个事件属性正例、5 个转义
  对照及 rejoin transform 断言）；CLI 黑盒冒烟 8/8；回归批 A 16/16 文件
  green in 181s、批 B 5/5 文件 green in 342s（`test_parity_full_matrix.py`
  opt-in skipped 1），`ruff check .` 通过。noscript 固定突破
  同步/异步共用 helper；事件属性回退只改同步引擎；真实 XSSMaze 容器未重跑。
- **Phase 265 JSON POST XHR 同页发现 server FN 修复**:
  XSSMaze `postmethod-level1..6` 的 GET 侧都只渲染表单，其中 level1/2/4/5/6
  已由 Phase 259 的同页表单发现覆盖；level3 的 `<form>` 没有 action/method，
  内联 JS 另起 `XMLHttpRequest.open('POST', ...)`、设置
  `Content-Type: application/json` 并 `JSON.stringify({query: ...})` 提交，
  普通表单回退和 GET 扫描都到不了 `env.params.json`。① `js_miner` 新增有界
  `extract_json_post_endpoints` 识别 XHR/fetch/axios 的 JSON POST 调用并提取
  顶层 key（支持表单字段名兜底）；② `scanner_crawl._discover_same_page_forms`
  缓存入口页 HTML/最终 URL，新增 `_discover_same_page_json_apis` 复用缓存，
  限制同源/scope、跳过危险路径与密码/文件字段，最多 4 个接口 × 3 个 key；
  ③ `scanner.scan_target` 在常规端点扫描后通过 `_scan_json_endpoint` 临时
  启用既有 Phase 46 `json_body` 载体并恢复，不改请求体编码路径。
  新增 `tests/test_phase265_json_post_form_discovery.py`（11 passed in 14.77s，
  含 4 个纯函数/安全过滤单测、6 个 postmethod 正例与 level3 转义对照）；
  CLI 黑盒冒烟 3/3（level1/level3 命中、level3-safe 零检出）；回归批 A
  15/15 文件 green in 139s、批 B 5/5 文件 green in 327s
  （`test_parity_full_matrix.py` opt-in skipped 1），`ruff check .` 通过。
  本轮只改同步引擎；真实 XSSMaze 容器未重跑（缺镜像），不写成实测提分。
- **Phase 264 标签未闭合 / 双重解码 server FN 修复**:
  ① `scanner._UNTERMINATED_TAG_PAYLOADS` + `_try_unterminated_tag` 在
  `html_element` 主候选与编码回退都失败后，补发带尾随空格的未闭合标签
  `<img src=x onerror=alert(1) ` / `<svg onload=alert(1) `，利用单遍
  `<[^>]+>` 只删除完整标签、由页面后续 `</div>` 补 `>`，修掉
  `edgefilter-level2`（仍走 `verify_semantic` + `payload_survived` 双确认）；
  ② `_try_encoded_reflection` 追加 `double_url_encode` 链，修掉服务端
  框架一次 + handler 两次 URL 解码的 `decode-level3`；③ 无反射分支追加
  `base64(base64(marker))` 探测，编码回退追加 `b64x2_encode` 链，修掉
  双重 Base64 的 `decode-level4`；本地同形 fixture 同时验证
  `decode-level1` / `dblenc-level3` 已由 Phase 263 的单层 Base64 回退覆盖。
  新增 `tests/test_phase264_edgefilter_unterminated_tag.py`（10 passed in
  18.30s，含 5 个正例、5 个转义对照与 transform 断言）；CLI 黑盒冒烟 5/5
  命中对应 transform；回归批 A 14/14 文件 green in 118s、批 B 5/5 文件 green
  in 339s（`test_parity_full_matrix.py` opt-in skipped 1），`ruff check .` 通过。
  本轮只改同步引擎；真实 XSSMaze 容器未重跑（缺镜像），不写成实测提分。
- **Phase 263 realworld-encoding 多重解码 server FN 修复**:
  ① `verifier._survival_candidates` 扩展为最多 4 轮 URL 解码、Base64 后再
  URL 解码、HTML 实体反转义与 Unicode NFKC 归一化候选，避免服务端正确还原
  payload 后又被 `payload_survived` 误拒；② `scanner._fullwidth_markup` 只转
  标点保留 token，`_try_encoded_reflection` 在 markup 上下文追加有界回退：
  全角标点、三层 URL 编码、选择性 HTML 实体（`& < > " '`）、Base64+URL 与
  纯 Base64；③ 无反射分支追加 `base64(marker)` 探测，覆盖原始值不像容器的
  无条件解码端点。修掉 `realworld-encoding-level1/2/3/4`。
  新增 `tests/test_phase263_realworld_encoding_decodes.py`（9 passed in 19.31s，
  含 4 个同形 endpoint、4 个转义对照与存活解码候选单测）；CLI 黑盒冒烟 4/4
  命中对应 transform；回归批 A 13/13 文件 green in 101s、批 B 5/5 文件 green
  in 334s（含 engine parity gate，`test_parity_full_matrix.py` opt-in skipped 1），
  `ruff check .` 通过。本轮只改同步引擎；真实 XSSMaze 容器未重跑（缺镜像），
  不写成实测提分。
- **Phase 262 JS 字符串 / 模板 / 脚本标签突破 server FN 修复**:
  ① `verifier.mark` 新增无引号 `style="regex"` 标记 `alert(/token/)`，避免服务端
  转义 / 剥离 `'`/`"` 时把 `alert('token')` 改写成非法 JS 或触发
  `payload_survived` 不匹配；② `scanner._try_quote_free_js` 在主候选失败后对
  `script_string_sq` / `script_string_dq` / `script_template` / `script_block`
  做有界无引号重试（`</script><script>alert(1)</script>`、`\';alert(1)//`、
  `${alert(1)}`、`` `;alert(1)// ``、`alert(1)`），修掉 `jsescape-level2/3`、
  `realworld-level7`、`realworld-encoding-level8`、`edgefilter-level5`；
  ③ `data/payloads.json` 补入 `js-009`–`js-011`、`tpl-008`–`tpl-009`。
  新增 `tests/test_phase262_js_context_and_script_breakout.py`（6 passed in 15.46s，
  含 5 个同形 endpoint 与转义对照）；CLI 黑盒冒烟 5/5 命中 `quote_free_stamp`；
  回归批 A 12/12 文件 green in 99s、批 B 5/5 文件 green in 324s（含 engine parity
  gate，`test_parity_full_matrix.py` opt-in skipped 1），`ruff check .` 通过。
  本轮只改同步引擎；真实 XSSMaze 容器未重跑（缺镜像），不写成实测提分。
- **Phase 261 30 字符截断与参数名反射 server FN 修复**:
  ① `_try_payload` 在响应回显 payload 前缀但缺少完整 token 时识别为截断反射，常规候选
  全部失败后补发恰好 30 字符的 `<svg/onload=alert('xssv_xxx')>` 紧凑 payload，保留
  `verify_semantic` + `payload_survived` 双确认，修掉 `realworld-level3` /
  `truncation-level4`；`verifier.payload_survived` 支持 3–8 位 hex token 并按原宽度
  匹配；
  ② `scan_endpoint` 在值探针零命中时调用 `_scan_param_key_xss`，追加一个带标记
  payload 的合成参数 key，修掉只回显参数名的 `realworld-level5`，finding 记为
  `(key:<原名>)`；同步补齐 `_record` headless 回放、`poc.build_poc` 与
  `verify_fix._replay_request` 的 key 槽位支持。
  新增 `tests/test_phase261_truncation_and_key_reflection.py`（7 passed in 6.69s，含
  两个截断端点、参数 key 端点、转义对照与 key PoC）；回归批 A 10/10 文件 green in
  77s、批 B 5/5 文件 green in 326s（含 engine parity gate，`test_parity_full_matrix.py`
  opt-in skipped 1），`ruff check .` 通过。本轮只改同步引擎；真实 XSSMaze 容器未重跑
  （缺镜像），不写成实测提分。
- **Phase 260 XSSMaze header 族 5 个 server FN 根因修复**:
  ① `header_xss.INJECTABLE_HEADERS` 追加 `Accept` / `Authorization` / `X-Debug`
  （列表末尾追加，保留 True-Client-IP 的 index-6 契约），补齐 header-level3 /
  multipart-level3 / headerinj-level6 的反射载体；
  ② `_scan_header_xss` 改为先发基线 `<svg/onload=alert('token')>`，仅当 token
  确实反射但未确认时再遍历上下文 payload（HTML 注释闭合 `--><svg...><!--`、属性闭合
  `"><svg...>`、JS 字符串闭合等），修掉 headerinj-level3 注释内反射与
  headerinj-level5 `<span lang>` 属性内反射；未反射 header 仍只花 1 次请求；
  ③ GET 头探测 URL 现在携带端点 `params`，修掉 `headerinj-level6` 只在 `?debug=1`
  时反射 X-Debug 却因丢参永不命中的问题；
  ④ `header_xss.analyze_response` 上下文分类改用调用方真实 marker（不再硬编码
  `xsssentinel`），属性上下文兼容单/双引号包裹。
  新增 `tests/test_phase260_header_context_probes.py`（8 passed in 8.24s，含 5 个
  XSSMaze 同形 endpoint、X-Debug 参数断言与转义对照）；CLI 黑盒冒烟确认
  `headerinj-level6?debug=1` 命中 `header_xss / (header:X-Debug)`（58 requests）；
  相关回归 9/9 文件 green in 126s（retried none，skipped 0），`ruff check .` 通过。
  真实 XSSMaze 容器未重跑（缺镜像），不把预期 5 条恢复写成实测。
- **Phase 259 XSSMaze server 漏报三类根因修复**:
  ① `path_xss.build_test_url` 改为替换最后一个完整 path 段，修掉
  `/path/level1/a` 中段名 `a` 命中祖先 `/path` 的替换错误（path-level1..4 同源根因）；
  ② `Scanner.scan_target` 在未开 `--crawl` 时新增有界同页表单发现
  （`CrawlMixin._discover_same_page_forms`，最多 4 个同源表单，跳过 logout/delete/
  pay/reset 等动作与 password/file 字段，且仅取有可见输入的表单），自动填写并扫描
  GET/POST form，覆盖 stored / storedpat / headless-generator / post / multipart 写面；
  ③ `_scan_param` 在精确 marker 未命中时做大小写不敏感回退并提取实际回显拼写，修掉
  capitalize-first / titlecase-words 目标提前返回“未反射”的漏报。
  新增 `tests/test_phase259_path_and_same_page_forms.py`（11 passed in 10.91s，含 path
  单测、path-level1、stored/storedpat/headless-generator 表单、stored-level2 过滤对照、
  危险/密码表单不提交、casemanip-level2/6）；相关回归 29 个文件分批全绿（12 文件 309s /
  8 文件 78s / 8 文件 224s + `test_benchmark_fp.py` 23s），`ruff check .` 通过；
  `test_parity_full_matrix.py` 因 opt-in 条件跳过 1 例。本地复刻 12 个 XSSMaze 样本
  均检出，真实 XSSMaze 容器未重跑（缺镜像），不写成实测提分。
- **Phase 258 XSSMaze 控制例三类误报根因修复**:
  ① 跨文档重定向误归属:新增 `document_kind.is_cross_document_redirect`,sync/async
  在 GET 跟随 302 落到另一文档后不再分析落地页并把 DOM/框架/Trusted Types/
  postMessage/WebSocket 结论记到原 URL 上,请求探针层仍照常扫原端点;对同文档
  的尾斜杠/参数排序/强制 http→https 升级不做误判。
  ② CSP 感知:`csp.analyze` 不再把单独 `'unsafe-eval'` 当成可注入内联脚本的
  CSP 绕过(必须已有内联执行面);新增 `csp.inline_scripts_blocked` 与
  `csp.page_js_inert`;`mutation_xss` / 静态 DOM 在严格内联策略下不再对死代码
  报 high/medium,`postMessage` / `framework` / `websocket` / `trusted_types`
  在严格内联且无外部 `<script src>` 的页面上不再报静态 XSS。
  ③ DOM/clobber/WebSocket 启发式收敛:`<img id=x>.src = ...` 不再按可执行
  DOM sink 报 `dom`;没有 source 的裸 sink 猜测不再报 `dom`;`dom_clobber` 的
  JS 引用排除 `window.addEventListener` 等原生 API 且仅在页面有可执行脚本时判;
  `websocket_xss` 不再把 `window.addEventListener('message', ...)` 误判为
  WebSocket handler。
  新增 `tests/test_xssmaze_control_fp.py`(9 个非 XSS 控制例 + JSON/text 口径 +
  async 对照 = 11 passed in 23.73s)与 `tests/test_phase258_control_fp_unit.py`
  (9 passed in 0.63s);相关回归批 39/39 文件 green in 294s, retried none。
- **Phase 257 补测时发现并修复的两个 helper 缺陷**:
  ① `mxss_verify.verify_mutation` 成功取得浏览器 page 后从未把
  `out["available"]` 置 True(成功路径也误报 available=False),且 dangerous
  分支末尾用泛化 detail 覆盖了带 exec_nodes 的具体说明;现成功 new_page 后置
  `available=True`,仅在无 detail 时写泛化说明。新增 7 例 fake-browser 测试覆盖
  成功/危险上下文/rounds=0/缺 serialized/evaluate 异常/new_page 异常/close 异常。
  ② `import_map_xss.analyze_page` 遇到合法 JSON 但 `imports`/`scopes` 为非 dict
  类型时会在 `.items()` 崩溃;现做类型收敛为空 dict。新增空 page_url 跨源、
  非字符串条目、畸形 scopes、坏 query/extra_markers 等边界测试(import_map_xss
  覆盖率 100%)。
- **固定端口与静默跳过清理(Phase 256)**:
  ① `test_fixes.py` 原来依赖 127.0.0.1:8899 的外部 `vuln_server.py`,不在跑时 3 条
  测试直接 `return` 被 pytest 记为 passed(空绿);现用 `setup_module` 启动
  `vuln_server.H` 于 port 0 并 teardown 关闭,3 条测试改为断言 `BASE` 已设置;
  ② `test_redteam_independent.py` 的固定 `PORT=18991` 候选循环改为 port 0 单次绑定。
  复验:test_fixes.py 7 passed in 3.3s(脚本模式 17 passed, 0 failed);
  test_redteam_independent.py 15 passed in 45.4s。仓库测试中已无字面量非零端口
  绑定 `HTTPServer(("127.0.0.1", N))`。
- **测试监听 socket 清理债与零直接测试模块(Phase 255)**:
  ① 44 个测试文件中 91 处 `.shutdown()` 后补上紧邻的 `.server_close()`;7 处
  `StdlibServer` 包装类(shutdown 内部已关闭 httpd)以 `# socket-closed-by-wrapper`
  显式豁免;`test_benchmark_fp.py` 模块夹具由固定 18877 改为 port 0 绑定;
  ② `mxss_verify.marker_in_exec_context` 静态回退改用标签+属性 tokenizer:修掉旧
  URI 正则因排除引号导致 `href="javascript:alert('MARK')"` 永不命中的假阴性，以及
  把 `alt="x onerror=..."` 文本误判为 live handler 的假阳性;与
  `verifier._marker_in_exec_context` 语义对齐。复验:新 3 文件 27 passed;
  32 个改动测试文件 batched 复验 `32/32 green in 945s`、`retried: none`、
  test_auth_sink_gate.py 3 skipped(opt-in);另 11 个高债务文件单独复验通过
  (passive_proxy 50、auth 22、spa_write_faces 11、async_pipeline 15、
  csp_nonce_async_parity 3、p27_api 87、api_ai_report 26、spa_stored_persistence 3、
  second_order_browser_view 3、vuln_server_concurrency 6、stored_e2e 3 skipped)。
- **测试基建去 CDN/端口/backlog 抖动(Phase 253,无扫描器代码改动)**:
  ① `benchmark/server.py` 的 `/dom/jquery-html` 原先从 `code.jquery.com` 拉 jQuery,CDN
  到达时刻会让 `DynamicDomAnalyzer.analyze()` 的 probe 命中数变化(2026-12-24 全量门禁
  attempt 0:sync 2 vs async 4,重试才过);现改为同源 `GET /vendor/jquery.min.js` 提供仓内
  已入库的 jQuery 3.7.1,`manifest.json` 的 pos-dom-05 note 同步,新增离线夹具回归;
  ② `test_dom_engine_probe_urls.py` 的 live 夹具改用 ephemeral port 并在 `finally`
  `server_close()`(旧实现固定 8973 且漏关监听 socket,共享进程下后两条 live 测试被旧
  handler 404);③ `test_vuln_server_concurrency.py` 的 16 线程 Barrier burst 改用
  `request_queue_size=64` 的 `_BurstServer`,消除默认 backlog=5 造成的
  `RemoteDisconnected` 瞬时红。复验:DOM parity 单测 1 passed(242.5s)、同端点 3 轮
  sync/async 均相等(各 4 条);`XSS_DOM_LIVE=1` 34 passed、opt-in auth/stored 6 passed;
  全量门禁(改动前)208/208 绿、12 条 opt-in 跳过。
- **2024 原生 HTML 解析 sink 补齐(Phase 251)**:`Element.setHTMLUnsafe` /
  `ShadowRoot.setHTMLUnsafe` / 静态 `Document.parseHTMLUnsafe` 此前在全仓**任何表里都不存在**,
  导致 XSSMaze `htmlunsafe` level1/2/5 被判 FN(client 群 2 FN 全部此因)。静态 `dom.SINKS`
  与浏览器 `_init_script` 各补三处 hook(方法型,marker 以实参抵达),补后六级全部
  `dom_dynamic high / browser-executed`,client 群 recall **0.917 → 1.000**。
  **同时推翻 Phase 197 的一条旧账**:它记 `document.parseHTMLUnsafe + append -> does NOT
  execute` 并据此拒绝加该 sink;两头核对(浏览器 `typeof` + 靶源码)发现探针有两处构造错误
  (该方法是 Document 的**静态**方法,`document.parseHTMLUnsafe` 为 `undefined`;
  `...doc` 展开 Document 必然 TypeError)——**它从未成功调用过被测 API,所以什么都没测到**。
  新门 `tests/test_phase251_htmlunsafe_sinks.py` 7 例含反向对照(`append(...doc)` 必须只算
  投递档,防"更正"翻成另一个方向的错)与变异反证(摘掉 hook 即红)。
- **HTML 报告补上查看页 URL(Phase 250)**:stored/second-order 的载荷执行在
  **查看页**而非注入 URL,复现需要它;此前只有 JSON 导出带
  `proof["viewer_url"]`,HTML 汇只顺带出现在自由文本里。现在详情列固定渲染
  一行 `viewer (where the payload executed)`(escape-first),无 viewer 时不留空行。

- **交付面一致性:浏览器证据统一到 `headless` 键(Phase 249)**:second-order 的
  浏览器确认此前放在私有键 `browser_evidence` 下,报告汇总表只读 `headless`
  ——于是一行"浏览器已确认"的 finding 在汇总里写着"未做浏览器检查"(证据文本
  本身经 `detail` 仍可达所有格式,先量过)。现在同一份证据同一个键,并补
  `evidence_class=browser-executed`;契约测试三例含反证(旧私有键 ⇒ 行显示
  "no browser check")。

- **浏览器臂伸到 second-order 层(Phase 246)**:与 stored 同一个盲区、同一套修法
  ——`check_viewers` 判响应文本,而 SPA 查看页的存储值由客户端渲染,HTML 里
  根本没有它。现在渲染每个查看页**一次**,只问"**我们**的 token 有没有在那里
  执行";"只是出现在 DOM 里"不算执行、不报告。finding 带
  `context=browser_render` 与 `browser_evidence`(证据契约与 stored 一致)。

- **stored 浏览器臂的成本上界(Phase 245)**:浏览器渲染原在变体循环内,默认语料
  × 8 条视图 ⇒ 单个写面一次往返超过 20 分钟。现在**注入循环结束后每视图只渲染
  一次**,一次判全部 token(命中即精确 attribution)。实测同一组合:
  **>20 分钟 → 16.6 秒 / 9 次渲染**(视图封顶 9)。成本上界已做成常驻用例,
  含变异反证。

- **stored 确认新增浏览器臂,SPA 视图不再是盲区(Phase 244)**:跨页确认此前
  是纯 HTML 判定,而现代应用把存储值**客户端渲染**——那份 HTML 里根本没有它,
  于是"上一轮刚学会访问的路由"恰恰是确认看不见的。`verify_token_in_browser`
  渲染视图并严格区分两档:**`fired`**(dialog 带着我们的 token ⇒ 执行)与
  **`rendered`**(token 在活 DOM 里但没弹 ⇒ 只是投递)。**只有 fired 转
  finding**,否则任何把输入回显进文本节点的应用都会变成 stored 发现。
  浏览器确认的证据会进 finding 的 `headless` 字段,分级机制据此给档。

- **stored 的持久性改为跨页证明(Phase 243)**:SPA 写面往返此前把视图页设成
  写面自己,在 SPA 上答案**永远**是 medium 的"同会话自视"——那是关于"我们恰好
  看了哪里"的证据,不是关于应用的证据。`scan_stored` 增 `extra_view_urls`
  (去重、封顶 9):注入后依次访问候选视图,**首个渲染出 token 的页面即持久性
  证人**(high 置信,proof 记录该视图);`--discover` 发现的哈希路由自动作为
  候选视图传入。门含反证:转义的查看页**一条 finding 都不出**。

- **写面发现的按钮选择更安全(Phase 242)**:当页面真正的提交按钮不可用
  (实测 Juice Shop `/#/forgot-password` 的 `Change` 因多步挑战而 disabled),
  选择器会退而点击一个**无名图标按钮**——毫无产出,且无名图标可能是破坏性
  图标。现在无名控件记 0 分(除非它是 `type=submit` 且在 `<form>` 内)并设
  最低分 5:没有达标候选就**不点**。Material **ligature** 按钮
  (`<span>send</span>`,textContent 即 "send")仍是正当提交,照点不误杀。

- **SPA 写面发现(`--spa-write-faces`,Phase 241)**:现代 SPA 的表单没有
  `action` 属性——写请求由组件代码发出,于是整个 stored 家族在现代应用上
  从不启动(实测:Juice Shop 60 端点里 **L4_stored 运行 0 次**)。新开关让
  扫描器**驱动页面自己的 UI**(按字段标识填 marker、点一个最像提交的按钮,
  否决 delete/logout/reset/cancel),把 **body 含 marker 的请求**当作
  **观测到的写面**(method/url/field/encoding),再对它们跑 stored 往返。
  **opt-in**:点击真实 UI 有副作用,默认关闭。验收:同一靶上 L4_stored
  由 0 次变为 1 次运行、零假阳性;离线门 9 例含否决词表/opt-out/归属解析
  与变异反证。
- **顺带修复:Phase 196 的名字收割对现代应用是瞎的**(它只选 `[name]`,
  而实测 Juice Shop 4 个控件 **0 个带 name**)。现在 `name` →
  `formcontrolname` → `id` 三级,框架生成的 id(mat-/cdk-/ng-/input-)
  不进词表。

- **auth-aware 浏览器桥接补上确认层(Phase 237,236 量出的缺口的修复)**:
  `verify_headless`(逐 finding 的浏览器确认)现在接受 `auth_local_storage`
  并以 origin-scoped init script 种子——此前登录态反射 sink 的确认页面
  仍按匿名视图渲染(Phase 236 实测 localStorage.token=None)。DOM 引擎侧
  的同款管线(Phase 150 的 `--browser-local-storage`)原样可用,操作者显式
  传 `--browser-local-storage token=<jwt>`(key 按靶前端而定,不自动猜——
  猜错是静默 FN)。真靶实锤:同款 init script 下 localStorage 带上 JWT,
  前端 JS 可读。测试 4 例含种子正反证(种→confirmed,不种→不 confirmed)。

- **被动代理:未超限 body 的慢速读也钉死 handler(Phase 229,227 的残留)**:
  `_read_body` 的未超限 Content-Length 读同样只有字节前提——声明 1MB 却只吐
  100 字节的 trickler 曾让 handler **永久**阻塞在 `rfile.read(length)`
  (200 路径上的同一 DoS 形状;修复前实测永不响应)。现套上同一
  `_BODY_DRAIN_DEADLINE_S`:超时 ⇒ **408 Request Timeout** + close
  (nginx 的 client_body_timeout 形状——body 没超限,超的是客户端的耐心),
  半截 body 绝不转发,`finally` 恢复阻塞模式。与 Phase 227 的 413 路径按
  `_body_read_timed_out`/`_body_too_large` 两个 flag 解耦(chunked 超时仍
  走 413);定向反证:只禁用未超限路径 ⇒ 仅 408 用例红。

- **被动代理:慢速大 body 钉死 handler 线程(DoS 形状,Phase 227)**:drain 循环
  (Phase 74 加的"发 413 前先读净未读数据")与 `_read_chunked_body` 都只有**字节**
  上限、没有**时间**上限——声明 10MB 却只吐几字节的 trickler、或不把 chunk 写完的
  客户端会把 handler 线程**永久**钉住(ThreadingHTTPServer 一线程一连接)。
  先补红用例(两条 trickler 在修复前**永不响应**,客户端 8s 预算超时后还留下
  断开時的 WinError 10053),再加 `_BODY_DRAIN_DEADLINE_S = 30.0`:
  drain 与 chunked 读共用该截止时间,超时照发 413(走私安全语义不变,依然
  不截断转发);chunked 超时置 `_body_read_timed_out`,drain 对已知停摆的客户端
  不再原地再等一轮;`finally` 恢复阻塞模式,keep-alive 不背残留超时。
  30s=劣化主机上 2.1MB 实测最坏(>15s)与硬界的折中;测试用 monkeypatch 注入
  秒级值。反证:禁用两处 setttimeout ⇒ 两条用例复红。**残留(明示)**:
  未超限(≤2MB)的 CL 读仍无时间上限,需 408 形状的状态码决策,单独一轮。

- **DOM 层"执行"声明的循环自证(Phase 226,range6 量出的第三条红因,已修)**:
  `dom_dynamic` 的 `browser-executed`/"marker executed"/`outcome: fired` 此前
  **全是常量**——探针注入裸标记(不是可执行载荷);插桩 `hit()` 在标记到达任何
  被挂钩的汇时**自己弹 `alert(MARKER)`** 当"硬证据";`analyze()` 把每一击无差别
  升级;两个引擎的包装再硬编码 `confirmed: True`。后果:净化/转义页面上标记以
  **惰性文本**抵达 innerHTML,报告照样写 "DOM XSS CONFIRMED"(range6 safe 孪生
  实测)。现改为**页面自己说了算**:`hit()` 不再自弹窗;命中且无弹窗时按
  [html `<img src=x onerror=alert(N)>` / js `alert(N)` / url `javascript:alert(N)`]
  载波重放同一通道,**只有页面自己的弹窗**才算 `browser-executed`(high);其余如实
  降为投递证据(low/browser-refuted/not-fired,经共享 `_grade_evidence`;缺
  `executed` 键的 finding 按投递档保守处理)。载波用**无引号十进制令牌**
  (range4 实测:含引号的载波会打断 `{q: '{value}'}` 单引号 JS 配置行)。
  同轮修掉载波重放暴露的两个量具缺陷:①纯 fragment 导航不重载文档
  (pos-dom-06 曾被量成 not-fired,实为可执行;现检测 non-fragment 部分相同则经
  about:blank 强制整载);②init script 的 postMessage 投递在每个文档都触发、
  命中被误记到当时探针的 source 名下(pos-dom-03;现按 `via='postmsg'` 归属并
  只跑一次 PM 载波)。实测:10 个 dom 基准用例 5 升 Tier-1、3 个如实 Tier-2
  (raw-read hash 的 HTML sink 在现代 Chromium 结构性不可执行——fragment 编码在
  goto/setter/click 三路径实测)、2 个 safe 全静。测试
  `tests/test_dom_execution_tiers.py`(6 例);反证:恢复自弹窗 ⇒ 4 红 + range6
  门禁复红。range6 门禁双引擎转绿并挂入 CI。

- **TT 层"sanitizer 介导"流的两条 medium 无证据(Phase 225 续,range6 的第三条红因)**:
  `trusted_types_taint_flow`(层内注释自称 "concrete DOM-XSS finding")与
  `trusted_types_no_policy`("trivially exploitable")在 canonical 正确用法
  (当前版 sanitizer + innerHTML)的页面上照发 medium,而该页载荷被证明剥净
  (无活元素、无弹窗)。项目曾两次用变绕开这个形状(`m_sanitizer_safe` 用
  textContent;Phase 128b 用 DOMParser)——变绕正是它一直隐形的原因。现按证据分级:
  **识别到的 sanitizer 位于 source→sink 之间时**,flow 仍报(写入依然无 TT 保护,
  这是本层的本职)但降为 **low** 并在 title 点名 sanitizer;`policy.createHTML`
  仍整个丢弃 flow(不变,那才是 TT 的缓解);任一未介导的流存在 ⇒ 维持原级。
  顺带修掉新测试抓出的归因弱点:taint 源从"窗口内第一个"改为"离 sink 最近"
  (相邻语句的 `sanitize()` 曾会把另一条 raw 写入的流误标为介导)。sanitizer 词汇
  从 sanitizer 层导入,一处定义(Phase 207)。测试
  `tests/test_tt_sanitizer_mediation.py` 8 例,两条反证各验证。

- **净化器 mXSS 提示按证据分级(Phase 225)**:`sanitizer_output_to_innerhtml`
  此前对任何 `sanitize() -> innerHTML` 流**无条件**发 medium。于是"当前版 +
  正确用法"的页面会拿到一条 medium 的 "mXSS risk" —— 而该页上 CVE-2020-26870
  的载荷被证明剥得干干净净(无活元素、无弹窗,见新靶场 range6)。项目自己早就
  知道这个盲区并用变绕开了:`benchmark/server.py` 的 `m_sanitizer_safe` 注释原话
  是 "(The layer flags any sanitise->innerHTML flow, so changing only the
  version would still report.)",于是 negative 孪生被迫改用 textContent ——
  **canonical 正确用法(当前版 + sanitize→innerHTML)从来没有任何负面用例覆盖**。
  现在按证据分级:页面识别出的版本存在且**没有一个落在脆弱区间** ⇒ 降为 low 并在
  title 写明依据;版本未知或存在脆弱版本 ⇒ 维持 medium(先例:Phase 179 JSON
  反射 severity 连 confidence 一起降)。识别到的版本另在 `detected_versions` 回报。

- **共享 Chromium 崩溃后全进程静默丢失 DOM 确认(Phase 224)**:`get_shared_browser()`
  发现线程本地的 browser 已死(崩溃/被 OOM kill/主机压力)时,旧代码直接走重启路径,
  而那个死实例的 playwright 同步 API 已把 greenlet loop 停泊在本线程 ——
  `_loop_running()` 守卫于是对**后续每一次**启动抛 `RuntimeError`,
  `analyze()`/`harvest()`/`verify_headless()` 的裸 `except` 再把它吞成空结果:
  浏览器一旦死掉,本进程余下所有动态 DOM 确认静默变零(最坏的静默 FN 方向)。
  实测形态:13 小时全量套件里 `test_range5` 的实时 Lit 对败在
  `all findings: []`;`dev/_stale_browser_probe.py` 可确定性复现。
  现改为**先展开失活实例再重启**(`shutdown_thread_browser()` 会把旧 loop 停出道路,
  真浏览器端到端验证自愈成功),同时 `analyze()`/`harvest()` 的吞异常 except 补
  `_log.warning`(点名 URL 与异常)——"没有 finding"与"没有浏览器"从此在日志里
  不再同形。门:`tests/test_shared_browser_recovery.py`(3 例,含反向守卫:
  健康实例必须原样复用、绝不碰 `pw.stop()`;两条反证各验过)。
- **两个全量套件顺序依赖 flake 的测试侧(Phase 224)**:①
  `test_range5` 实时浏览器对在浏览器确实不可用时带原因 **skip**,不再报
  "无 browser-executed finding"(safe 孪生同理——没浏览器时它原是**假绿**);
  ② `test_passive_proxy::test_oversized_body_refused_413` 的 2.1 MB 传输预算
  15s→60s(13h 套件实测本机 ~20× 劣化,2 MB loopback 传输超过 15s,客户端收到
  `b''` 致走私安全断言败于环境),空响应时给出区分"主机劣化/代理从未应答"的
  诊断信息;断言本身一字未动。

- **`template_ssti_*` critical 假阳性(Phase 209)**:`detect_rendered()` 原为
  `"49" in response_text`。靶场把 `{{7*7}}` **原样回显**(无模板引擎),而 406
  错误页唯一的 `49` 是栈行号 `route.js:149:13`,于是发出 critical 发现且 evidence
  声称"rendered to 49"。现加**差分对照请求**(同参数发无数字值),并对该层
  直接 `append(Finding(...))` 缺失的 `confidence` 键补上(与 Phase 198 的
  polyglot 同类元数据缺陷),evidence 改为描述实测。
- **async 爬到即检查(Phase 209)**:`_crawl_and_scan` 对带 fragment 的端点改跑
  `_scan_dom_async` 并纳入去重(此前只跑反射层,而 fragment 参数只有浏览器读得到;
  `split("?")` 还会切掉 fragment 内的 query)。复测:`--async -u <origin> -c
  --headless` 在真实靶上给出 high/high browser-executed(`#/track-result?id=`,
  与 sync 的 `#/search?q=` 是两个不同 sink,均经独立 Playwright 复核为 parsed)。

- **async 只声明可解码的压缩(Phase 209)**:`safe_accept_encoding()` 实测
  aiohttp 自己的解码路径能否往返,再决定 `Accept-Encoding`;操作者显式设置不覆盖。
  修的是 `--async` 对整个真实靶场失效:`HAS_BROTLI=True` 于是声明 `br`,而解码器
  以 `process(data, max_length)` 调用只实现 `process(data)` 的 `Brotli` 包 →
  每个响应 `400 Can not decode content-encoding: br`(实测 374 请求 / 0 结果)。

- **文档种类进入判定(Phase 210b)**:新增 `xssentinel/core/document_kind.py` ——
  媒体类型优先、URL 后缀兜底(`.js` 答 `text/html` 判为页面而不是脚本)。
  两条页面形态判定按**证据能支撑到哪一档**各改各的:
  `trusted_types_no_policy` 在脚本资源上不再发出(它读的是**页面**的 CSP 头,
  脚本响应没有 → 对地球上每个 `.js` 恒真);`framework_*_xss` 在脚本上降为
  low/low 并在 evidence 里写明 "JavaScript resource (no page context)"
  (模式是真的:Juice Shop 的 chunk 确实调 `bypassSecurityTrustHtml()` ——
  留线索、撤音量)。接线在双引擎唯一的页面层入口 `run_page_layers()`,
  复用 CSP 判定已经要发的那次请求,**零额外请求、两引擎不可能不同步**。

- **静态层"自己给自己作证"(Phase 210b,`docs/OPTIMIZATION.md` 1.5 结案三类病因)**:
  ① `postmessage_xss` / `websocket_xss` 的判定谓词用
  `setTimeout\(\s*[^,)]*[a-zA-Z]` 声称"字符串实参",而该模式**同样命中传函数的正常形状**
  (真实靶 `main.js`:37 处 `setTimeout(` 全是函数,`addEventListener('message'` 出现 0 次,
  仍报两条 high)。改为共享谓词 `core/string_eval_sinks.py`(先认回调形状,再认字符串/拼接/`data`;
  裸标识符**故意不判**并钉成测试)。
  ② `open_redirect_xss` 是 Phase 113b 的**没修完**:113b 只遮了赋值式的左手边,
  调用式 `window.location.replace(` 没有左手边,而 `USER_INPUT_RE` 含 `window.location`
  → sink 自己算作用户输入;且固定 200 字符尾窗**伸进下一条语句**,压缩包里下一条通常又是
  同一个 sink → 邻居替它作证。现遮罩含 `window./self./globalThis.` 限定符、遮罩窗口内
  **全部** sink 跨度,并把判定区收窄为该 sink 自己的语句(调用式到配对右括号,赋值式到 `;`);
  RHS 完整保留 —— 模式里的 `[^;\n]` 会吃掉 `location.hash` 的首字母,整段遮罩会误杀真阳。
  **bundle 级取证**:同一批 28 个真实 JS 文档双臂(HEAD 模块 vs 现模块)对照,
  HEAD 6 条 exploitable → 现 0 条,真阳 fixture 两臂都报,且逐条打印被删项供归因。
  ③ 上面那条页面形态判定(文档种类)。
- 新门 **29 例**(`29 passed in 0.41s`)+ dispatch 契约门:
  `tests/test_phase210_string_eval_sinks.py`(9)、
  `tests/test_phase210_redirect_selfsource.py`(10,含样本表 ↔ `DANGER_SINKS` 双向覆盖,
  与 `_mask_span` 切片偏移断言)、
  `tests/test_phase210b_script_documents.py`(10,含用 AST 读 `run_page_layers` 的每条
  `run_layer(...)` 实参并 `inspect.signature().bind()` 核对 —— 防"层签名漂移被
  per-layer guard 吞成 DEBUG",本仓在 Phase 63/84/198 三次同一形状;
  以及**穿过 dispatch** 的一例)。
  变异对照 `dev/phase210b_mutation_control.py` **两次跑都报过 `guard_is_load_bearing=False`**:
  M1 锚点落在 `_statement_end()` 的赋值式分支(真实靶走调用式分支),M2 揭示
  "邻居落进 60 字符前瞻窗口"这个形状没被样本覆盖;M5(把 `content_type` 的读取打回
  大小写敏感)揭示**测试自己用了带 `.js` 后缀的 URL**,兜底规则替 bug 说话 →
  换成无扩展名路径后才有区分力。顺带据此修了一个真缺陷:`_hdrs` 是从
  CaseInsensitiveDict 复制来的普通 dict,现按 `k.lower()=="content-type"` 取。
  五项最终全部 `mutated_red=True / restored_green=True` + 逐字节还原自校验。

### Security

- **example 模板里的真密钥与打包白名单(Phase 254)**:`llm_providers.example.json` 里
  AMD / NVIDIA 两组其实是真 key 形状(其余两家是 `PLACEHOLDER`),已换成
  `rc-PLACEHOLDER-ROTATE-ME` / `nvapi-PLACEHOLDER-ROTATE-ME`;
  `pyproject.toml` 的 `package-data` 从 `data/*.json` 改为 7 个文件显式白名单,并清掉
  本机残留的 `build/` + `xssentinel.egg-info/`(实测旧 `build/lib` 会把
  `llm_providers.json` / `llm_state.json` 继续带进 wheel;清理后重建 wheel 138 项、
  秘密文件 0 项、data 仅 7 个白名单文件)。git 历史里的旧 key 仍未清洗/轮换(未结)。

### Verified

- **认证态 stored 能力在真实 SPA 上的首次测量(Phase 240)**:Juice Shop
  admin 会话 + `--discover` + 桥接(7974 请求 / 60 端点)——
  **L4_stored / L4_stored_dom / L4_second_order 各 0 次运行、L9_form_miner
  0 次**:整个 stored 家族在现代应用上从未启动。根因实测:Angular 模板式
  表单**无 `action` 属性**(`forms=1, forms_with_action=0`),写面只存在于
  应用代码。**修复可行性已证明**:marker 驱动交互让页面自己发出
  `POST /api/Complaints/`(body 含 marker)⇒ 写面可观测。已登记为最高优先
  工作项。

- **auth-aware 验收门兑现(Phase 239)**:fixture 页的反射 sink 仅在
  localStorage 带会话 token 时渲染——扫描器带种子(sync **与 async**)
  给出 `dom_dynamic` **browser-executed**(登录后 sink 首次被确认),
  无种子臂零 dom_dynamic(匿名视图的普通 FN),变异反证(摘掉 237 的接线)
  必红。opt-in `XSSENTINEL_AUTH_SINK_GATE=1`,3 例 35 秒。Juice Shop 侧的
  遍历是**负结果**(review message/作者双 sanitize、六条登录后路由无渲染)
  ——该靶没有可确认对象,诚实记账。

- **auth-aware 的边界首次端到端量化(Phase 236)**:Juice Shop 登录态双臂
  (`--login-token`,admin JWT)——HTTP 层认证兑现(CLI 预检 "Token accepted",
  API 请求带认证),但浏览器侧实测 `localStorage.token = None`:SPA 前端
  只认 localStorage,header 认证写不进前端会话 ⇒ DOM 引擎在登录态看到的
  页面与匿名逐字节同构(findings 与匿名一致是必然)。登录后才渲染的 sink
  对 DOM 引擎不可见——已列为新的最高优先工作项(auth-aware 浏览器桥接)。

- **FN 网裁决的浏览器闭环(Phase 235)**:Phase 231 行为网的 99 个
  (上下文 x 转义)组合全部经真 Chromium 复核——61 个"验证器确认可执行"
  **全部弹窗**(零过声称,双档语义地基实证)、38 个"验证器拒绝"**全部
  静默**(零欠声称)。验证器裁决与浏览器 99/99 一致;途中 15 个/2 个
  mismatch 均为复核器自身的交互模拟缺口(hover/focus)与 flaky,非验证器
  缺陷(诊断脚本 DOM 级实锤)。

- **商业工具 × 真实第三方靶首轮对跑(Phase 234,OPTIMIZATION 1.0 最后一块)**:
  OWASP Juice Shop 20.2.0 同起点下,nuclei v3.11.1(dast/xss 全套含 headless
  dom-xss,`-headless -dast`)与 dalfox v2.13.0(--deep-domxss,BASE + API 反射面)
  均 **0 findings**;我方双臂各 1 条 `dom_dynamic` high/high browser-executed
  (页面自己的弹窗确认,Phase 232 产物)。限定如实记:匿名面 + 单靶,nuclei
  口径为 dast/xss 目录——这是管线打通与首轮数据,不是"9 挑战全集对决"。
  排障记录:nuclei 引擎 v3.9.0 与模板 v10.5.0 版本错配(三态:-validate 过/
  -tl 能列/不能跑),v3.11.1 经 goproxy.cn go install 自建(99 分钟);v3 的
  `-headless -dast` 双旗标缺一不可。

- **Juice Shop 真实靶复测(Phase 232,OWASP Juice Shop 20.2.0)**:219 基线
  (双臂各 1 条 `dom_dynamic` high/high **browser-executed**)在 225/226 两次
  引擎大改后的现行树上**逐位保持**——sync 逐位同 URL,async 命中另一条已
  独立复核的真 sink(路由随爬取时序摆动,219 已记);两臂零假阳性。
  Phase 230 给 parity 门补了现行性,本轮给外部效度线补上同一件事。

- **生成式 FN 网(Phase 231)**:`dev/fn_net.py`(入库、可复跑)枚举靶场参数化助手端点
  `/fuzz/render`(从不计分)的 **9 上下文 × 11 转义/过滤器**;每个组合用**引擎自己的
  验证器**当基准真相(否则"页面没模拟到"会被记成漏报)。首轮结果 `benchmark/results/
  fn_net_20261014.json`:**covered=61 / FN 候选 = 0 / neutralised=38** —— 验证器判"活"
  的 61 个组合扫描器全部报出;38 个组合被判"确实中和"。与 parity 门并列为"改判定语义
  后重跑"的两条网之一。

- **双引擎 parity 门现行性(Phase 230)**:全量矩阵门
  (`tests/test_parity_full_matrix.py`,`dom_engine="off"`,manifest 193 例中
  182 例可比)在现行树首跑 **4 passed / 970s、零分歧**——该门自 Phase 222 建成后
  首次运行,覆盖其后的 Phase 225(双引擎共享静态层的 sanitizer/TT 分级)。
  DOM 切片门(`test_engine_parity_gate.py`,dom auto)复跑 4 passed / 253s,
  且**两次历史事故的变异反证**(摘 async 的 content-type 降置信、摘 concat 重试)
  各自复红——门仍然会响。OPTIMIZATION 2.1 以此闭合。

- **真实靶复测(OWASP Juice Shop 20.2.0,同一目标版本、同一命令)**:
  `dev/_js_out/findings_p210b_discover.json` —— `-u <origin> -c --discover --headless`
  给出 **1 条** finding:`dom_dynamic` high/high **browser-executed**(`#/track-result?id=xss`),
  而 coverage 里 **4 个 JS 文档在扫描集内**(`main.js` `scripts.js` `polyfills.js`
  `rolldown-runtime-*.js`)却**一条不发** —— 对照改前同一 arm 的
  `findings_discoveronly3.json`(3 条 high + 2 条 medium 全落在 `.js` 上)。
  **两条引擎各自打同一个 bundle**:`p210b_mainjs.json` sync 52 请求 / **0 findings**、
  `p210b_mainjs_async.json` async 27 请求 / **0 findings**(改前该 URL 给 3 条 high)。
  靶的 `Content-Type` 实测为 `application/javascript; charset=UTF-8` ——
  即起作用的规则是**媒体类型**那一条,不是 URL 后缀兜底。
  注:该轮 `scan_status=partial`(14898 attempted / 8 failed),成因是靶进程
  **JS heap OOM 崩溃**(node 死在扫描中途,日志 `dev/_js_out/juiceshop.log`),
  属目标侧资源不足而非扫描器缺陷 —— 复测的单 URL 两臂均在健康靶上跑完。
- **精度门全复跑(降档改的是 severity,而打分器按 severity 过滤 —— `runner.py:329`
  只把 high/medium/critical 算作"检出",所以必须复跑全量而不是切片)**:
  64 例 strict 切片双引擎 sync **TP36/FP0/TN28/FN0/ERR0**、async
  **TP36/FP0/TN27/FN0/ERR0(1 SKIP)**,f1 均 1.000;全量 192 例 **sync
  TP113/FP0/TN79/FN0/ERR0 f1=1.000(902.9s)**、**async TP108/FP0/TN74/FN0/ERR0
  (10 SKIP)f1=1.000(786.7s)**,逐项等于既有基线。
  **诚实归因**:async 全量臂跑在同一 worktree 的并发会话正改 async polyglot 降档的期间
  (`async_scanner*.py`,属 Phase 208 那条 /r/url03 分歧的修复,不是本轮),
  该读数证的是"两件事叠加后仍零退化",不是"只有本轮改动为零退化";
  本轮改动的单独凭证是 sync 全量臂、双引擎切片与真实靶两臂
  (`benchmark/results/phase210b_{quick_sync,quick_async,full_sync,full_async}.json`)。
- 全量 192 例矩阵**双引擎**复测零退化(切片绿灯不等于全量没变):
  sync TP113/FP0/TN79/FN0/ERR0、async TP108/FP0/TN74/FN0/ERR0(10 例 SKIP 为
  manifest 声明 sync-only 的 stored/二阶),两引擎 f1 均 1.000;
  64 例 strict 切片亦 FP0/FN0/ERROR0。
- `--self-test` **ALL CHECKS PASSED**(93 PASS/0 FAIL),其中
  `L7 Template SSTI -> XSS fired (1)` 证明新加的差分对照杀掉假阳性但没杀掉真阳性。
- 真实靶场:range2 26/26(TP20/FN0/TN6/FP0)、range3 sync TP20/FP0/TN6/FN0 +
  async TP18/FP0/TN6/FN0/SKIP2、range4 双引擎 TP2/FP0/TN2/FN0 且 gate exit 0。
- 全量分批门禁 182/182 文件绿(2644s,failures: none);跳过口径按"绿≠跑过"一并给出:
  14 例 / 7 文件,其中 5 例是声明式跳过(`XSS_DOM_LIVE` opt-in 4 + POSIX 权限位 1),
  其余 9 例为负载诱发(抽跑 3 个文件即 `22 passed, 0 skipped`)。
- 同类竞品同靶对照在**冻结树**上重跑(`engine_stable=True`):60 例切片我方
  **f1 0.9859 / FP0**(复跑去掉一次性 ERR 后),dalfox v2.13.0 0.8254(FP1),
  nuclei v3.9.0 0.8387(25.2s);唯一 FN 仍是打分口径下的 `pos-xs-01`(XS-Leaks)。

- **全量分批门禁(`tests/run_all_batched.py`)本轮未跑 —— 按"未验证"记账。**
  跑前读进程表:同机 `D:\qoder\vuln-agent` 的 lab matrix/dvwa/scan 与本 worktree 另一会话的
  `benchmark/runner.py` 都在运行,即 Phase 187/200/201 三次记录过的同一形态。
  替代面(实测):新门 29 例 + redirect/DOM-源/客户端层 26 例 + layer-guard/TT/框架族 64 例
  + async 接线/层注册/coverage 奇偶 16 例 + **全部引用 `run_page_layers` 的测试文件
  118 passed in 14.11s**。

### Known limitations

- **第三方靶量出三条真缺陷,本轮只登记未修(Phase 251,详见 `docs/OPTIMIZATION.md` 1.6)**:
  ① **跨文档误归属**——跟随 `302 Location: /` 后对**落地页**跑页面层,却把 finding 记在请求
  URL 上(XSSMaze redirect-level1..4 四条控制例 × 6 条 FP 的真实来源,且报告 URL 不可复现);
  ② **高级层不看 CSP**——`mutation_xss high` / `dom_clobber high` 出现在 `script-src 'self'`
  这类内联被禁的页面上,189/196b 建的 CSP 家族判定没传导到这两个层;
  ③ **`csp_bypass` 误判可绕**——在"无 inline / 无 host / 无 nonce 源"的策略上声称存在绕过路径。
  另有**一条计分口径差**(不是缺陷):content-type 族 4 条控制例我方报的是 `reflected / low`
  (189 降置信正常工作),而靶把"控制例上一切检出"计为 FP——对外 precision 按靶口径、内部门按
  本仓口径,两者并列引用,不改判定去凑分。
- **`docs/OPTIMIZATION.md` 1.5 的三类病因已各自改掉,但两条一般规则没立**(Phase 210b):
  ① 静态层一律 `proof=None` —— "不可核对的高危"应当被门拒绝,这需要跨**全部**静态层的
  证据形状门;② "无浏览器证据 + 无 proof ⇒ 至多 medium" 的**通用**降档规则,需要自己的
  对照矩阵与全量矩阵复测。本轮按每种错各自的证据改了各自那一处,没有合并成一条通用规则。

- **DOM finding 不带参数名(本轮量到,未修)**:真实靶上 browser-executed 的
  `dom_dynamic` 是 `param=None`,报告参数列因此为空,`verify_fix` 的重放只能走
  `params["_"]` 兜底载体,修的人看不出该改哪个键。
  **注意这不是"缺一条 curl"**:fragment 投递服务端永远收不到,`curl` 反而是误导,
  PoC 里自动导航的 HTML 才是正确且可执行的重放(它已在)。缺的是**键名**。

- async 爬到的**非** fragment 端点仍只跑反射层(sync 对每个爬到端点跑全套页面层);
  见 `docs/OPTIMIZATION.md` 2.1.1。
- 真实靶场上浏览器爬取宽度不稳定(实测同命令 18 / 22 / 70 / 70 / 70 / 74 端点),
  以及 WAF 误检(Juice Shop 被判 `Generic/Unknown WAF` / `Cisco ACE`)未动 ——
  后者属判定面,需单独测量。

## [1.1.0] - 2026-10-09

Unreleased 段自 1.0.0(2026-09-29)起累积了 Phase 185–207 共二十余轮工作,
本版一次性收口。全部为新增能力与内部重构,**无对外 API 破坏性变更**
(`--sitemap` / `--skip-param` / `--wayback` / `--gql` / MCP 工具面均为新增;
语义变化只有一处:JSON 反射的 severity 现与 confidence 一同降级,
避免 severity-only 的消费者误判 —— 见 Phase 179)。

自编 192 例矩阵双引擎满分的口径不变:sync TP113/FP0/TN79/FN0、async
TP108/FP0/TN74/FN0,f1 均为 1.000;外部效度首次量出同靶三工具对照
(XSSentinel f1 0.986 / dalfox 0.825 / nuclei-dast 0.839,60 例分层切片),
其三条限定(我方唯一 FN 是打分口径而非判定错误、靶仍由我方构造、nuclei 用
49s 拿 0.839 而我方用 346s 拿 0.986)随该条目一并阅读。

### Added

- **DOMParser 重建链检测**(Phase 185):`DOMParser.parseFromString` /
  `importNode` / `adoptNode` / `cloneNode` / `appendChild` / `insertBefore` /
  `replaceChild` / `append` / `prepend` / `after` / `before` / `replaceWith`
  此前在 `dom_engine.py` 与 `sink_matrix.py` 里零匹配 —— "净化器处理后重建 DOM
  再插入"这条真实世界高频链完全没覆盖。实现走**污点传播 + 插入时复查**
  (不是"参数字符串含标记"),因此净化器摘掉 `onerror` 后天然不命中,
  且 `appendChild(createTextNode(...))` 这类实测不执行的对照形状不误报。
  `sink_matrix.py` 加 9 个契约形状,实测 must-confirm 21/21、no-exec 全静默。
- **jQuery sink 覆盖**(Phase 186):`.html` / `.append` / `.prepend` / `.after` /
  `.before` / `.replaceWith` 六个此前从未被测量过的方法接入;
  `benchmark/vendor/jquery.min.js`(3.7.1)vendored 进仓库,离线可跑。
  矩阵 must-confirm 27/27。
- **PortSwigger cheat sheet 技术面覆盖对照**(`benchmark/portswigger_corpus_coverage.py`):
  822 条向量按 cheat sheet 自身的分区分组,主指标只取 no_interaction 组
  (事件 23.1% / 标签 71.4% / 协议 100%)。三条局限写在脚本 docstring 里:
  字符串出现 ≠ 语义等价、覆盖 ≠ 能检出、忽略浏览器支持差异。
- **noqa 卫生门禁**(`tests/test_noqa_hygiene.py`):含 `F401` 的抑制必须带原因。
  `pyproject.toml` 早就这么声称,实测 47 条里 40 条是裸的 —— 约定只活在配置注释里。
- **CSP allowlist → 第三方 gadget 执行链**(Phase 187,吸收 nuclei csp-bypass
  模板族 / renniepak CSPBypass):`csp.SCRIPT_GADGETS` 表(35+ 条 Angular/Vue/
  JSONP gadget)从 Phase 20 起只作静态建议;现在 `register_gadget()` +
  `gadget_bypass_payloads()` + `gadget_chain_relevant()` 把链跑通 —— 严格
  script-src 且 allowlist 已知 gadget 主机(唯一脚本路由)时,双引擎在反射点
  直接注入 gadget 载荷:framework 型(Angular 模板表达式)经 `template_angular`
  静态 machinery 确认,JSONP 型(token 骑在 src 属性上、静态诚实沉默)由真
  Chromium 执行确认。本机靶场实测 JSONP gadget 全链 `browser-executed`
  (`tests/test_csp_gadget_chain.py`)。
- **竞品吸收第三轮(Phase 188,四项)**:① async JSONP gadget 对位补全 ——
  静态不确认但浏览器真实可用时发出 candidate(Phase-183 外层 wrapper 做
  headless 确认/否证),无浏览器保持沉默,与 sync 语义逐字一致;②
  kxss 式反射元字符 triage 落进 finding(`reflected_meta` 字段:哪些元字符
  被原样反射)与 HTML/JSON 报告;③ 盲打回调收集面 —— collector 载荷
  (cookie/localStorage/sessionStorage/referrer/URL/UA/DOM 片段,分段截断)
  + `SelfHostedListener` 记录 beacon query + `collect_oob` 落盘(ezXSS/
  XSSHunter 标配);④ `--wayback` CDX 输入源(gau/waymore 管道一键化:
  历史URL全部成为扫描目标,scope 分区与 --sitemap 同款)。
- **竞品吸收第四轮(Phase 189,四项)**:① **凭据 egress 守卫**(`core/egress.py`)
  —— 规则一条:凭据只跟着"操作者点名的源"走,顶层请求恒带,仅因响应
  `Location:` 才到达的源收不到同族 header;重定向仍跟随、body 仍解析,判定语义
  零变化(对标 Dalfox GHSA-mph2-gf5w-6f9f 的修复);② **CSP 交付家族粒度** ——
  `script-src-elem`/`script-src-attr` 按 CSP3 语义**替换** `script-src`,
  nonce 使 `unsafe-inline` 失效的规则改为逐家族判定,预算门控/gadget 相关性/
  verifier 内联门三处消费者统一走 `csp.inline_blocked(header, family)`;
  ③ **净化器语料现代化** —— DOMPurify 版本线从"停在 2020"扩成三段修复线
  (<2.0.8 / <3.1.3 / ≤3.4.15,编号取自厂商 advisory 列表实测),新增 2026 年
  全部利用面所指向的**配置项**检测(IN_PLACE / CUSTOM_ELEMENT_HANDLING /
  SAFE_FOR_TEMPLATES / setConfig() / USE_PROFILES / ADD_ATTR 里的 on* /
  ADD_URI_SAFE_ATTR / ALLOWED_URI_REGEXP / RETURN_TRUSTED_TYPE),同版本
  横幅与 npm 路径两种形态去重为一条;④ **source map 摄取**
  (`core/sourcemap.py`)—— `sourcesContent` 里的未压缩原始源码进既有 JS
  挖矿通道,可读回时另记 `source_map_exposed`(low);每脚本最多取一个 map,
  引用指向别的源即不取。
  测试:`tests/test_egress_guard.py` 15 例(双 origin 真回环,含"同族 header
  必须沉默"与"同族必须保留"两侧)、`tests/test_csp_families.py` 18 例、
  `tests/test_sanitizer_modern_corpus.py` 13 例(含加固页必须沉默的反向对照)、
  `tests/test_source_map_ingestion.py` 17 例(注入式 fetch + 一条真 HTTP 往返)。
- **`--stop-at-cross-origin` 授权边界(Phase 189 续,对标 Burp "不跟随越权重定向")**:
  同一条规则从"剥凭据"升级为"不投递载荷" —— 页面 `Location:` 指向未点名源时请求根本不发出,
  调用方拿到 3xx 本身,运行末尾列出被拒绝的跳转("0 findings" 不得暗中意味着"停在别人的源上没看")。
  实现走 requests 可覆写的 `Session.resolve_redirects`:`send` 以 `[resp for resp in gen]` 取
  最后一个 yield 作为响应,因此**不 yield 就等于停止跟随** —— 无需合成响应,也不碰私有 API。
  CLI 端到端实测对照:默认关时一次扫描把 40+ 个探针带到第三方 loopback 源(且落地请求确认无
  `X-Api-Key`),开启后落地源 0 命中;同域跳转照常跟随、照常带凭据。
  async 侧凭据剥离照旧生效,"停止跟随"仅 sync —— aiohttp 的跳转循环在
  `ClientSession._request` 内部,实测 `on_request_redirect` 改不了下一跳目标,故 CLI 显式警告
  而不是假装支持(`_warn_async_partial_flags`)。
- **`--mcp` MCP stdio server(Phase 192,dalfox v3 parity)**:JSON-RPC 2.0
  逐行 stdin/stdout,实现协议稳定核心(initialize 版本协商 / notifications
  静默 / tools/list / tools/call / ping),stdout 只走协议、诊断只走 stderr。
  单工具 `xssentinel_scan` 同步驱动与 REST API 同款扫描路径,finding 压缩
  交付(proof/PoC 摘除、长字段截断、上限 200 条);找零结果是成功、扫描
  失败才 isError。测试 11 例含真子进程 stdio e2e。
- **PortSwigger 事件处理器语料补齐(Phase 192)**:新语料家族
  `portswigger_events` 48 条(40 个缺失的 no-interaction 事件 + 6 个缺失
  标签作宿主 + other 组 6 事件),参照基准 no_interaction events
  **23.1%→100%**、tags 71.4%→100%。不动 `html_element` 主族(205 条步长
  采样点零位移),双引擎各取样 2 条只花剩余预算;家族大小入测试钉。
- **HPP 探针 + 交互事件可测量化(Phase 193)**:① 同参数投递两次的
  HPP 探针(dalfox `--hpp`;首现 benign 次现 payload,只查首现的过滤器被
  绕过),双引擎 WAF 门控 + 标准验证 machinery;② requires-interaction
  事件可测量化 —— `interaction_events` 语料 27 条 + DOM 引擎/
  verify_headless 在 token 承载元素上派发合成事件集,headless 确认与
  dom_dynamic 命中从此覆盖 onpointerdown/onclick/ondragstart 族
  (参照基准 requires_interaction events 15.4%→49.0%)。门禁抓到并修复:
  派发 JS 自身含 marker 被 eval 钩子记为命中(12 个 strict 切片 FP),
  按既有 harness 旗标契约隔离。
- **stored-XSS dialog 闭环 + session 失效策略(Phase 194)**:①
  stored-dom 增加 opt-in 的 dialog 通道(dalfox --sxss / nuclei
  waitdialog 语义)—— 纯 `<script>alert('token')</script>` 存储载荷执行
  时不经过任何被钩 sink,曾是盲区;dialog 消息含 token 即记执行证据,
  仅作 sink 命中为空时的 fallback,且只对"marker 在注入代码里"的调用方
  开放(URL 源探针的 alert 只是显示,不是 XSS)。② `--session-check
  REGEX` 把失效探测扩展到响应体(200 页"请先登录" defeating 状态码检
  查),`--on-session-loss {relogin,abort}` 让死会话可以诚实停扫而不是
  无限重登;abort 走既有 BudgetExhausted 优雅停机。
- **GraphQL introspection 输入面 + 交互事件长尾(Phase 195)**:①
  `--gql ENDPOINT` introspect GraphQL schema,String 型 mutation 参数 /
  input-object 字段 / query 参数 / 字段名按写入侧优先合并进挖矿词表,
  端点成为扫描目标(inQL 对位;库存清单最后一个命名输入面缺口);②
  DOM 引擎合成事件集 25→~60 型、interaction_events 语料 27→63 条,
  requires_interaction events **15.4%→73.1%**(剩余为设备传感器/导航
  生命周期等不可诚实派发项,记账不追)。
- **浏览器渲染输入发现 + HPP body 位(Phase 196)**:① `--discover`
  渲染目标一次收割 LIVE 输入面 —— SPA 表单字段名并入挖矿词表,页面
  自己 fetch 的同源 API 端点(严格同源过滤)作为附加目标扫描(库存
  清单最后一个命名缺口:"无基于浏览器渲染后的动态输入发现");② HPP
  扩展到 form 体(裸 urlencoded 字符串重复参数,dict 无法携带重复键),
  JSON 载体仍归 pre-encode 管线。后续修复:sync body 位 finding 的
  `param_in` 曾硬编码 query(PoC 重放错位),已修并加 async 专项回归锁。
- **双引擎行为对等门(Phase 198,OPTIMIZATION 2.1 落地)**:12 端点反射
  切片双引擎同预算对跑,比较 (type, severity, confidence) 多重集 ——
  验收按 2.1 硬要求双向通过(摘掉 async 的 content-type 降置信 / concat
  重试,门各自变红)。门当天抓到第一类新分歧:async L7 层 shim 的
  findings 视图缺主循环裁定,polyglot fallback 只在 async 误发 —— 已修
  (shim seed + param_confirmed 哨兵),并修复两引擎 polyglot finding
  缺 confidence 键的报告元数据缺陷。
- **async 测试密闭性守卫(Phase 200,OPTIMIZATION 3.8 结案)**:3.8 记录的
  ~55s/_probe_param"判定 CPU"被实测推翻 —— 真凶是 L7 层载荷探针经
  独立 sync Requester 泄漏真网络(桩 session 的测试里每次不可解析域名
  DNS 超时 7-11s)。`_get_sync_requester()` 现在要求活跃的真实 aiohttp
  传输(`scan()` 置旗),否则拒绝、层如实降级。14/12 预算
  _probe_param 62.7s→0.44s。
- **报告层性能基线(Phase 199,OPTIMIZATION 2.2)**:1000 条真实形状合成
  finding 八格式实测 —— html 0.053s,比 2s 验收线快 38 倍,报告层不是
  瓶颈,不做重写;基准脚本 `benchmark/report_load.py` 与结果入库可复跑。
- **MCP 侦察工具 + unsafe-hashes 评估关闭(Phase 202)**:`xssentinel_discover`
  (headless 渲染收割 SPA 输入面)与 `xssentinel_profile`(kxss 式单请求
  反射画像,raw=/stripped=/encoded= 元字符分类)加入 MCP 工具面,Agent 可
  按 discover → profile → scan 链式侦察;unsafe-hashes 的"利用"经评估确认
  无反射面可行路径(精确 hash 匹配 = preimage 不可行),检出即终点。
- **GraphQL mutation 注入目标(Phase 204,--gql 收尾)**:每个含 String
  参数的 mutation 生成一个 JSON-carrier 扫描目标(query 模板 + variables
  对象),既有逐叶探针把全量 payload 梯子注入每个 String/ID 参数;
  必需的非 String 参数给样本值使 mutation 真正执行,selection set 用
  恒合法的 `{ __typename }`。
- **测试套件自身的两条门禁 + loopback 靶场端口卫生(Phase 206)**:
  - `tests/test_loopback_gate_placement.py`(5 例)**禁止模块级 loopback 门禁**。
    `pytestmark = skipif(not SOCKETPAIR_OK, ...)` 活在 Module 节点上、**无法按用例
    豁免**:主机劣化时整文件连"一个网络请求都不发"的用例一起跳过(实测
    `test_verify_carriers_live.py` 21 skipped 全跳,其中 6 条正是守 paramless
    兜底的纯断言)。正确形状是把门下沉到真正依赖 loopback 的用例,本条把该形状
    固化(含反证:注入违规用例必须变红,否则门本身是空转的)。
  - `tests/test_fixture_port_hygiene.py`(4 例)**loopback 靶场必须绑
    `("127.0.0.1", 0)`**。起因是 `test_xs_leaks.py` 解除模块级门后立刻转红,
    而根因不在 XS-Leaks 判定:源站**确实**发了 `Cross-Origin-Opener-Policy`,
    客户端却没在跟它说话 —— `netstat` 显示一个 2 小时前泄漏的 python 仍占着
    9002,`http.server` 的 `allow_reuse_address = 1` 在 Windows 上让**第二次
    bind 直接成功**(没有 `OSError` 可捕),所以 `for port in range(9002, 9014)`
    的探测循环自以为拿到了端口,实际连的是别人的服务器。代价是**一绿一红同时
    产生**:同文件的 `test_surface_found_when_opt_in` 本来就期望 1 条 finding,
    对着错误服务器也是绿的。**10 个**靶场改为 ephemeral 绑定 —— OS 保证独占,
    "被占"这个状态根本不存在,不需要探测也不需要回退。规则不给
    "看起来安全"的固定端口开口子(18xxx 段也不行:碰撞概率低 ≠ 不碰撞,
    而失败同样静默);唯一例外是客户端 *connect* 到已知端口,那不是 bind。
  - 顺带收尾了上轮 WIP 遗留:20 个文件下沉门禁后未删的 `SOCKETPAIR_OK` 导入
    让 `ruff check` 报 11 条 F401,已清(现全库 `All checks passed`)。
- **修复建议语料补齐 + 报告类型表对齐(Phase 207)**:从"用户唯一直接消费的
  产品面"往回查,量出三个独立缺口。
  - **① 8 个真实发射的 finding type 掉进通用兜底建议**。判据是三方交叉:
    `report.py` 认不认(它有 SARIF rule id 就叫认)+ 代码真的会不会发
    (`core/*.py` 里的 `"type": "..."` 字典与 `type="..."` 关键字两种形态都算)。
    结果是 `cors_misconfig` / `xs_leak_surface` / `upload_xss` /
    `stored_upload` / `stored_dom` / `source_map_exposed` / `bav` / `scenario`
    —— 八个全部在跑真实扫描时见过(有的直接出现在 `benchmark/results/*.json` 里)。
    后果不严重也不无害:**报告对一个 CORS 头回显问题、一个源码泄漏问题,
    给的建议是"对输出做上下文编码"** —— 方向错了,而且没有任何测试会红。
  - **② 四个类型在 report 的类型表里缺席**。`stored_dom` 由
    `scanner_stored.py` 发射、带真浏览器证据(`headless.outcome="fired"`),
    Burp/Nuclei 导出却渲染成 fallback slug `"stored dom (XSS)"`,SARIF 更是
    塌成通用 `XSSENTINEL-XSS` —— 一个存储型、浏览器确认的 finding 在
    code-scanning 里的可区分度**与一个反射型完全相同**;`upload_xss` /
    `stored_upload` 有 interop 名但没有 SARIF rule id;`scenario`
    (`core/scenarios.py`,`--scenarios` DSL 确认的多步链)**三张表里全都没有**,
    导出成 `"scenario (XSS)"`。四个类型的三处表已全部补齐。
  - **③ 新门 `tests/test_fix_advice_coverage.py`(12 例)把三条不变量都钉住**,
    含两条反证:注入"删掉 `source_map_exposed` 语料"与"合成一张只在 interop
    表里出现的报告表",门必须各自变红;**另有真实注入验证** —— 把 `scenario`
    从三张表里移掉,`test_every_finding_construction_is_report_visible`
    立刻红并指名 `['scenario']`。门自带防空转断言(表提取必须解出 ≥25 键、
    交集非空、`Finding(...)` 构造点 ≥8),因为"提取器静默返回空集"
    正是它要防的那种静默失效。
  - **判据收窄是关键,而且分两层**:`"type": "..."` 也会出现在 JSON schema 里
    (`"type": "object"`),所以第一层"发射集"刻意取宽,只在**与 report 的
    两张面向浏览器的表求交**之后才判定 —— 于是 `dom_sink` / `inline_handler`
    这类会被扫描器折叠成 `type: "dom"` 的子结果名天然出局,**不需要豁免名单**。
    第二层单独用更严的判据(`Finding(...)` 调用的 `type=` 关键字)抓
    "**根本不在任何表里**"的类型 —— `scenario` 正是这种,求交式判据看不见它。
  - 头一版提取器只走字典字面量,`cors_misconfig` 直接隐身(两个引擎都是
    `Finding(type="cors_misconfig")` 关键字形态)。**门漏掉一个类型就报不出它**,
    这正是本文件存在的理由,已补上关键字形态并写了注释。
  - 语料 123 → **131** 条;`_meta.entry_count` 由测试锁死与实际条数一致。
- **192 例全矩阵复测(Phase 206,与 9-24 基线同口径 10/6/90)**:sync
  **TP113 / FP0 / TN79 / FN0 / ERR0,f1=1.000**(742s);async
  **TP108 / FP0 / TN74 / FN0 / ERR0,f1=1.000**(912s,182 例计分 —— 10 例
  manifest 声明 `engines:["sync"]` 的存储型/二阶链路记 SKIP,不记通过也不记漏报)。
  产物 `benchmark/results/p206_full_{sync,async}.json`。**一处如实记账**:async
  `pos-elem-04` 前两次 attempt 都是 **FN 且 `requests=0`**(第二次直接 180s 超时),
  第三次 TP(20.33s / 29 请求)—— 按 Phase 97 口径这是环境形 FN,runner 的替换
  完整留在 `fn_retry` 注记里可审计(`first` + 三次 `attempts`),不是"跑绿就算数"。
- **外部效度对照第一次量出来(Phase 196b)**:`benchmark/run_cross_tool.py` 让
  XSSentinel / dalfox / nuclei 在**同一批靶**上跑分。文档 1.0 长期写"第三方对照
  需换机器",本机复核推翻了它:GitHub API 与 raw 可达、Go 代理(goproxy.cn)能
  构建 `hahwul/dalfox` v2.13.0(落 `C:\GoWorkspace\bin`,适配器的 `_find_tool`
  本来就按 GOPATH 解析)、nuclei v3.9.0 与完整 `nuclei-templates/dast` 早在机上
  —— 不可达的只有 github.com 的 release 资产下载。**60 例确定性分层切片**
  (按 `(ground_truth, context)` 每族先各取一条,不靠随机种子):
  XSSentinel TP35/FP0/TN24/FN1 **f1=0.986**(346s);dalfox v2.13.0
  TP26/FP1/TN22/FN10/ERR1 **f1=0.825**(1173s,3.4× 慢);nuclei v3.9.0 dast
  TP26/FP0/TN23/FN10/ERR1 **f1=0.839**(49s,7× 快)。产物
  `benchmark/results/phase196_cross_tool.{json,md}` 带工具版本与逐例矩阵。
  我方唯一那条 FN(`pos-xs-01`)是**打分口径**不是判定错误:XS-Leaks 审计层按
  设计给 low/firm,而这里"检出"定义为 high/medium/critical 的 XSS 级 finding;
  该层两个第三方工具根本没有。

### Fixed

- **DOM 汇聚点面:先问浏览器,再决定跟不跟竞品清单**(Phase 197 测量,
  `dev/_p197_sinkoracle/probe_sink_oracle.py`)。dalfox v3.2.0 宣称新增
  `FileReader` / `setAttributeNS` / `parseHTMLUnsafe` / 拖放 / 剪贴板 / 间接
  `eval` 一批 sink;把每条形状在真 Chromium 里用可归因源(location.search /
  hash)实测后:
  `setAttributeNS(null,'onclick', 攻击者串)` **执行**(下次点击即触发)、
  `var f = eval; f(串)` 与 `window['eval'](串)` **执行**、`setTimeout(串)` /
  `new Function(串)()` **执行**;而 `document.parseHTMLUnsafe(攻击者串)` 后
  append 进文档 **不执行**,`dataTransfer` / `navigator.clipboard.readText()`
  的源不是扫描器可归因的位置。所以"竞品加了"里有一条是我们不该加的
  (加了就是给浏览器否认的东西背书的静态主张),而有一条我们真的看不见:
  DOM 通道只 hook 了 `setAttribute`,`setAttributeNS` 投递的 `on*` 处理器
  全程无痕迹。已补 hook 并配**双层测试**(`tests/test_phase197_dom_sinks.py`:
  纯断言 hook 在位且顺序不破坏既有 hook + 真浏览器端到端报命中),
  守卫另做**变异对照**:把 hook 摘掉重跑同一条活体路径,命中集合变为空 ——
  证明这条测试依赖改动本身,不是"修好之后当然过"。
- **基准靶场自己把用例打成 ERROR**(Phase 196b,`benchmark/server.py`):
  `neg-header-01` 的 mode 是 `header_only` —— 把 query 值原样写进**响应头**;
  而全角变形族 `transform.t_fullwidth` 把 0x21-0x7E 整段映射到 U+FF01..U+FF5E
  (整条载荷都越过 U+00FF)。HTTP 字段值按 RFC 7230 只能是 latin-1,stdlib 的
  `send_header` 用 strict 编码 → 处理器内 `UnicodeEncodeError` → **连接在没有响应
  的情况下关闭** → async 侧把 90s 预算全花在一条它根本没拿到答案的用例上,
  严格门因此报 ERROR1。错的是尺子不是扫描器:加 `_safe_header_value()`,
  ≤U+00FF 逐字节原样通过(既有 header 反射期望一个都没动),>U+00FF 转百分比
  转义。**守卫带变异对照**(`tests/test_benchmark_fixture_header.py` 5 例):
  把 helper 打回恒等函数后同一请求必须仍然炸连接 —— 只测"修好之后"的测试
  证明不了任何东西。修后双引擎 strict 切片 **FP0/FN0/ERROR0**
  (sync TP36/TN28,async TP36/TN27 + 1 例 sync-only SKIP),产物
  `benchmark/results/phase196d_quick_{sync,async}.json`。
  范围说明:覆盖靶场 `_respond` 这条汇聚路径(GET `header_only` 模式实测触发);
  POST 与自定义头走同一个 `_respond` 因此同样受保护,但未单独设例。
  range3/range4 靶场当前没有任何"把请求值写进响应头"的模式,该缺陷对它们是
  潜在而非现实,未预先加代码。
- **`<meta http-equiv="Content-Security-Policy">` 不在判定视野里,造成一类 FP**
  (Phase 196b):阻断问询、nonce 复用、gadget 相关性全都只读响应头,而 Chromium
  对 meta 策略与头策略一视同仁。**先实测再改**(五条形状 × 真浏览器,
  `dev/_p196_csp_delivery/probe_csp_delivery.py`):头 enforcing 与 meta enforcing
  都让 dialog 沉默;头/meta 两种 report-only 都不阻断 —— 所以漏看 meta 是**过报**
  而不是漏报。`csp.policies(headers, html)` 把两条通道收进一个结构并区分强制模式,
  `csp.blocks_family()` 读**全部** enforcing 策略(多条同时生效时任一条阻断即阻断,
  不是取第一条就完事);`verifier` 的 inline / attr / js-uri 三个门与 sandbox 的
  升级门同改(sandbox 那条原先把 report-only 也算成"有策略",于是拒绝对一个根本不
  生效的策略做升级 —— 反向的 FN)。报告侧:`scanner_layers` 的 L7 不再拿
  report-only 当"可绕过的 CSP"(没有生效的保护,谈不上绕过),同时第一次能看见
  meta-only 页面的弱策略。测试 `tests/test_phase196_csp_delivery.py` 17 例,
  含 4 例真 Chromium 对照,把判定钉在浏览器行为上而不是钉在这份文件自己的意见上。
  **双引擎同步闭合**:`_scan_csp_async` 加 `html` 形参、调用点
  (`async_scanner.py:503`)传页面 body,两条引擎走同一个 `csp.policies()` 解析;
  测试按 (header, meta) 六种组合逐对比较 finding 数与 `csp_header`,防止再退化成
  "async 只读头"——本仓为这类漂移付过 concat 重试、content-type 降置信、
  JSONP gadget 三次账。
- **被扫页面可以选择接收操作者凭据的源**(Phase 189,工具自身安全):实测
  (requests 2.32.5 / urllib3 2.6.3)跨 host 302 只剥 `Authorization` 与
  header 形 `Cookie`,且按 **host 字符串**判跨源(`localhost→127.0.0.1` 算跨,
  `h:8080→h:9090` 不算),自定义 `X-Api-Key` 与无 domain 的 `--cookie`
  原样送达;aiohttp 3.13.3 则 header 与 jar cookie 全送。现由
  `requester.GuardedSession.send`(逐跳 —— requests 在 `send` 里重入处理重定向)
  与 `async_scanner._session_kwargs`(`on_request_redirect` 剥 header +
  `CookieJar.filter_cookies` 门控 jar,因 aiohttp 在该 hook **之后**才套 jar)
  双侧收口。另:`llm_pool` 的 provider `Bearer` key 改为 `allow_redirects=False`
  (OpenAI 兼容端点不重定向,3xx 落进既有失败分类)。
- **CSP 只读 `script-src` 造成双向判定错误**(Phase 189):
  `script-src 'self'; script-src-attr 'unsafe-inline'` 被整体判为"内联全禁"
  → 反射 `onerror` 被否证(FN)且 payload 预算被 `is_strict_inline` 切到早停档;
  `script-src https://cdn.example.com`(无 `'unsafe-inline'`)里的反射
  `<script>` 判为可执行(FP)。`script-src 'nonce-x' 'unsafe-inline'` 的
  nonce 还会越界吃掉 `script-src-attr` 的 `unsafe-inline`。三处消费者统一到
  家族判定,`verifier` 事件处理器分支改走 `_csp_blocks_attr()`,原文兜底分支
  改为"两家族都封死才否证"。
- **postMessage 探针的同源伪影**(Phase 187,吸收 DOM Invader origin-spoof):
  DOM 引擎的合成消息原以 `origin = location.origin` 派发 —— 带 origin 校验的
  handler 照样触发 sink 被判为跨源可利用,而浏览器永远禁止跨源消息冒充本源。
  改为只派发攻击者可达源(`https://attacker.example` + 沙箱 iframe 的
  `null`),有效 origin 校验的页面测量为沉默;`window.onmessage` 赋值形态
  一并覆盖;命中的 detail 显式写明攻击者源语义。

- **满分的考试里藏着一个陈旧答案**(Phase 189,全量 sync 矩阵抓到):
  `neg-sanitizer-01` 从 TN 变 FP —— 该 safe twin 用"DOMPurify 3.0.6 = 当前版本
  + textContent 安全汇聚"来表达"干净",而 3.0.6 自 CVE-2024-47875(嵌套 mXSS,
  3.1.3 才修)起**确实是易受攻击版本**。判定为真、**靶场时基陈旧**,所以改的是
  靶场不是判定:版本改 3.4.16(`integrity` 保留,否则会触发 sri_bypass
  "跨源脚本无 SRI" high,把一个 FP 换成另一个 FP;该哈希属 3.0.6,已在 docstring
  标明是装饰值)。定点复测 pos/neg-sanitizer-01 = TP/TN。
  同批把 `tests/vuln_server.py` 里两处"用 3.0.0 代表现代版本"的 sanitizer
  fixture 一并升到 3.4.16。

- **`adoptNode` 静默漏报**:它把节点**迁出**原文档,调用一返回 `node.ownerDocument`
  就已变成主文档,污点若在调用之后判定恒为 False,整条 adoptNode 链不报。
  `importNode` 不移动源节点所以踩不到,**正是它掩盖了这个问题**。改为先判污点再调原生。
- **jQuery 两个 FP**:`.text()` 只写文本、`.val()` 只写表单值,HTML 不解析,
  而 `wrapJQ` 判的是"参数字符串含标记" → 一直命中。两者已从包装列表摘掉。
  (`.attr()` 保留:属性值可以是可执行载体,收紧会引入 FN。)
- **jQuery 一整批 FN(更严重)**:`wrapJQ()` 只在 init 与 `DOMContentLoaded`
  各调一次,页面里同步执行的脚本在那之前就用 `$.append()`,6 个形状里 5 个整批 MISS;
  `jQuery.html` 因为内部走 `innerHTML` setter 而命中,正好掩盖了这个问题。
  改为拦截 `window.jQuery` 赋值,一挂上就包装。
- **lint 基线清零**:313 条 ruff(E/F/W:未使用导入、未定义名、死变量等)清零,
  并固化为 CI fail-fast 步骤,防止回潮。
- **README 基线表过期**:async 行仍写"TP104 / FN6 / recall 0.9455"(
  177 Phase 之前的旧账),已更正为 asyncfix 的 TP108/FP0/TN74/FN0。

- **push 精度门禁看不见 43% 的检测面(Phase 190)**:`benchmark.runner --quick`
  的 `per_class=5` 在按上下文字母序轮转的过程中就撞到上限停下,于是每次 push 只测
  5 正 + 5 负、且永远是排在最前面的那几个上下文 —— `html_element` 一家占 48 正 +
  34 负(矩阵的 43%),在 push 门禁里被测量 **0 次**。切片改为"每个
  `(ground_truth, context)` 取一条" = 64 例,正/负两条臂各自覆盖全部 36 / 28 个
  上下文。同时新增 `--strict-gate`(FP0/FN0/ERROR0 才过),取代在 10 例规模上
  "容忍 1 个误报 + 2 个漏报仍绿灯"的 `FPR>20% / recall<50%` 旧阈值;ERROR 也判失败,
  因为"没测到"不能让门禁显得"测过了"。本机(劣化 loopback)实测双引擎零容错通过:
  sync TP36/FP0/TN28/FN0/ERR0 370.3s、async TP36/FP0/TN27/FN0/ERR0(1 SKIP)267.3s,
  产物 `benchmark/results/phase190_quick_{sync,async}.json`。
  CI 侧:push 门禁从"只跑 sync"改成**双引擎都跑且带 --strict-gate**(历史上每一次
  "async 漏了 sync 的修复"都发生在 push 看不见的位置),`benchmark-full` 补 async 臂,
  `nightly-gate` 与 `benchmark-full` 的安装口径对齐 requirements.txt(此前缺 `ast`,
  声称"与作者本机同一入口"的作业里 AST 通道测试其实一直在静默 self-skip)。
- **文档口径与代码脱节**:`ci.yml`、`CONTRIBUTING.md`、`docs/OPTIMIZATION.md` 三处
  把 `--quick` 写成"98 例"(实际长期是 10 例),`run_benchmark.py` 写"10 cases",
  `run_benchmark_batched.py` / `run_dalfox_only.py` 把矩阵写成"98 用例"(现为 192)。
  新增 `tests/test_quick_gate_slice.py`(6 例)把这件事变成门禁:切片必须覆盖每个
  (ground_truth, context) 对、必须确定性、且**文档里写的数字必须等于代码实际产生的
  数字**,陈旧说法以禁止字面量的方式列出。


- **`tests/test_async_hidden_param_mining.py` 自 Phase 189 起就是红的(2 例),且失败
  位置随测试顺序漂移**:该文件的 `_FakeAiohttp` 桩没有 `CookieJar`/`TraceConfig`,
  而 Phase 189 的 async 凭据守卫开始用这两个名字。单跑在 `_egress_cookie_jar_cls`
  的 `aiohttp.CookieJar` 就炸;和别的 async 测试同跑时因为 `_EGRESS_JAR` 已被真
  aiohttp 填过缓存,报错点后移到 `_session_kwargs` 的 `TraceConfig` —— 也就是说
  **结果是顺序决定的**,而这正是"定点批次没跑到这个文件"能把它带到今天的原因。
  补齐两个桩 + 在换 fake 时隔离/还原模块级缓存,并新增一例
  `test_fake_aiohttp_leaves_the_cached_egress_jar_alone` 锁住污染方向:fake 造的 jar
  类若泄漏给后面的 `test_egress_guard.py`(它验的正是**真** `CookieJar.filter_cookies`
  闸门),那套测试就会变成"通过但什么都没测"。
- **source-map 披露发现的 emit 形状(Phase 189 遗留,`test_evidence_coverage` 2 例红)**:
  两处 `Finding(url=..., method=..., **fields)` 让静态审计看不见证据层级
  (helper 其实已经声明了 `evidence_class`,但混在 `**` 里读不出来)。改为
  `sourcemap.disclosure()` 返回**完整** kwargs(含 url/method),两处站点退化为
  可识别的 `Finding(**fields)` 纯转发,并按守卫自己的规矩把这两个 pass-through
  站点登记进豁免名单(带原因)。**层级仍然只声明一处,判定语义零变化**;
  `test_source_map_ingestion.py` 17 例含真服务器端到端,全过。

### Security

- **对外暴露但没设密钥 = 静默**:`--host` 的 help 明写"use 0.0.0.0 to expose
  externally",而 `--api-key` 是可选项,`_check_api_key` 在未配置时直接放行。
  这样起出来的服务会替调用方抓取任意 URL(还带着操作者的 `-b`/`-H` 凭据)并把
  扫描结果回吐给任何能连上端口的人 —— 一个 SSRF 预言机加一个漏洞信息泄露点。
  现在这种组合启动时打一条明确告警(不拒绝:挂在反向代理后面做认证是合法部署)。
  Phase 70 的同源防御**不是**这里的访问控制层:它是浏览器形状的(页面伪造不了
  `Host`/`Origin`),脚本客户端自己挑一个 `Host` 就能过 —— `curl -H 'Host: localhost'`
  实测可通,所以这条结论是量出来的,不是推的。
- **`--host 0.0.0.0 --api-key X` 此前对每个合法远程客户端返回 403**:Phase 70 的
  `Host` 白名单无条件生效,而远程客户端的 `Host` 必然是它真正访问到的地址
  (实测 `Host: 192.168.1.5:8000` → `cross_origin_blocked`),宣传的对外部署模式
  因此根本不可用。改为:**配置了 API key 时 `Host` 白名单让位于密钥**(密钥才是
  那道门),未配置 key 时白名单照旧全量生效;`Origin` 那一半(跨站状态变更)保持
  无条件。四条新测试锁住这个边界,含两条反向对照:无 key 同样请求仍 403、
  有 key 但带外来 `Origin` 的 POST 仍 403、有 key 不带 key 头的请求 401。
- **Flask 前端此前一道同源门都不执行**(Phase 196b,dalfox #1356 同一条修复的
  我方版本):Phase 70 的防 DNS 重组 / 跨站状态变更门写在 `StdlibServer` 里,
  而 `--use-flask`(以及"挂进现有服务"这条文档化用法)走 `FlaskServer`,在未配置
  `--api-key` 时(190 起会告警但仍允许的默认形态)重组页面可以直接 GET 读走扫描
  结果、跨站表单 POST 可以起扫描。测试套件里没有一条走 Flask 路径,于是这个不对称
  活了八个 phase。门抽成共享纯函数 `same_origin_ok()` 由两条前端各自调用(改一次门
  = 改所有对外形态),并补 `Sec-Fetch-Site: cross-site` 拒绝 —— 重组攻击下 `Host`
  与 `Origin` 都"看起来同源",只有浏览器说的这句不是。OPTIONS 预检走例外:它是
  协商不是状态变更,stdlib 的 `do_OPTIONS` 从不经过这道门,拦下来只会让
  `--cors-origins` 明确放行的源连真实请求都到不了(这条功能回归是我落地后实测
  才发现的,已修并补测试)。测试 12 例:共享函数五态 + 两条前端**逐用例同构**断言 +
  反向对照(本地客户端与不带浏览器头的 curl/SDK 不受影响)。MCP 走 stdio,不适用。


### Changed

- **async 引擎 Mixin 化(Phase 191,纯移动)**:`async_scanner.py` 3124 行 →
  **1534 行核心** + `async_scanner_layers.py` 991(预编码/DOM/高级层/请求层/CSP/
  CORS/XS-Leaks/上传/JSONP/盲打)+ `async_scanner_crawl.py` 321(隐藏参数挖掘 +
  端点/source map 挖掘 + BFS)+ `async_scanner_common.py` 270(共享 helper)+
  `async_scanner_verify.py` 136(Phase 183 的 headless 确认外层)。它当时是全库最大
  文件、已是当年拆掉的 `scanner.py` 核心的 2.5 倍,违反本项目第一条约定;而
  "async 漏了 sync 的修复"已经付过两次账(concat 重试、content-type 降置信)。
  **"纯移动"是被量出来的,不是被声称的**:`dev/_p191_baseline.py` 把 42 个方法的
  `inspect.getsource` 逐个哈希存档、搬完再比 —— 25 个换了归属文件、源码逐字节相同、
  无方法丢失;被裁掉的模块级名字逐个验证"全仓零外部引用"才允许消失。
  `_EGRESS_JAR` **刻意不再导出**:`from x import name` 拷的是值,一旦做别名,
  "重置缓存"的测试就会写在别名上而真实缓存照旧 —— 一个不再守卫任何东西的守卫。
  行为侧:64 例 async 切片**逐用例** verdict + findings_count 与拆分前全等,
  **请求数 7415 → 7415**(发包行为都没变),产物
  `benchmark/results/phase191_async_after_split.json`。
- **三个"按文件路径锁定调用点"的守卫改为遍历 async 引擎全部模块**:`test_async_wiring`
  (此前只读 `async_scanner.py` 一个文件)、`test_layer_accounting` 的 SITES 路径、
  `test_evidence_coverage` 的 committed 名单。这三个守卫拆完都**响亮地红了**而不是静默
  放行 —— 正是它们该有的行为;每个还补了一条前提断言(文件数 == 5、每个文件非空、
  必须找到调用点),防止"扫描集合空了"退化成空转。同轮把
  `test_the_guard_sees_the_real_lazy_call_sites_not_just_the_synthetic` 的变异目标
  改为按 (模块, 行) 定位,并修掉 `[^#]*` 跨行正则造成的 5 个假"悬空引用"。
- 40 处裸 `noqa: F401` 补上原因(Mixin 运行时引用 / 可选依赖探测 / re-export
  三类);4 处 `noqa: BLE001` 摘除 —— `select = ["E","F","W"]` 下 BLE 永不触发,
  那些是死注释(其中"reaper never dies"这类设计说明作为普通注释保留)。
- `docs/OPTIMIZATION.md` 修订:现状数字按当前工作树重取(三个大文件原偏差
  100~220 行)、1.1(ruff CI 门禁)标记为已完成、新增 1.0 外部效度章节。

- **对照尺子的四处失真,每一处都先让尺子自证(Phase 196b)**:
  ① 适配器用 `--max-payloads 10 --max-transforms 6` 而门禁跑 14/12 —— 对照里测的
  是比发布口径更弱的自己;预算改为 `benchmark/runner.py` 单一定义
  (`DEFAULT_MAX_PAYLOADS` / `DEFAULT_MAX_TRANSFORMS`),适配器 import 而不是再抄。
  ② 适配器把所有目标拼成 `<path>?q=test`,丢掉了 cookie-tossing 用例需要的
  `sub.localhost` host 别名与 6 条用例的 per-case 旗标(`--oob self` /
  `--audit-xs-leaks`);改为共用 `runner._build_target_url` + `_case_extra_args`。
  **这一改直接改写了结论**:首跑我方 3 个 FN 里有两个(`pos-ctoss-01`、`pos-tb-01`)
  是尺子造成的,修完变 TP —— 差一点就被当成"检测面漏了"去改判定。
  ③ 子进程输出按 locale(本机 GBK)解码,第三方工具吐一个非 GBK 字节就在
  `subprocess.run` 里抛异常;旧错误记账只认两种形状,其余被当成"未检出"计分。
  现在显式 UTF-8 + `errors="replace"`,且**任何** error 一律记 ERR("没测到"),
  不再伪装成 TN/FN。④ 默认端口 8896 落在 Windows 动态保留段的惯用区间(179 的
  教训)→ 迁 18896;新增 `--sample N` 确定性分层切片、被比工具版本戳,以及
  `engine_fingerprint_start/end` —— 我方每条用例都是新起子进程重新 import 引擎,
  树在动的时候逐例数字没法归因,本轮两次作废的 run 就是靠它确认的。
- **依赖双源治理(`requirements.txt`,2026-10-01)**:改为 `-e .[dev,async,ast,api]`
  单行委托,版本约束只留 `pyproject.toml` 一处。此前它把 aiohttp / playwright /
  flask / esprima / pytest* 全部平铺成必装,与 pyproject 的 core + extras 分组
  **语义不一致** —— 两条安装路径装出来的环境不是同一种(按 requirements.txt 装
  会连 dev 测试依赖一起装上)。比文档原建议的 `-e .[dev]` 多带三个 extra,是为了
  与旧文件的**实际安装结果等价**,避免治理顺手把别人的环境降级;刻意不含
  `headless`,因为 playwright 还需 `playwright install chromium`,CI 与 README 都
  把它当独立可选步。已用 `pip install -r requirements.txt --dry-run` 验证可解析
  (`Would install xssentinel-1.0.0`),四个 extra 名与 pyproject 逐字核对无缺失。
- **死代码清理(2026-10-01)**:删 `tests/test_param_miner.py::_crawl_self`
  (重构残留 —— 同一个类里两个真实测试各自内联构造 fake,全库零调用方;删后该
  文件 21 例全过);`tests/_test_coverage_demo.py` → `dev/coverage_demo.py`,并把
  它自带的端口 **8898 → 18456**(8898 正落在 Windows 保留段 8810-9109 内,与上条
  端口迁移是同一个坑);`dev/verify_*_20260902.py` 三个一次性验证脚本归档进
  `dev/attic/`。
- **sandbox.py 第一刀拆分(纯移动,docs 1.3)**:2395 行 → `sandbox_common.py`
  (136 行,两边共用的 Node / Doc / VOID / serialize_text 等 7 个名)+
  `sandbox_parser.py`(1125 行,`_Parser` 与其 32 个专属表)+ `sandbox.py`
  (1320 行,判定半边与 CLI)。依赖严格单向 `common ← parser ← sandbox`,无循环。
  选**兄弟模块**而非 `sandbox/` 包(沿用 `scanner.py` + `scanner_crawl.py` 的既有
  惯例),是为了**外部 import 路径一行不改**,包括 `benchmark/probe_svg_case.py`
  直接引用的私有名 `_SVG_ATTR_CASE` / `_MATHML_ATTR_CASE`,以及 `probe_breakout.py`
  读的 `sandbox.FOREIGN_BREAK`。
  搬运过程中识别并修掉三个"搬家伤":① 定义上方的 `#:` 来源注释会随行区间被丢掉
  (第一版丢了 362 行,而那正是写着"MEASURED, not recalled from the spec"和数据出处
  benchmark 的部分);② 文件尾的 `if __name__ == "__main__":` 不属于任何
  def/Assign,第一版直接删掉了 `python -m xssentinel.core.sandbox` 这个 CLI,
  **而没有任何测试发现**;③ 分区顺序必须**先取 common 闭包再划 parser**,反过来会让
  `serialize_text → NO_ESCAPE_TEXT` 变成 common 对 parser 的反向依赖,直到运行时
  才炸 `NameError`。验收:`ruff check .` 全绿、引用 sandbox 的 12 个测试文件
  **174 例全过**(与拆分前基线逐条一致)、CLI 实跑通过(`state=LIVE`)。

## [1.0.0] - 2026-09-29

首个正式版本。以"检测维度最全、架构最干净、最易扩展"为定位的多层级 XSS
检测框架。

### Added

- **双流水线引擎**:sync(线程池)与 async(aiohttp)两条扫描管线,192 例
  精度矩阵双引擎对齐(async f1=1.000,TP108/FP0/FN0);`--headless` 真无头
  确认双引擎同等可用(async 走专用线程池 + 重放三元组去重,range4 实测
  browser-confirmed 23/23)。
- **九层检测体系**:反射探测、WAF 自适应绕过(23+ 变形家族 REGISTRY)、
  DOM 静态污点 + JS AST 数据流、存储型(注入→展示页)、盲打 OOB
  (自托管监听器 / interactsh)、无头浏览器真实执行确认、模板 SSTI、
  框架 DOM sink(React/Vue/Svelte/Lit/Angular)、传输层(CORS / XS-Leaks /
  header / path / cookie / error-page)。
- **上下文感知注入**:20+ 种反射上下文分类,多反射点按执行优先级选主上下文。
- **场景 DSL**:Nuclei 风格声明式多步检测流;CSP nonce 泄露自动利用链。
- **输入面导入**:批量文件/stdin、HAR、OpenAPI/Swagger、Burp/ZAP 原始请求、
  被动代理(--passive,含可选 MITM HTTPS 拦截)。
- **六格式报告**:HTML / JSON / CSV / SARIF 2.1.0 / JUnit / Markdown,外加
  Burp XML 与 nuclei YAML 模板导出(按 finding 真实载体重放)。
- **HTML 报告统一设计系统**(`core/report_theme.py`):明暗双主题、严重度
  筛选/搜索/排序、payload 一键复制、可复现 PoC 目录、截图证据、覆盖率与
  合规映射章节;零外部依赖,离线可开。
- **verify-fix 复测 / diff 基线对比**:CI 友好的 PASS/FAIL 门禁语义。
- **benchmark 套件**:98 / 192 例精度矩阵、分批抗劣化跑法、range3(SQLite
  应用靶场)与 range4(React/Vue 真实框架 SPA 靶场)双引擎评分。
- **API 服务**(`--serve`,flask extra):任务化扫描、指标、通知;LLM 池
  (`--ai-report`)可选增强。
- MIT LICENSE、CONTRIBUTING.md、SECURITY.md。

### Fixed

- 版本号单一源(pyproject dynamic version;SARIF driver 版本不再硬编码)。
- fresh-clone 可复现:`report_theme.py`、`mxss_verify.py` 入库,本地
  git 排除项升入共享 .gitignore。
- CI benchmark-full / nightly-gate 补 `async` extra;esprima 版本下界对齐。
- HTML 报告自身不成为 XSS 载体:载荷全转义、仅 http(s) URL 可点击、
  客户端 JS 零数据插值(测试锁定)。
- markdown 报告的 GFM 表格注入与围栏击穿;UTF-7 语料条目编码错误;
  header 载荷交付 PoC 编码错位;XHR 去重泄漏(详见 AGENTS.md 178b)。

### Security

- LLM provider 密钥移出版本控制,仅保留脱敏模板。
- 全仓库密钥模式扫描通过(仅合成测试键)。
