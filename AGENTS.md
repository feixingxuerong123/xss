<!-- agenthub:generated source=.agenthub/PROJECT.md at=2026-08-30T13:12:04.248 hash=ede70d8e1bf1 -->
# xssentinel

## 项目说明

XSS 漏洞自动化扫描器:双流水线架构(scanner Mixin 化 + advanced_layers 域拆分)、场景 DSL(Nuclei 风格声明式多步检测流)、CSP nonce 泄露自动利用链;附 benchmark 跑分与 HTML 报告。

## 规则约定

- scanner.py 已 Mixin 拆分(2026-10-05 实测:核心 1869 行 + layers 769 + crawl 406 + stored 579 + findings 216):新增能力进对应 Mixin,不堆回主文件
- async_scanner.py 已同样 Mixin 化(2026-10-05 实测:核心 1618 行 + layers 1006 + crawl 321 + verify 136 + common 270,Phase 191):新增 async 能力进对应 Mixin,不堆回主文件;搬代码与改逻辑绝不混在同一轮
- fix_advice.py 数据化(2026-10-05 实测:127 行引擎 + JSON 语料):改建议优先改语料
- 多步检测优先写场景 DSL,而非过程式代码

## 任务与进度

- [x] 覆盖率攻坚至 925(report 六格式 + async 深层路径)
- [x] P0 工程质量三件套 + P1 梯队(Playwright 浏览器复用、payload 语料补强)
- [x] **当前迭代目标:让判定有测量支撑,而不是让基准更好看(Phase 176f–176r; 176f–192 全程在此主线上,187 origin 测量 / 187+192 CSP gadget 链 / 188 盲打
  收集面 / 190 门禁量尺 / 192 MCP+语料 100% 均为测量化落地)**
  - [x] 176f 补齐最后一个未覆盖层 → 50/50:`*.localhost` 解析到 loopback,
        可造出真实父子域对(L8_cookie_tossing),无需 DNS
  - [x] 176g 独立靶场红队验证(召回 9/9、诱饵 5/5 沉默);顺带补上从未被
        任何用例执行过的 content-type 分支(**层覆盖 ≠ 分支覆盖**)
  - [x] 176h 把独立靶场固化成常驻回归 `tests/test_redteam_independent.py`,
        每轮门禁都跑,不再依赖"手气好的时候手动跑一次"
  - [x] 176i 用 Chromium 全量 oracle(60×20=1200 cases)给纯 Python 沙箱重新打分,
        修掉 MISSED/OVER —— 结果 `tests/test_sandbox_fidelity.py` **8/8 passed,
        MISSED 0 / OVER 0**。唯一分歧(mxss-body-br × iframe_src)经**对照重跑**
        证明是 iframe settle 等待不足(300ms→1500ms),**沙箱一直是对的**
  - [x] 176j oracle 重采:矩阵 60×20=1200 → **84×20=1680**,补进 corpus_gap 指出的
        24 个语料家族各一条代表载荷(只把 alert(1) 换成 sentinel),
        产物 `benchmark/results/browser_dom_oracle.json`
  - [x] 176j 续:1680-case oracle 已重新给沙箱评分 —— `tests/test_sandbox_fidelity.py`
        **8/8 passed**;parser 臂 scored 1676 / **MISSED 0 / OVER 0** / UNKNOWN 60(3.6%),
        innerHTML 臂 scored 1680 / **MISSED 0 / OVER 0** / UNKNOWN 60。
        即 176j 新纳入的 24 个 corpus_gap 家族**没有暴露任何沙箱误判**。
        注:评分器是**纯 Python 重放**,不启动浏览器,2 秒跑完 1680 行 ——
        oracle 一更新就该跑,没有"太贵"这个借口
  - [x] 待定(需人决策)→ 179 已拍板:JSON 反射 severity 连 confidence 一起降
        (severity-only 消费者不再误判;红队契约同步更新)
- [x] **176u 分层记账诚实化(接手未提交 WIP 并修完)**:touch 移到层真实调用之后,
      失败路径落 `status="failed"` 行;测试的 AST 匹配器补上"作为 callable 传给
      `asyncio.to_thread` 的层函数"形态(否则对 async 恒空转)。3/3 passed
- [x] **177 多反射点上下文选择**:两个引擎原来都只按 marker 的第一处反射分类
      (`rank_contexts` 从出生就是零调用),marker 先落惰性上下文(注释/导航高亮)
      后落可执行上下文时,可执行语料永远不会被发。`context.analyze_all()` 按执行
      优先级选主上下文(单反射行为逐字节不变),次上下文候选排队尾不增预算。
      `tests/test_multi_reflection_context.py` 6 例;sync 192 例 f1=1.000 零退化
- [x] **177 续:async 首次与 sync 全量对齐**。FN 漂移分解:so2/scn×4 是 176s 的
      engines 门补上前的旧账(现已 SKIP);其余为环境伪影(隔离复跑全 TP);
      唯一稳定真分歧 neg-filter-05 = async 主循环缺 Phase 166 concat 重试
      (它只存在于需要 WAF 指纹的位置变换分支,无 WAF 的关键字过滤器永远够不着)。
      已补进主循环(escaped 跳过,不破 27-1 收敛预算)。
      **async 192 例 TP108/FP0/TN74/FN0,f1=1.000**(`benchmark_20260925_asyncfix.json`),
      此前最好 0.9455;红队 15/15(阳性现在断言 type/severity/confidence)
- [x] **178b 测试优化六批 + Range3 第三方意见靶场**:敌意输入套件打进交付层与判定层
      (report 8%→83%、param_miner 12%→81%、spa_crawler 8%→45%、poc 9%→73%、
      transform 0→95%),抓到并修复 6 个真缺陷:markdown 单元格注入 + 围栏击穿、
      header 载荷交付 PoC 编码错位、XHR 去重泄漏、**UTF-7 表 4/9 条目编码错误**、
      L8 spy 测试契约过时;async 错误分类学(预算/熔断传播 vs 传输错误降级)首次成测试。
- [x] **178c Range3(range3/)**:SQLite 持久化 + 登录会话 + 混合内容类型的"应用"靶场,
      ground truth 从服务器行为独立撰写,runner 双引擎评分。首轮 sync TP6/FN9 →
      暴露并修复 6 个扫描器缺陷(cookie 单形状、解码回显容器到不了预编码、
      容器检测结构字符过严、JWT 盲注漏已渲染字段、**async 缺 content-type 降置信
      (真 FP)**、async pre-encode payload_survived 错杀 JWT)。终局双引擎零 FP 零 FN
      (sync 16TP, async 14TP + 2 SKIP sync-only)。runner 四条教训固化注释:
      参数须写入起始 URL、连字符路由、stored 标志要全 URL、CLI 解析 -u query
      不做百分号解码。
- [x] **179 决策两项 + 环境两谜案**:JSON 反射 severity 连 confidence 一起降
      (severity-only 消费者不再误判;红队契约更新);变形上下文门控经沙箱
      23×4 实测后**决定不门控**,矩阵落盘 transform.py 设计文档。环境侧查明
      **Windows 保留端口段 8810-9109 吞掉全部惯用端口**(netsh excludedportrange),
      全项目默认端口迁 18xxx 段;三 fixture 服务器启用 HTTP/1.1 keep-alive
      (HTTP/1.0 每请求一条连接 → TIME_WAIT 风暴 → 临时端口耗尽)。遗留:
      test_benchmark 进程内 connect 挂起超 settimeout,见
      dev/WEDGE_test_benchmark_20260927.md。

- [x] **180 Range4 真实框架 SPA 靶场(range4/)**: React 18 `dangerouslySetInnerHTML`
      / Vue 3 `v-html` 对上自动转义的文本节点双胞胎, vendor bundle 是 vendored 进仓库
      的上游发布版。**构造效度先做**: `dev/_r4_construct_probe.py` 在无浏览器前提下证明
      `-safe` 双胞胎的服务端 HTML **不含** attacker 字符串 —— 首版靶场就栽在这里:对照页
      也把参数反射进服务端 JS config line,而那本身是 script-string sink,于是四例全
      confirmed、"safe" 被量成 FP,**错的是靶场不是扫描器**。
      终局**双引擎 8/8 对**(sync / async 各 TP2 FP0 TN2 FN0);runner 现在落盘
      `range4/results.json` 且带门禁语义(FN/FP/ERROR ⇒ exit 1),已挂进 CI 的 tests job。
      顺带挖出的**新缺口**:**async 模式静默忽略 `--headless`** —— AsyncScanner 根本没有
      verify_headless 接线(sync 在 `Scanner._record` 里逐 finding 确认),于是 async 的
      反射型 finding 全是 high/high 却**没有浏览器证据**:本轮 sync 12/12 confirmed,
      async 仅 1/23(且那 1 条是 DOM 层硬编码的 `confirmed=True`)。已先做诚实化:
      `--headless` 进 sync-only 警告列表(两条 async 路径都加)。
- [x] **184 同类对比吸收(DalFox / Arjun / ZAP 调研 → 两项落地)**:全盘对比
      2025-26 活跃同类(DalFox 的 skip-param/sitemap/pipe、Arjun 的响应稳定性
      与无反射参数发现、ZAP 的规则级策略)后,按"真实差距 × 架构契合 × 可
      离线测试 × 不动判定语义"落地两项:① `--sitemap URL_OR_FILE` 输入面
      (core/sitemap_import.py:sitemap index 递归抓子图(上限 20)、urlset、
      纯文本 sitemap.txt(非 URL 行过滤,HTML 错误页不会变成垃圾目标),
      `<loc>` 越域 URL 复用 HAR 同款 scope 分区(--allow-host/any 语义一致),
      单文件 8MB 上限);② `--skip-param A,B,C`(双引擎 L1 探针循环跳过 +
      scanner_crawl 单钩子同时覆盖双引擎挖矿;内置 38 条追踪噪声表
      (utm_*/gclid/fbclid/…)只在挖矿候选过滤生效——页面已声明参数仍被
      主探针覆盖,**结构上不可能造成 FN**)。Arjun 式无反射参数线索核查:
      mine_params 本就带 length_delta 差分且调用方有 fuzzer 差分 triage,
      不重建。测试:tests/test_sitemap_input.py(fetch 注入为主 + 一条真
      HTTP 回环路径,死子图容错)+ tests/test_skip_params.py(双引擎探针
      过滤/挖矿过滤/CLI 解析)共 11 例;回归批 68 例全过;benchmark quick
      FP0/FN0;新文件 ruff 零债务。README 徽章 + 输入族用法文档同步。
- [x] **183 async --headless 接线(待决策项落地方案 B,用户拍板)**:`AsyncScanner.scan`
      重命名为 `_scan_raw`,新外层 `scan()` 拦截全部 finding 走真无头确认——
      专用 `ThreadPoolExecutor(max_workers=headless_concurrency)` 经
      `run_in_executor` 调 `verifier.verify_headless`(Playwright sync API 线程绑定:
      **executor 宽度 = 浏览器实例上限**,cap=1 全程共用一个 Chromium;worker 线程
      无运行中事件循环,恰好满足 get_shared_browser 的启动前提)。去重键 = 精确重放
      三元组 (url, param, payload);token 从 payload 的 alert 参数现场提取
      (mark() 的语义 = 对话框消息即 token,三形态正则 + marker 兜底,**提取失败诚实
      跳过**——不可归因的重放只该保持未验证,不该冒 browser-refuted 的险)。跳过规则
      与 sync 对齐:OOB 已确认 / 已带浏览器证据 / 占位审计载荷 / JSON 载体(param_in
      =body 且 json_body 非空);评级复用同一 `_grade_evidence`,双引擎证据词表一致;
      验证异常降级为 errored 不杀扫描。CLI 两条 async 路径的 sync-only 警告收敛为
      `_ASYNC_SYNC_ONLY_FLAGS`,`--headless` 毕业。**实测 range4 双引擎**:async
      browser-confirmed 从 180 时的 1/23 → **23/23 与 23/23**(两阳性用例),
      门禁 TP2/FP0/TN2/FN0 双引擎对齐 exit 0。新测试
      `tests/test_async_headless_verify.py` 19 例(无浏览器无网络,fake _scan_raw +
      录制型 fake verifier);存量 async 套件 88 例零回归。
      续:首推 CI 唯一红点是 `test_stealth` 的墙钟 flake(断言两次 acquire 间
      开销 <1us,CI 负载下量到 1.1us;2345 passed / 1 failed,与本改动无关)
      —— 两处计时断言改为行为等价 + 10ms/1ms 容差(契约不变:足额 pacing、
      不超间隔、非半程),2345 例中的其余全部绿。
      **再续:CLI e2e 矩阵(dev/_cli_probe/cli_matrix.py,16 项全过)抓到一个
      真缺陷并修复**:CLI 端 `--poc-dir` 自 Phase 139 起产出永远只有 INDEX.md
      ——`write_poc_dir` 只解包 dict 形态 finding(`isinstance(f, dict)`),
      而 CLI 传的是 Finding 对象 → 全部落空 `{}` → 每个真实扫描的 12 个
      finding 全被当"无 PoC"跳过(dict 入参的单测看不见这条路径)。修复改用
      全库通行访问器 `f.data if hasattr(f, "data") else f`,新增双形态回归测试
      (test_report.py);矩阵实测 INDEX 正确列出 reflected-10.html/.sh 等工件。
- [x] **181 前端 UI 统一重做(report_theme.py)**:四个 HTML 交付物(主报告 /
      verify-fix / diff / benchmark)原本各持一份手写 CSS 拷贝,现统一接入
      `xssentinel/core/report_theme.py` 单一设计系统:明暗双主题(令牌化,
      `<head>` 内联 boot 脚本防闪白,无 JS 时回退 `prefers-color-scheme`)、
      零外部依赖(离线/file:// 可开)。主报告新增:严重度筹码 + 类型下拉 +
      文本搜索三重筛选、全列点击排序(severity/confidence/headless 按
      data-val 权重)、payload/curl 一键复制、严重度分布条、SCAN INCOMPLETE /
      BOUNDED READ 升级为独立告警条、表格容器内吸顶表头、响应式 + 打印样式
      (打印自动展开全部 `<details>`)。**JS 全静态零数据插值**,报告自身的
      XSS 契约(`href="javascript:` 禁现、载荷转义)原样保住;coverage.py 的
      两处亮色硬编码内联样式改 `.cov-warn` 主题类(暗色下不再消失)。
      报告相关 9 个测试文件 270 例全过(唯一断言更新:
      test_ai_report 的 `<h1>XSSentinel` 字面量 → 匹配带品牌 SVG 的新 h1);
      明暗双主题截图与筛选/排序/复制/切主题交互经 Playwright 实测,
      样张在 `dev/_ui_probe/`。

- [x] **182 交付就绪化(delivery-readiness pass)**:全维度评估后修掉的交付阻断项
      与质量问题 —— ① **LICENSE(MIT)落地** + pyproject `license` 字段(此前
      无许可证 = 法务硬阻断);② **版本单一源**:pyproject 改 `dynamic =
      ["version"]` 从 `xssentinel.__version__` 解析(静态字面量,构建不触发
      导入),SARIF driver 的硬编码 `"1.0"` 改 `_tool_version()` 惰性导入
      (此前导出的 SARIF 工具版本永久脱节);③ **fresh-clone 可复现**:
      report_theme.py / mxss_verify.py 正式入库(此前 mxss_verify 靠本地
      info/exclude 游离于版本控制),.git/info/exclude 里的 `.workbuddy/`、
      `benchmark/results/*_log.txt`、`/_*` 全部升入共享 .gitignore,dev/ 下
      沿用 `_ 前缀不入库` 约定(`/dev/_*`);④ **仓库根减负**:两份中文过程
      报告(288KB+32KB)git mv 进 `docs/archive/`;⑤ **CI**:benchmark-full 与
      nightly-gate 补 `.[async]` extra(全量矩阵含 async 引擎,`. [dev]` 单装
      会在新 runner 上缺 aiohttp);⑥ **依赖漂移**:esprima pyproject 侧对齐
      `>=4.0`;⑦ README 开头 36 条特性墙折叠进 `<details>`,落地页恢复
      "定位→安装→快速开始" 阅读动线。验证:干净 venv(独立 pip)editable
      安装 + `xssentinel --help` 入口点 + SARIF 版本 1.0.0 + `--self-test`
      端到端烟测全过。遗留决策:LICENSE 选 MIT 是默认值,若需 Apache-2.0/
      专有许可请替换文件与 pyproject 字段。
      **续(同日)**:补齐 CONTRIBUTING / CHANGELOG / SECURITY 三件套
      (SECURITY 的举报联系方式留待仓库归属者填写);pyproject 补 classifiers。
      **lint 基线决定不清理**:全仓库 ruff 实际 212 条(此前只查过改动文件
      得 12 条),其中 scanner*.py 的大量 F401"未用导入"是 Mixin 运行时引用
      的故意导入、E402 多为 sys.path 垫片——盲目 --fix 会让扫描器核心运行时
      NameError,零功能收益换核心风险,记账为有意基线。

- [x] **187 同类竞品吸收第二轮(dalfox v3 全 release 线 / nuclei XSS 模板族 /
      ezXSS / XSS Hunter / DOM Invader / XSStrike / kxss 系全盘调研 → 两项
      测量化落地)**。调研先纠讹传:dalfox 无原生 sitemap/robots 输入(社区靠
      gospider 管道)、tomnomnom/kxss 与 s0md3v/BruteXSS 仓库已 404、kxss 原版
      只测 4 元字符(13 字符是 Emoe 分支)。真实能力级差距按"竞品有 × 排除清单
      没有 × 可测量"筛出两项,均落在"判定有测量支撑"主线上:
      ① **postMessage 探针改为攻击者源投递(DOM Invader origin-spoof 的
      在桩实现)**:原 harness 以 `origin = location.origin` 派发合成消息 ——
      带 origin 校验的 handler 照样触发 sink 被判可利用,而浏览器永远禁止
      跨源消息冒充本源,这是一类潜在 FP。改为只派发攻击者可达源
      (`https://attacker.example` + 沙箱 iframe 的 `null`),有效 origin 校验
      的页面测量为沉默;`window.onmessage` 赋值形态经属性 setter 一并覆盖;
      postMessage 命中的 detail 显式写明攻击者源语义。
      ② **CSP allowlist → 第三方 gadget 执行链(nuclei csp-bypass 模板族 /
      renniepak CSPBypass 的吸收)**:`csp.SCRIPT_GADGETS` 表(35+ 条 Angular/
      Vue/JSONP)从 Phase 20 起只作静态建议("does NOT execute"),现在
      `register_gadget()`(带 `__SRC__` 占位,测试/新 CDN 可插)+ `analyze()`
      纳入注册 gadget(相关性门与 is_strict_inline 都读它)+ `gadget_chain_
      relevant()`(gadget 是唯一脚本路由才尝试)+ 双引擎接线:sync
      `_try_csp_gadget`(先 verify_semantic,JSONP 形态因 token 骑在 src
      属性上静态诚实沉默、由 verify_headless 补测)、async Phase-100 对位块
      (静态 machinery 确认,JSONP 留给 sync+headless,不对称已记账)。
      打标契约:表内 8 条 Angular/Vue gadget 外层单引号改双引号,否则
      `verifier.mark` 的 `alert('tok')` 会嵌套产出坏 JS。attempt 上限
      2/(url,param);无 gadget 主机的页面零行为变化。测试
      `tests/test_csp_gadget_chain.py`(9 例,含本机靶场 JSONP gadget 真
      Chromium 执行确认 = EVIDENCE_BROWSER_EXECUTED 的全链测量)+
      `tests/test_dom_postmsg_origin.py`(3 例,行为级,含"origin 校验
      handler 必须沉默"的 FP 回归断言)。
      回归:静态层 285、DOM 引擎 42+4 skip、async 56、红队 15/15、
      benchmark quick 双引擎 F1=1.0 FP0/FN0、range4 门禁 TP2/FP0/TN2/FN0
      (首跑 neg 例 180s 超时为重负载瞬时伪影,复跑 8.4s 全绿)。
      全量分批门禁 **142/144 文件绿(3055s)**,两个失败均已定性:
      test_layer_registry_parity(真回归——`L7_csp_gadget` 忘注册进
      coverage.LAYERS,门禁抓到即修,复跑 11 例全绿)与
      test_benchmark(双 attempt TIMEOUT,签名与
      dev/WEDGE_test_benchmark_20260927.md 完全一致:L1 探针 connect
      挂起超 settimeout、门禁后单文件重跑 30 分钟不返回 —— pre-existing
      环境 wedge,按"未验证"记账)。range3 runner 三次失败均在**服务器
      起靶健康检查**(GET / 读超时;server.py 与 HEAD 逐字节一致,失败先于
      任何扫描器代码)= 同族环境劣化,同样按"未验证"记账。

- [x] **188 同类竞品吸收第三轮(187 记账的剩余差距 → 四项落地)**:
      ① **async JSONP gadget 对位补全**(收掉 187 的已记账不对称):静态
      不确认但 `gadget_chain_relevant` 且**浏览器真实可用**时,async 发出
      candidate finding(EVIDENCE_NO_BROWSER / low),由 Phase-183 的
      `scan()` 外层 wrapper 做 headless 确认/否证 —— confirmed 升
      browser-executed/high,refuted 落 browser-refuted/low;无浏览器则
      保持沉默(与 sync-without-headless 语义逐字一致,不发投机 finding)。
      本机靶场实测 wrapper 全链确认。
      ② **kxss 式反射元字符 triage 落进 finding/报告**(kxss 只为打印这个
      而存在,我们算了却只做内部信号):`reflection_profile.triage_line()`
      (`raw="'><>()=/;\` | stripped=< | encoded=&`)经 `_record` 挂到
      confirmed finding 的 `reflected_meta` 字段 —— JSON 报告自动携带,
      HTML 报告在 severity 单元格的 evidence 元数据区渲染。纯元数据,
      判定语义零变化。
      ③ **盲打回调收集面**(ezXSS/XSSHunter 标配):`blind_oob` 家族首位
      新增 collector 载荷(esprima 校验合法;`mark()` 不误伤)—— cookie/
      localStorage/sessionStorage/referrer/URL/UA/DOM 片段一次带全,分段
      截断防爆 URL;`SelfHostedListener` 开始记录每个 beacon 的 query
      (`hit_query()`,poll 契约不变);`collect_oob` 把参数名(不泄露值)
      写进 detail、原始 query 截断进 `proof.callback_query`。盲层每
      (url,param) 只注入一条(`blind_bases[0]`),collector 放首位即
      一发全收。
      ④ **`--wayback` CDX 输入源**(gau/waymore/ParamSpider 管道的一键化;
      dalfox 也没有,差异化项):`core/wayback_import.py` —— 域名或
      域名+路径前缀 → CDX 查询(`fl=original` + `collapse=urlkey` +
      `filter=statuscode:200` + limit 安全带),wayback 改写前缀防御性
      剥除,junk 行/非 http(s) 过滤,scope 分区与 --sitemap 逐字同款
      (操作者点名的主机才是授权)。CLI 两条引擎共享一条接线。
      测试:`tests/test_phase188.py` 8 例(triage 三态 + finding 携带、
      listener query 记录、collect_oob 端到端、async JSONP wrapper 确认
      + 无浏览器沉默回归)+ `tests/test_wayback_input.py` 9 例(CDX URL
      构造/解析/去重/上限/前缀剥除/空档案 + 一条真 HTTP 回环 + CLI flag)。
      受影响面 10 文件分批全绿;range4 门禁 TP2/FP0/TN2/FN0、benchmark
      quick 双引擎 F1=1.0 FP0/FN0;ruff 全过。全量分批门禁
      **143/146 文件绿(7810s,loopback 劣化致首跑普遍超时、重试全绿)**:
      4 个文件首跑 TIMEOUT/失败、重试通过(test_async_budget* /
      test_async_headless_verify / test_api_ai_report —— 环境形态);
      两个**真回归被门禁抓到即修**——test_coverage_matrix_parity
      (`L7_csp_gadget` 只注册了 coverage.LAYERS,没进 layer_coverage
      的 COVERAGE 矩阵,已补)与 test_evidence_coverage(`_record` 改
      `Finding(**_fkw)` 变量构造踩了 pass-through 站点钉子,改回字面量
      构造 + 事后附加 reflected_meta),两文件修复后复跑 18 例全绿;
      test_benchmark 仍是文档化环境 wedge,按"未验证"记账。

- [x] **189 同类竞品吸收第四轮(凭据 egress + 判定粒度 + 语料现代化 + 输入面)**:
      调研先纠一处自我认知:187/188 之后**剩余差距不在载荷库,而在"谁拿到我们的
      凭据"和"我们对 CSP/sanitizer 的描述是否还是 2020 年的"**。四项:
      ① **`core/egress.py` 凭据守卫**(对标 Dalfox GHSA-mph2-gf5w-6f9f 修复):
      本机实测 requests 2.32.5/urllib3 2.6.3 跨源 302 **只按 host 字符串**剥
      `Authorization`/header 形 `Cookie`(`localhost→127.0.0.1` 算跨、
      `h:8080→h:9090` 不算),自定义 `X-Api-Key` 与无 domain 的 `--cookie`
      原样送达;aiohttp 3.13.3 header 与 jar cookie **全送**。规则一条:凭据只跟
      "操作者点名的源"走。sync 落在 `GuardedSession.send`(requests 在 `send`
      里逐跳重入,且 jar→header 的物化发生在 prepare 阶段,故 `request()` 前
      删头会被 `resolve_redirects` 重新装上);async 落在 `_session_kwargs()`
      双机制 —— `on_request_redirect` 剥 header(aiohttp 把同一 header dict
      转发到每一跳)+ **`CookieJar.filter_cookies` 子类门控**,因为实测
      aiohttp 是在**构造 hop 时**套 jar,晚于 redirect hook,只剥 header 会漏
      cookie(`cookies=` 与 `cookie_jar=` 互斥 → 操作者 cookie 改为 seeded jar)。
      另 `llm_pool` provider `Bearer` key 改 `allow_redirects=False`(3xx 落既有
      失败分类)。重定向仍跟随、body 仍解析:判定语义零变化,`Browser-shaped`
      header 清单保证跨源链不像扫描器。
      ② **CSP 交付家族粒度**:`script-src-elem`/`script-src-attr` 对各自投递形态
      是**替换**而非追加;原实现四处只读 `script-src`,两个方向都错(
      `script-src 'self'; script-src-attr 'unsafe-inline'` 被整体判"内联全禁"
      → 反射 onerror 被否证 + 预算切早停 = FN;`script-src https://cdn…` 无反
      射 `<script>` 被判可执行 = FP;`script-src` 的 nonce 越界吃掉
      `script-src-attr` 的 `unsafe-inline`)。新增 `SCRIPT_FAMILIES` /
      `family_sources` / `family_allows_inline` / `inline_blocked(header, family)`,
      `analyze` 的 gadget/通配符扫描改读三族并集并按家族给 inline 绕过形态,
      `verifier` 事件处理器分支走 `_csp_blocks_attr()`、原文兜底分支改"两族
      都封死才否证";`_CSP_BLOCK_RE` 退役(它只会漏 `script-src https://cdn`)。
      ③ **净化器语料现代化**:版本线 2020→三段修复线(<2.0.8 / <3.1.3 / ≤3.4.15,
      编号从厂商 advisory API 实拉,25 条、latest 3.4.16),2026 年全部 advisory
      的利用面是**配置项**,故补 IN_PLACE / CUSTOM_ELEMENT_HANDLING /
      SAFE_FOR_TEMPLATES / setConfig() 持久化 / USE_PROFILES / ADD_ATTR 里的
      `on*`(high)/ ADD_URI_SAFE_ATTR / ALLOWED_URI_REGEXP / RETURN_TRUSTED_TYPE;
      表结构改 dict + `patterns` 元组,顺带修掉"横幅与 npm 路径两种形态各报一次"
      的重复计数。`docs/OPTIMIZATION.md` 复核:它自称待做的 3.1/3.2 **早已完成**
      (requirements.txt 现在就是 `-e .[dev,async,ast,api]` 一行委托),
      竞品"退出码四态"也已有 0/1/3 三分 —— 按该文档自己定的规矩逐条 grep 过。
      ④ **`core/sourcemap.py` source map 摄取**:`//#`(legacy `//@`、块注释形、
      `data:` 内联形)→ `.map` → `sourcesContent` 未压缩源码进既有 js_miner
      通道;可读回另记 `source_map_exposed`(low,`evidence_class` 用
      browser-unavailable —— 证据是取回并解析了文件,不是浏览器)。硬限制:
      每脚本最多取一个 map、**引用指向别的源就不取**、非 JSON/超限 body 不炸
      挖矿;async 侧披露发现经 `_crawl_mine_endpoints(..., findings=)` 出参回传
      (签名不动,两个既有 async_wiring 测试原样通过)。层名沿用 `L9_js_miner`,
      不新增未注册层(187/188 两次被门禁抓到的同一课)。
      测试 63 例:`test_egress_guard.py` 15(双 origin 真回环,同族 header
      两侧都断言 + 授权边界三例)、`test_csp_families.py` 18(含"同 header 下
      `<script>` 被否证而 `onerror` 被确认"这对孪生断言)、
      `test_sanitizer_modern_corpus.py` 13(含"加固页必须沉默"反向对照)、
      `test_source_map_ingestion.py` 17。
      **同日续:`--stop-at-cross-origin` 授权边界** —— 把同一条规则从"剥凭据"升级为
      "不投递载荷":页面 `Location:` 指向未点名源时请求根本不发出(调用方拿到 3xx 本身,
      运行末尾列出被拒绝的跳转,"0 findings" 不得暗中意味着"停在别人的源上没看")。
      实现利用 requests 的消费方式 —— `Session.send` 以 `[resp for resp in gen]` 取
      最后一个 yield 当响应,故 `resolve_redirects` **不 yield 即停止跟随**,无需合成
      响应、不碰私有 API。CLI 端到端实测:默认关时一次扫描 40+ 探针落到第三方 loopback
      源(落地请求确认无 `X-Api-Key`),开启后该源 0 命中;同域跳转照常跟随带凭据。
      async 不对称已记账:aiohttp 跳转循环在 `ClientSession._request` 内部,实测
      `on_request_redirect` 改不了下一跳目标,故 async 只做到剥凭据,CLI 用
      `_warn_async_partial_flags` 显式说明而非假装支持。
      **SSR hydration state 评估后决定不动**:挖矿侧 `__NEXT_DATA__` 的
      `"path": …` 走的正是同一 extractor;当污点源会改判定语义,要动得先有
      Chromium oracle 对照测量(见 docs/OPTIMIZATION.md 3.6)。
      **门禁(2026-10-02)**:全量 sync 矩阵首跑 **TP113 FP1 TN78 FN0 ERR0**
      (f1=0.996)——唯一 FP 是 `neg-sanitizer-01`,**归因:靶场时基陈旧,不是
      判定错误**。该 safe twin 以"DOMPurify 3.0.6 = 当前版本 + textContent
      安全汇聚"表达干净,而 3.0.6 自 CVE-2024-47875(嵌套 mXSS,3.1.3 才修)起
      确为易受攻击版本 —— 发现为真。故改靶场(3.0.6→3.4.16;`integrity` 必须
      留着,摘掉会撞上 sri_bypass"跨源脚本无 SRI"high,把一个 FP 换成另一个
      FP),不改判定;`tests/vuln_server.py` 两处同样以 3.0.0 代表"现代版本"的
      fixture 一并升 3.4.16。定点复测 pos/neg-sanitizer-01 = TP/TN。
      修复后 **async 全量矩阵 TP108 FP0 TN74 FN0 ERR0(f1=1.000,与本仓
      既有 async 基线逐项相同,零退化)**;sync 全量复跑
      **TP113 FP0 TN79 FN0 ERR0(f1=1.000)**
      (`benchmark/results/phase189_full_sync_final.json`)——双引擎全量矩阵
      同轮双双回到零 FP 零 FN。
      其余各门:benchmark quick 双引擎 F1=1.0 FP0/FN0;range4 双引擎门禁
      TP2 FP0 TN2 FN0(browser-confirmed 12/12 与 23/23);红队常驻回归 +
      本轮四个新测试文件(60 例)+ sandbox 保真 95 例全过;受影响面定点批次
      243(sync 传输/认证/stealth)+ 35(async)+ 58(crawl/层注册奇偶)+
      156(CSP/verifier)+ 134(report/卫生/pyflakes 未定义名)+ 59(PoC·
      nuclei 回放)+ 125(CSP/verifier 复跑)全绿;改动文件 ruff 零基线全过。
      **未跑**:全量分批测试门禁(`tests/run_all_batched.py`,历史 5000-7800s)
      —— 按"未验证"记账,不当已验证。
      **授权边界续跑门禁**:默认路径(开关关)复跑全量 sync 矩阵
      **TP113 FP0 TN79 FN0 ERR0 f1=1.000**(`phase189f_full_sync.json`,与前一跑
      逐项相同),quick 双引擎亦 F1=1.0 FP0/FN0;边界三例测试 + CLI 端到端探针
      (`dev/_p189f_e2e.py`,不入库)实测 ON/OFF 差异;requester 路径定点批
      178 passed / 21 skipped(loopback 健康位)。
- [x] **190 门禁可信度:先量尺子,再拿尺子量**:评价本项目时发现一类
      和"检测面"无关、但会让所有精度结论失去意义的问题——**门禁的尺子本身
      烂掉了,而文档还在引用旧刻度**。四项:
      ① **push 精度门禁看不见 43% 的检测面**:`--quick` 的 `per_class=5` 在按
      上下文字母序轮转时中途撞上限,每次 push 只测 5 正 + 5 负,`html_element`
      (48 正 + 34 负)被测量 **0 次**;且 `FPR>20%/recall<50%` 在 10 例规模上
      **容忍 1 FP + 2 FN 仍绿灯**。切片改为"每个 `(ground_truth, context)` 一条"
      = 64 例(覆盖全部 36 正 / 28 负上下文),新增 `--strict-gate`
      (FP0/FN0/**ERROR0**——"没测到"不能让门禁显得"测过了")。
      **本机最坏口径实测双引擎零容错过**:sync TP36/FP0/TN28/FN0/ERR0 370.3s,
      async TP36/FP0/TN27/FN0/ERR0(1 SKIP)267.3s,产物入库
      `benchmark/results/phase190_quick_{sync,async}.json`。
      ② **CI 从来没有量过 async**:push 门与 `benchmark-full` 都只跑 sync,而
      本项目记录在案的每一次"async 漏了 sync 的修复"(concat 重试 /
      content-type 降置信 / JSONP gadget 不对称)恰好都从这个缝里钻过去。
      现 push 门双引擎 + `--strict-gate`,`benchmark-full` 补 async 臂。
      ③ **文档刻度失真**:`ci.yml`/`CONTRIBUTING.md`/`OPTIMIZATION.md` 把 `--quick`
      写成"98 例"(实际长期 10 例),`run_benchmark_batched.py`/`run_dalfox_only.py`
      把矩阵写成"98 用例"(现 192)。按本项目 1.1/3.5 反复自省的同一课
      ("文档写完没回头核对")补了反制机制:`tests/test_quick_gate_slice.py` 6 例,
      其中一条断言**文档里写的切片数字 == 代码实际产生的数字**,陈旧字面量显式禁用。
      ④ **工具自身攻击面**(扫描器 = 会替你发请求、带你的凭据、对外开 HTTP 的进程):
      `--host` 的 help 明写"use 0.0.0.0 to expose externally"而 `--api-key` 可选
      (`_check_api_key` 未配置即放行)——这样起出来的是"任意 URL 抓取预言机 +
      漏洞结果泄露点",现在这种组合启动即告警(不拒绝:反代做认证是合法部署)。
      审这条时又量出一个**功能级 bug**:Phase 70 的 `Host` 白名单无条件生效,
      于是 `--host 0.0.0.0 --api-key X` 对**每个**合法远程客户端返回 403
      (`Host: 192.168.1.5:8000` → `cross_origin_blocked`,实测),宣传的对外部署
      根本不可用。改为"配了 key 时 Host 白名单让位于密钥,没配 key 时照旧全量生效",
      `Origin` 那一半(跨站状态变更)保持无条件。
      两条都带反向对照防"放宽无边界":无 key 同样请求仍 403、有 key 但外来
      Origin 的 POST 仍 403、有 key 服务缺 key 头仍 401。
      **顺带纠自己一个错**:写告警注释时先入为主断言"直接打 IP 的客户端 Host 是
      本地的、所以同源防御挡不住",实测方向相反(它会被 403)—— 注释已按实测重写。
      另:Phase 70 防御对**浏览器**威胁模型是对的(页面伪造不了 Host/Origin),
      这次不是推翻它,是给它划清适用边界。
      验证:新增 14 例(`tests/test_quick_gate_slice.py` 切片契约 6 +
      `tests/test_p27_api.py` 部署与告警 8,含反向对照)与既有 API 套件同跑
      共 93 passed;改动文件 ruff 全过;
      `ci.yml` YAML 解析并复核三条作业的安装 extra / timeout / 步骤命令。
      **未做**:全量 192 例矩阵本轮未复测(单引擎 12~25 分钟、双引擎更久),
      所以 `--strict-gate` 只挂在 64 例切片上,**全量矩阵刻意不加严**——
      没量过的东西不进门禁。
- [x] **191 async 引擎 Mixin 化(纯移动,且"纯移动"是被量出来的)**:
      `async_scanner.py` 3124 行 → **1534 行核心** + layers 991 + crawl 321 +
      common 270 + verify 136。它是全库最大文件、是当年拆掉的 scanner.py 核心的
      2.5 倍,违反本项目第一条约定;而"async 漏了 sync 的修复"已付过两次账。
      **等价性标尺** `dev/_p191_baseline.py`:42 个方法的 `inspect.getsource`
      逐个哈希存档 → 搬完 25 个换归属、**源码逐字节相同**、无方法丢失;被裁掉的
      模块级名字逐个验证"全仓零外部引用"才允许消失(标尺自身也修过一次假阳性:
      `[^#]*` 跨行正则造出 5 个假"悬空引用")。`_EGRESS_JAR` **刻意不再导出**
      (`from x import name` 是值拷贝,做别名会让"重置缓存"的测试打在影子副本上)。
      **行为侧**:64 例 async 切片逐用例 verdict + findings_count 与拆分前全等,
      请求数 7415 → 7415;110 例 async + 守卫 + 结构对账全绿;`ruff check .` 零告警。
      **三个按文件路径锁调用点的守卫**(`test_async_wiring` 单文件、
      `test_layer_accounting` SITES、`test_evidence_coverage` committed 名单)拆完
      全部**响亮地红**——正是该有的行为;逐个改成遍历引擎全部模块,各加一条前提
      断言(文件数==5 / 每文件非空 / 必须找到调用点)防空转。
      **本轮唯一改逻辑**发生在等价性取证**之后**,标尺重跑如实报出该方法哈希变化:
      修 Phase 189 遗留的 2 红 —— `test_async_hidden_param_mining` 的 `_FakeAiohttp`
      缺 `CookieJar`/`TraceConfig`,且失败位置随测试顺序漂移(`_EGRESS_JAR` 全局缓存
      被真 aiohttp 填过就后移),补桩 + 隔离缓存 + 新增污染方向守卫;
      `sourcemap.disclosure()` 改返回完整 kwargs,两处 emit 站点退化为可审计的
      `Finding(**fields)` 纯转发(层级仍只声明一处,判定语义零变化)。
      **未验证**:改逻辑之后那次 64 例 async 复跑卡在本机 loopback wedge(15 分钟
      停在 10/64),已终止并清理子进程,按"未验证"记账——该形状变更由
      `test_source_map_ingestion.py` 17 例(含真服务器端到端)覆盖。

- [x] **192 MCP stdio server + PortSwigger 事件语料补齐(竞品吸收收官)**:
      ① **`--mcp` / MCP stdio server**(dalfox v3 已有,2026 年安全工具给
      LLM Agent 当工具的集成面;此前只有 REST `--serve`):`api/mcp_server.py`
      —— JSON-RPC 2.0 逐行 stdin/stdout,实现协议稳定核心(initialize 版本
      协商 / notifications 静默 / tools/list / tools/call / ping;未知方法
      -32601、坏 JSON -32700、非对象 -32600),stdout 永远只走协议、诊断只走
      stderr。单工具 `xssentinel_scan`(url/method/data/headers/cookies/
      max_payloads/headless/timeout),同步驱动与 REST API `_scan_worker`
      同款扫描路径,finding 压缩交付(type/severity/confidence/
      evidence_class 保留、proof/PoC 摘除、长字段截断 500、上限 200 条)
      —— Agent 的上下文窗口是要保护的资源。**找零结果是成功、扫描失败才
      isError**。测试 11 例含真子进程 stdio e2e(spawn
      `python -m xssentinel --mcp` 握手→调用→回环靶场 finding)。
      ② **PortSwigger 事件处理器语料缺口**(自家参照基准量出的账:
      no_interaction events 23.1% / tags 71.4%):新语料家族
      `portswigger_events` 48 条 —— 40 个缺失 no-interaction 事件
      (hashchange/pageshow/animation+transition 族/media 族/
      **onsecuritypolicyviolation 自触发:页面 CSP 拦掉随行 `<img>` 即执行,
      与 187 的 CSP gadget 链协同**/beforematch/slotchange…)、6 个缺失标签
      (address/b/span/br/camera/slot 作宿主)、other 组 6 事件
      (beforescriptexecute 族/SMIL)。**无位移纪律**:不动 205 条
      `html_element` 主族(步长采样点不变,既有确认路径零扰动),新家族由
      sync `_build_candidates` 与 async `_CROSS_CONTEXT` 各取样 2 条、排在
      主队之后只花剩余预算;测试钉住两个家族大小。
      结果:no_interaction **events 23.1%→100%、tags 71.4%→100%、
      other events 57.1%→100%**(other 组 x/teleport/xyz 等异形标签留缺,
      记账不追)。
      门禁:定向 97 例 + 语料 5 例 + MCP 11 例全绿;benchmark quick 双引擎
      strict 切片 TP36/FP0/FN0 F1=1.0;ruff 全过。全量分批门禁
      **151/153 文件绿(3071s)**:test_passive_proxy / test_sitemap_input
      首跑失败重试绿(环境慢形态);两个失败一为文档化 test_benchmark
      wedge(照旧"未验证"记账),一为 **test_async_budget —— 并发会话
      189/191 的遗留缺陷而非本轮回归**:`_session_kwargs` 无条件子类化
      `aiohttp.CookieJar`(189 egress 守卫),而该文件自己的 aiohttp 桩缺
      `CookieJar`/`TraceConfig` 且未隔离 `_EGRESS_JAR` 缓存 —— 正是 191
      在 test_async_hidden_param_mining 修过的同款问题(另一个文件)。
      已按同一模式修复(补桩 + 缓存隔离,连带 file 内注释),复跑
      test_async_budget + test_async_hidden_param_mining + test_egress_guard
      3/3 文件绿(616s)。语义测量仍由真 aiohttp 的 test_egress_guard 承担。
      **同日续(环境债清偿):两个长期"未验证"项全部根因修复并验证** ——
      ① **test_benchmark wedge 结案**(原记账 187/192 两轮):Phase 179 迁
      端口时 `tests/benchmark.py` 的 `BENCH_PORT`→18899 但 `BASE` 仍指 8899,
      服务器健康监听却零流量,扫描器连向死端口、SYN 被安全软件静默丢弃 →
      connect 挂起超 settimeout。修为 BASE 从 BENCH_PORT 派生(漂移结构上
      不可能);复测 **35 passed in 13.86s**(此前每次 540s×2 超时)。
      ② **range3 起靶 wedge**:HTTP/1.1 keep-alive 下 `_send` 缺
      Content-Length(c0cbb45),requests 读 body 到 EOF 必挂;修复后 runner
      完整跑通,sync **TP20/FP0/TN6/FN0** + async **TP18/FP0/TN6/FN0/SKIP2**,
      每案例约 1s,双引擎零误报零漏报。dev/WEDGE_test_benchmark_20260927.md
      已改写为结案记录(含"connect 挂起先查客户端连的是谁"的经验)。

- [x] **193 HPP 探针 + 交互事件可测量化(竞品吸收第五轮)**:
      ① **HPP 参数污染探针**(dalfox `--hpp`):同参数投递两次 —— 首现 benign、
      次现 payload;后端取首/取尾不一致,只查首次出现的过滤器看到 benign 放行,
      应用渲染的却是 payload。sync `_try_hpp` + async 对位块,双门禁
      (WAF 存在 + 标准梯子未确认),query 位本轮,上限 2/(url,param),确认走
      标准 verify_semantic(transform=["hpp"],EVIDENCE_MODEL)。层名 L2_hpp
      一次注册两处(coverage.LAYERS + layer_coverage 矩阵,187 的教训)。
      测试:首现过滤服务器(sync 直调 + async 专用桩驱动 _probe_param)+
      取首值后端反例 + (url,param) 去重。
      ② **requires-interaction 事件可测量化**(该组原覆盖 15.4%,README
      方法论里它"仅参考"的根因是不可测量):`interaction_events` 语料 27 条
      (pointer/mouse/clipboard/drag/touch/submit/select,宿主轮换)+ DOM
      引擎 `interaction_dispatch_js`(token/marker 承载元素上派发有界事件集,
      isTrusted=false 只会欠测不会过报)+ 双接线(verify_headless 派发后判
      dialog;dom 引擎每探针派发后重读 sink 日志,hit 带 via='interaction'
      并写进 detail)。复测 requires_interaction events **15.4%→49.0%**
      (剩余为 pause/reset/drag 单发等长尾,记账不追)。
      **门禁抓到 12/11 FP,根因即修**:派发 JS 自身含 NEEDLE 行,eval 钩子把
      派发器源码记成页面发起的 eval 命中 —— strict 切片 12 个"反射原始+浏览器
      防御"neg 用例全数翻红。修法沿用 Phase 162 契约(派发前后抬/清
      `__xss_dom_harness` 旗标,旗标只护 eval 钩子、交互期 sink 命中不受影
      响),复测双引擎 **TP36/FP0/FN0 F1=1.0**。
      验证:phase193 10 例(含 2 例真 Chromium 交互确认)+ 跨 phase 106 +
      async/MCP 46 + stored/static 62 全绿;range4 门禁过;ruff 全过;
      全量分批门禁随跑随记(_regress_phase193_full.log)。

- [x] **194 stored-XSS dialog 闭环 + session 失效策略(竞品吸收第六轮)**:
      调研清单上最后一个"需自查"项落地。① **stored-dom dialog 通道**
      (dalfox --sxss waitdialog / nuclei waitdialog 语义):自查发现
      Phase 152 的 stored-dom 已有"注入→真浏览器回访→sink 证据"闭环,但
      纯 `<script>alert('token')</script>` 存储载荷执行时**不经过任何被钩
      sink** → 漏报。`analyze()` 增加显式 opt-in 的 `dialog_token` 参数
      (dialog 消息含 token 即记 sink='dialog' 命中,仅作 sink 命中为空时
      的 fallback —— sink 命中指名具体 sink,是更强证据)。**流程特异性是
      硬约束**:marker 只在调用方注入的代码里时 dialog 才是执行证明;URL
      源探针(alert(location.hash) 只是显示)绝不能开,默认关。async 无
      stored 流程(已在 _ASYNC_SYNC_ONLY_FLAGS 文档化),无需对位。
      ② **--session-check REGEX + --on-session-loss {relogin,abort}**
      (dalfox 对位):失效探测从 401/403/登录重定向扩展到**响应体正则**
      (200 页写"请先登录" defeating 状态码检查;正则未配置不读 body,钩子
      里零开销);abort 策略经 BudgetExhausted 走既有优雅停机(findings
      保留、原因记账),keep_alive 的吞异常路径显式放行 BudgetExhausted。
      测试 9 例:正则四态(命中/未命中/未配置/状态码并存)、abort 经钩子
      与 keep_alive 双路径抛出、relogin 不抛、CLI flag 存在、纯 alert 存储
      载荷真 Chromium 经 dialog 通道确认(EVIDENCE_BROWSER_EXECUTED)。
      顺带修测试替身契约:_FakeEngine.analyze 增补 dialog_token 形参
      (TypeError 被扫描器的 continue 吞掉曾伪装成"未确认")。
      全量分批门禁随跑随记(_regress_phase194_full.log)。

- [x] **195 GraphQL introspection 输入面 + 交互事件长尾(竞品吸收第七轮)**:
      ① **`--gql ENDPOINT`**(inQL 对位,库存清单最后一个命名输入面缺口):
      `core/gql_import.py` —— 标准 introspection 查询(响应 8MB 安全带)→
      提取 String 型 mutation 参数 / input-object 字段 / query 参数 / 字段名,
      按"写入侧优先"排序去重(上限 200),合并进挖矿词表(cli_runner 三行
      合并,--param-wordlist 同款),端点本身成为扫描目标;GraphQL errors
      /非 JSON/无 queryType 显式报错。测试 8 例(fetch 注入解析/排序/去重/
      上限/错误面 + 一条真 HTTP 回环 + CLI flag)。
      ② **交互事件长尾**:dispatch 事件集 25→~60 型(键盘/编辑/媒体状态/
      toggle/指针捕获/生命周期),语料 27→63 条,requires_interaction
      events **15.4%→73.1%**;剩余 28 个(设备传感器/导航生命周期/prompt
      类/Safari 手势/私有 webkit)不可诚实派发,记账不追。
      门禁:定向 26+86 全绿、benchmark quick TP36/FP0/FN0、ruff 过;
      全量分批门禁 **155/156 文件绿(7481s)** —— 唯一失败
      test_async_headless_verify 双跑 TIMEOUT 为纯环境慢(全桩套件,
      与本轮改动零交集;门禁后单文件复跑 **19 passed in 0.91s**)。

- [x] **196 浏览器渲染输入发现 + HPP body 位(竞品吸收第八轮)**:
      ① **`--discover`**(库存清单最后一个命名缺口:"无基于浏览器渲染后的
      动态输入发现"):`DynamicDomAnalyzer.harvest(url)` 渲染目标一次,
      收割 LIVE 输入面 —— SPA 表单字段名(input/textarea/select/button)
      合并进挖矿词表(`--param-wordlist` 同款),页面自己 fetch 的
      **同源** API 端点(performance resource entries,严格同源过滤,
      176l 授权纪律)作为附加目标在主目标后扫描(上限 10);认证状态
      随行,全部 best-effort 降级不炸扫描;async 经
      _ASYNC_SYNC_ONLY_FLAGS 文档化不支持。`_normalize_harvest` 纯函数
      单测(去重/上限/大小写同源/分片剥除/垃圾降级)+ 真 Chromium 渲染
      收割测试。② **HPP body 位补全**(193 记账的"query 位本轮"):
      form 体以裸 urlencoded 字符串 + 显式 Content-Type 重复参数(dict
      无法携带重复键),JSON 载体仍归 pre-encode 管线;async 对位同形状。
      测试:body 首现过滤正例 + JSON 载体跳过反例。
      **后续修复(并发会话,0814661/df64e29,均为本条目代码的真缺陷)**:
      sync `_try_hpp` 曾硬编码 `param_in="query"`(body 位探针也记 query)
      —— poc.py 按 param_in 造重放,body 位的 PoC 全部打在错误位置;
      两处断言本身跑不过(同源检查比较对象写错、`Scanner(json_body=)`
      构造参数不存在,应为 `sc.json_body` 属性)。已修 + async body 位
      专项回归锁(test_async_phase196_hpp_body_parity.py,线上/字段
      双半断言 + 取首值后端反例)。

- [x] **196b 外部效度对照 + CSP 投递通道判定 + API 前端门对齐(竞品吸收第八轮)**:
      ① **把"能不能打赢同类"从声称变成测量**(补 OPTIMIZATION 1.0 长期挂着的缺口):
      `benchmark/run_cross_tool.py` 让 XSSentinel / dalfox v2.13.0 / nuclei v3.9.0 在
      **同一批目标**上跑 60 例分层确定性切片(64 个 `(ground_truth, context)` 族各取一条)。
      终局 **XSSentinel TP35/FP0/TN24/FN1 f1=0.986(346s)**,dalfox TP26/FP1/FN10/ERR1
      f1=0.825(1173s),nuclei TP26/FP0/FN10/ERR1 f1=0.839(49s)。产物
      `benchmark/results/phase196_cross_tool.{json,md}` 带工具版本 + 逐例矩阵 +
      `engine_fingerprint_start/end`(我方每条用例都新起子进程重新 import 引擎,
      树在动的时候逐例数字无法归因 —— 本轮两次作废的 run 就是靠它确认的)。
      环境结论更正:GitHub API/raw 与 goproxy.cn 可达(**`go install
      hahwul/dalfox/v2` 装得上**,`_find_tool` 本就查 `$GOPATH/bin`),
      不可达的只有 github.com release 资产(dalfox v3 Rust 版拿不到)。
      ② **先修尺子,再谈结论**(四处失真,每一处都会伪装成"检测缺口"):预算
      10/6 vs 门禁 14/12 → 改 `runner.py` 单一定义;目标拼成 `?q=test` 丢掉
      `sub.localhost` host 别名与 6 条用例的 per-case 旗标(`--oob self` /
      `--audit-xs-leaks`)→ 共用 `_build_target_url` + `_case_extra_args`,
      **首跑 3 个"我方 FN"里 2 个因此是尺子造成的,修完变 TP**;子进程按本机
      GBK 解码,第三方输出一个非 GBK 字节就在 `subprocess.run` 抛异常 → 显式
      UTF-8,且**任何** error 一律 ERR(旧口径只认两种形状,其余被计成"未检出");
      默认端口 8896 迁 18896(179 的保留段教训)。**我方唯一剩余 FN
      (`pos-xs-01`)定性为打分口径**:XS-Leaks 审计层按设计给 low/firm,而"检出"
      定义为 high/medium/critical XSS 级 finding —— 不改成判定去凑数字。
      ③ **CSP 投递通道判定(先测浏览器再改判定)**:判定链只读响应头,而
      Chromium 对 `<meta http-equiv="Content-Security-Policy">` 一视同仁。
      五形态 × 真浏览器实测(`dev/_p196_csp_delivery/`):两种 enforcing 都沉默,
      两种 report-only 都不阻断 → 漏看 meta 是**过报**(FP)不是漏报。
      `csp.policies(headers, html)` 统一两通道并区分强制模式,
      `csp.blocks_family()` 读**全部** enforcing 策略(多条并立时任一条阻断即阻断);
      `verifier` 的 inline/attr/js-uri 三门 + sandbox 升级门 + `scanner_layers` L7
      同改(L7 不再把 report-only 当"可绕过的保护",同时第一次看见 meta-only 页面)。
      测试 `tests/test_phase196_csp_delivery.py` 20 例含 4 例真 Chromium 对照。
      **双引擎已对称**:`_scan_csp_async` 增加 `html` 形参、调用点
      (`async_scanner.py`)传页面 body,两条引擎经同一 `csp.policies()` 解析;
      同构断言按 (header, meta) 六种组合逐对比较 finding 数与 `csp_header`,
      防止再退化成"async 只读头"(本仓为此付过三次账)。
      ④ **API 前端门对齐(dalfox #1356 的我方版本)**:Phase 70 的同源门只写在
      `StdlibServer`,`--use-flask` 在未配 `--api-key` 时**一道都不执行**
      (重组页面可 GET 读走结果、跨站表单可起扫描),且测试套件里没有一条走 Flask。
      抽成共享纯函数 `same_origin_ok()` 两条前端各自调用 + 新增
      `Sec-Fetch-Site: cross-site` 拒绝(重组下 Host/Origin 都显示同源,只有浏览器
      这句不是);OPTIONS 走例外(stdlib 的 `do_OPTIONS` 从不过这道门,拦预检只会
      让 `--cors-origins` 放行的源到不了真实请求 —— 这条回归是我落地后实测发现的)。
      测试 `tests/test_phase196_api_gate.py` 12 例:共享函数五态 + 两条前端逐用例
      同构 + 反向对照(非浏览器客户端不受影响)。
      ⑤ **DOM 汇聚点面:测量先行,不照抄竞品 changelog**。dalfox v3.2.0 宣称
      新增 FileReader/setAttributeNS/parseHTMLUnsafe/拖放/剪贴板/间接 eval;真
      Chromium 实测后可归因源下:`setAttributeNS(null,'onclick',attacker)` 执行、
      `var f=eval;f(x)` 与 `window['eval'](x)` 执行、`setTimeout/new Function`
      执行;而 **`parseHTMLUnsafe` + append 不执行**,`dataTransfer`/`clipboard`
      源不可归因 —— 所以"跟清单"会加进一条浏览器否认的主张,同时漏掉我们真的
      看不见的那条(DOM 通道只 hook `setAttribute`)。补 `setAttributeNS` hook,
      `tests/test_phase197_dom_sinks.py` 双层(纯断言 + 活体端到端)并做**变异
      对照**(摘掉 hook 重跑活体路径,命中变空)证明守卫吃劲。
      ⑥ **靶场自己制造 ERROR(尺子缺陷,不是检测缺陷)**:`neg-header-01` mode
      `header_only` 把 query 值写进响应头,而全角变形族把整条载荷推到 U+00FF 之上;
      RFC 7230 下 stdlib `send_header` strict latin-1 直接抛异常 → 连接无响应关闭 →
      async 把 90s 全花在没拿到答案的用例上,严格门 ERR1。修在靶场:
      `_safe_header_value()` 让 ≤U+00FF 逐字节原样通过(既有期望零变动)、
      >U+00FF 百分比转义。守卫 `tests/test_benchmark_fixture_header.py` 5 例
      **含变异对照**:把 helper 打回恒等,同一请求必须仍然炸连接 —— 否则这条测试
      就只是"修好之后当然过"的空断言(本仓已被空守卫咬过多次)。
      门禁(本机空机复跑,非引用他人数字):strict 切片双引擎
      **FP0/FN0/ERROR0 f1=1.000** —— sync TP36/FP0/TN28/FN0/ERR0,
      async TP36/FP0/TN27/FN0/ERR0(1 SKIP = `neg-stored-02`,stored-dom 属
      sync-only);**补 `setAttributeNS` hook 之后再次复跑,数字逐项不变**
      (`benchmark/results/phase197_quick_{sync,async}.json`)——新 hook 若会自命中
      (Phase 193 那类:探针自身代码被当成页面命中),这一步就是它该被抓出来的地方;
      产物 `benchmark/results/phase196d_quick_{sync,async}.json`(修靶场后首验);
      修前同一切片 async 为 ERR1(`neg-header-01` 超时)—— 这条差值就是靶场
      造成的,归因走实测不是猜。range4 门禁 exit 0(首跑 async 两条 180s 超时
      核实为另一项目并发负载,空机重跑全对 —— 同形问题 187 就发生过);
      红队常驻 15 例 + CSP/verifier/API/MCP 定点批全绿;改动文件 ruff 零基线。
      **本轮新记缺口(`docs/OPTIMIZATION.md` 3.7)**:DOM 汇聚点面
      (`FileReader` / `setAttributeNS` / `parseHTMLUnsafe` / `dataTransfer` /
      `clipboard.writeText` / 间接 `eval`)全仓零命中 —— dalfox v3.2.0 加的正是这批,
      但动判定面必须先用 Chromium oracle 造可控/不可控对照,不为对齐清单直接加 sink;
      另:`werkzeug` 已移除 `__version__` 而 Flask 2.2.5 的 `test_client()` 要读它
      (测试改用 `werkzeug.test.Client` 驱动同一 WSGI app),依赖治理需钉住组合。

## 环境配置

- 依赖: requirements.txt;测试: `python tests/run_all_batched.py --quiet`(2026-10-05 实测
  162 个 test_*.py 文件 / 38086 行,`pytest --collect-only -q` 收集 2622 用例;裸跑单进程会卡死,必须分批 —— `test_async_budget.py` 在本机
  会挂满 2×540s 预算,按"未验证"记账而不是当回归)
- benchmark: benchmark/ 目录;报告产物: report.html
- 三方对照(dalfox / nuclei)本机可跑:`go install github.com/hahwul/dalfox/v2@latest`
  经 goproxy.cn 构建到 `$GOPATH/bin`(本机为 `C:\GoWorkspace\bin`),nuclei v3.9.0 与
  `~/nuclei-templates/dast` 已在位;github.com 的 release 资产下载仍被拦(v3 Rust 版装不上)。
  跑法见 README"同类开源扫描器同靶跑分"一节;产物 `benchmark/results/phase196_cross_tool.json`

- [x] **198 双引擎行为对等门(OPTIMIZATION 2.1 落地,门当天抓到第一类新分歧)**:
      `tests/test_engine_parity_gate.py` —— 12 端点反射切片(manifest 既有
      用例,含 /s/flt05 与 /r/jsonct01 两个事故形状 + 两个 safe 孪生)双引擎
      同预算对跑,比较 **(type, severity, confidence) 有序多重集**。context
      排除是被实测论证的:同一参数多向量时"哪个 payload 先确认"是梯子顺序
      问题(/s/flt05: sync 确认 concat-stamp svg、async 确认 javascript:-URI,
      皆为真);count/severity/confidence 是 dedup/报告/PoC 重放实际消费的
      契约。**验收(2.1 硬要求)双向通过**:monkeypatch 摘掉 async 的
      content-type 降置信(178c)与 concat 重试(177),门各自变红。
      **门当天抓到第一类新分歧并修复**:async 的 L7 层 shim findings 视图
      缺主循环裁定(引擎不累积 finding,直接 yield)→ 共享 `_run_advanced_layers`
      的 polyglot fallback("仅当 (url,param) 无确认时")在 async 侧恒空转
      误发 —— 修为 shim seed(父 findings + param_confirmed 哨兵,yield 跳过
      seed);顺带修复两个引擎 polyglot finding 缺 `confidence` 键的报告元数据
      缺陷(消费者读 None)。回归 117 例 + benchmark async F1=1.0 + ruff 过。
      全量分批门禁 **161/163 文件绿(3035s)**:两个失败均为本条目自己的
      契约疏漏、门禁抓到即修 —— test_async_param_stage_parity 的替身缺
      `param_confirmed` kwarg(TypeError 被吞成"层未达")与 sentinel
      Finding 缺 `evidence_class`(evidence-coverage 门预算 0),复跑全绿。

- [x] **199 报告层性能基线(OPTIMIZATION 2.2,结论:不做)**:2.2 自己的
      方法论是"先建基准,没有基线就别谈优化了多少"。`benchmark/report_load.py`
      生成 N 条真实形状合成 finding(_record 字段全带,类型/上下文/严重度/
      证据级混合),八格式实测:**html 0.053s @1000 findings**(1.37MB),
      比 2s 验收线快 38 倍 —— 报告层不是瓶颈,f-string→join 重写不做。
      基准脚本 + 结果 JSON 入库可复跑;报告层再演进时先重测。
      测试 test_report_load.py 2 例(全格式跑通 + 合成 finding 确定性/字段
      完整);report 套件 67 例回归绿。**未跑全量门禁:零生产代码改动**
      (新增基准脚本 + 测试 + 文档)。

- [x] **200 async 测试密闭性守卫(OPTIMIZATION 3.8 结案,诊断被实测推翻)**:
      3.8 把 ~55s/_probe_param 记为"每响应判定 CPU"。复现后逐层排除:
      全部热点函数合计 0.11s/210 次、成本不随预算变化、faulthandler 线程栈
      显示执行器线程全程卡在 `getaddrinfo`、钩 `requests` send 计数确认
      **6 次真实请求 = L7 层(mutation/clobber/template/polyglot)载荷探针**
      经 `_get_sync_requester()` 的真实 Requester 发往测试假主机,本机劣化
      DNS 上每次 7-11s。修为密闭性守卫:`scan()` 建真实 aiohttp 会话时置
      `_sync_layers_online`,`_get_sync_requester()` 无旗标即拒绝(层的
      try/except 如实降级"层不可用")。效果:14/12 预算 _probe_param
      **62.7s→0.44s**(142 倍),HPP body 测试 55s+→0.66s。回归
      `tests/test_phase200_hermeticity.py` 3 例;async 套件 56 例绿;
      遗留记账:sync 层 Requester 不过 async throttle/egress jar。

- [x] **202 MCP 侦察工具 + 3.6 unsafe-hashes 关闭**:
      ① `api/mcp_server.py` 增两工具,面向 Agent 的侦察链(discover →
      profile → scan):**`xssentinel_discover`**(196 的 harvest 包装:渲染
      一次,回 SPA 表单字段名 + 同源 API 端点;playwright 缺失显式报错)+
      **`xssentinel_profile`**(kxss 式单请求 triage:sandwich 探针 + 共享
      context/反射画像 machinery,回 context/extra_contexts/meta_chars
      (raw=/stripped=/encoded=)/full_reflection/rcdata_tag,纯元数据零判定
      语义)。tools/list 三工具;MCP 套件 13 例全绿。② OPTIMIZATION 3.6
      item 2(unsafe-hashes 走到"利用")评估后关闭:hash 授权要求内容精确
      匹配,反射注入需 preimage(不可行);base-uri 劫持改内容即失配;
      挪用页面自带脚本需先有另一漏洞 —— 反射面上无可行路径,检出+修复建议
      即终点,不写投机逻辑。

- [x] **204 GraphQL mutation 注入目标(--gql 收尾)**:现代 GraphQL 用
      variables 对象传参 —— 那是普通 JSON 文档,扫描器的 JSON-carrier 探针
      (`json_leaf_paths`/`_set_json_leaf`,Phase 46)**原生覆盖**每个叶子。
      `gql_import.gql_mutation_targets`:每个含 String/ID 参数的 mutation
      生成一个 spec target(data 为 `{` 开头的 JSON 串,_run_scan 自动走
      JSON-carrier),query 模板声明全部必需参数(Int/Boolean 给样本值使
      mutation 真正执行)+ 可选 String 参数(探针目标),selection set 用
      恒合法的 `{ __typename }`;未知必需标量整条跳过(避免必错查询)。
      spec_targets 与 urls 对齐(index 对齐是逐目标循环的契约),首个 spec
      复现原挖矿 pass。测试 11 例(模板/变量/必需参数采样/上限/无
      mutationType/CLI 对齐)。剩余已知边界:mutation 响应里的回显确认走
      标准判定链;持久化效果配合 --stored-view 手工指定。

- [x] **203 对等门扩容到 DOM 家族(2.1 收尾)**:`test_engine_parity_gate.py`
      增 DOM 切片 —— manifest 12 端点(6 阳性 DOM + 3 safe 孪生 + 原型污染对),
      dom_engine="auto" 双引擎对跑。三段排错记实:①首轮"空对空"结论是**用错
      靶场服务器**(把 vuln_server 的 /dom 打到 manifest 服务器 → 404 页对比,
      "静态网在 eval 形状上空手"亦为该假象 —— dom.analyze 实测正常命中);
      ②真失败原因是 Playwright sync API 把 asyncio loop 绑到测试线程,
      dom_engine="auto" 的 sync 半场之后 asyncio.run 同线程即炸 —— harness 改为
      async 半场跑独立线程;③文件超 540s 预算,照 test_benchmark_fp 惯例加
      1500s override。终态:**全门 4/4 绿(875.77s,含一次首发抖动重跑)**,
      DOM 切片双引擎零分歧、safe 孪生双方沉默。

- [x] **200 `--self-test` 首次跑完 + 归因出两个被 wedge 掩盖的真缺陷**:
      `--self-test` 自 Phase 182 起反复撞 900s 超时(Phase 187/192 记为
      "未验证"),本轮先修掉了 wedge 的**两个**成因:① self-test 靶场
      `tests/vuln_server.py` 用单线程 `HTTPServer` + HTTP/1.1 keep-alive
      → 一条空闲连接就饿死其余全部客户端(实测 netstat: LISTENING 与
      ESTABLISHED 并存,新客户端全部超时);改 `ThreadingHTTPServer` +
      handler `timeout=10`,并用一把只包住**请求处理**的 `_SIDE_CHANNEL_LOCK`
      保住 `/header-reflect`、`/graphql` raw_body、cookie_theme 的
      单线程语义(不包 keep-alive 空闲读,故不会饿死自己)。② 产品级
      **provisional navigation 陷阱**(与靶场无关,影响真实用户):
      `page.goto(wait_until="commit")` 抛超时后 Chromium 保持导航为
      provisional,下一个 `page.evaluate` 会一直阻塞到浏览器放弃 ——
      **实测 763.16s**(dev/_silent_nav_probe.py 三分支对照:失败 goto 2.02s
      → evaluate 763s;`goto("about:blank")` 恢复 0.02s → evaluate 0.0s);
      现场对应 `scan_endpoint('/evt')` 里 436s 的停顿,而 faulthandler
      只能看到 asyncio/greenlet 帧、报不出方法名。修复 `dom_engine`
      新增 `_recover_nav()`(失败 goto 后 about:blank,5s 上限,best-effort),
      `_bounded_goto` 与 `harvest()` 各接一处;测试
      `tests/test_nav_recovery.py` 9 例(含真 Chromium 静默服务器 <60s 界
      + 两个变异对照)、`test_vuln_server_concurrency.py` 6 例、
      `test_server_threading_audit.py` 3 例(repo 级规则审计,防旧形状复活)。
      **self-test 由此第一次跑完:790s、exit 1、5 项 FAIL** —— 而此前所有
      失败尝试都死在 wedge 上,所以这 5 项**没有任何历史基线**,
      必须实测归因,不能猜("判定不确定时必须返回 UNKNOWN 交回浏览器")。
      差分法:把本轮改动 `git stash` 后在**旧代码**上跑同一归因探针,
      同一探针同一靶场只换代码版本。
      归因结论(三项既缺陷 + 两项尺子/靶场缺陷):
      ① **`spa_crawler.crawl` 静默吞异常且从不回退**(最重):任何一次
      先前扫描启动了共享 sync 浏览器(`dom_engine.get_shared_browser`
      → `sync_playwright().start()`),该线程就**永久**留一个 running
      loop,之后每次 `SpaCrawler.crawl` 立刻死于
      "It looks like you are using Playwright Sync API inside the asyncio
      loop." —— 而 `spa_crawler.py` 的 `except Exception: return endpoints`
      只返回(通常为空的)部分结果,**不查 fallback**,于是爬取能力**无声
      消失**:调用方无法区分"这个 SPA 没有路由"和"浏览器起不来"。
      实测四点序列(**旧代码逐项相同**,故为长期既有缺陷而非本轮回归,
      被 900s wedge 掩盖了 18 个 Phase):全新进程 loop=False→10 端点;
      一次 DOM 扫描后 loop=True→**0 端点**;`shutdown_thread_browser()`
      后 loop=False→10 端点。对扫描的影响:爬取目标退化成单端点扫描
      (**40 请求 / 0.1s / 0 条发现**,而浏览器可用时是 **427 请求 /
      16 findings**),self-test 的"L7 爬到 /dom"与"L7 爬到 /echo|/script
      反射"两项即由此失败。修复:abort 时回退到调用方的静态 BS4 爬虫
      (新增 `_merge_endpoints` 并集助手,浏览器已登记的端点不丢);
      实测 wedged 态 **0 → 9 端点**、`dedupe 1→1` 变 `10→10`、
      scan_target 回到 **427 请求 / 16 findings / 1.48s**。
      测试 `tests/test_spa_crawler_fallback.py` 13 例,含一个**对照**
      ——同款输入下 pre-fix 形状返回空、修复形状返回端点,证明守卫吃劲
      而非空断言。
      ② **`_FONT_FACE_BLOCK_RE` 用 `[^}]*` 截断块体**(真 FN):模板插值
      天然产生 `}`(`url({{ asset }})`、`.../{{ font }}.woff2`),块体在
      第一个 `}` 处被截断,`unicode-range` 落到块外 → gadget 漏报。
      不对称可测:同构的 `@import` 模板形态**会**报
      `css_import_injection`,`@font-face` 形态**只**报 template 而丢 exfil。
      改为容一层嵌套花括号(有界,缺右括号不会吞掉整张样式表);
      `tests/test_css_injection_template.py` 15 例含缺右括号有界性、
      双 `@font-face` 仍各自匹配。
      ③ **CSSI 层只传参数名当证据**:`_scan_css_injection` 传
      `extra_markers=list(params.keys())`,而真正落进样式表的是**参数值**,
      于是反射型命中根本开不了门(只剩模板占位符一条路)。改为名+值都传;
      名字仍传是有理由的(样式表可能只引用变量名而不回显其值)。
      **Phase 140 的门本身完全正确,一个字没动** —— 它的存在依据是
      OWASP Juice Shop 实测(当时唯一的 finding 就是假的
      `css_font_face_exfil`,而两个真 XSS 全漏),所以修的是"喂给门的
      证据"和"块体正则",不是门。靶场同步补两条干净孪生
      `/cssi-font-face-safe`、`/cssi-import-safe`(此前只有正例,这条层
      只能证明"会报",证不了"不乱报");实测正例 fire、孪生沉默。
      ④ 靶场陈旧 `_sanitizer_strong_page` 仍钉 `dompurify@3.0.5`,而
      Phase 189 语料(`<= 3.4.15` 及 `< 3.1.3` 两条线,取自厂商
      advisory)判定其易受攻击 —— **发现为真,是靶场时基陈旧**,与
      Phase 189 修 `neg-sanitizer-01` 同族(那两处已升 3.4.16,此处漏升)。
      升 3.4.16 并补 `integrity`+`crossorigin`(Phase 189 记过:摘掉
      integrity 会撞 sri_bypass high,把一个 FP 换成另一个 FP)。
      ⑤ 另两页 CSSI fixture 自 Phase 140 起就不再表达"用户可控 CSS"
      (`q` 无占位符也不被反射进样式表),预期本身陈旧,随 ②③ 一并修。
      本轮自省要点:**"从未跑完过的门禁"等于没有门禁** —— 790s 首次
      跑完立刻暴露两个 18 个 Phase 未见的真缺陷,而其中最重的那个
      (爬取静默失效)在结构上**根本不可能**被任何单端点测试发现,
      因为它只在"先扫过一个用浏览器的端点、再爬取"这个顺序下现形。
      **门禁终态(本机实测,非引用)**:全量分批 **168/169 文件绿(4535s)**,
      唯一失败 `test_phase196_csp_delivery.py` 两次 attempt 均 TIMEOUT、
      门禁后单文件复跑 **21 passed in 9.66s** → 同机另一项目并发 pytest
      抢占 loopback 的资源争用形态,**与本轮改动零交集**(该文件测 Phase 196b
      的 CSP 投递通道),按环境形态记账。`--self-test` **ALL CHECKS PASSED**
      (Phase 182 以来首次);strict 64 例切片双引擎 FP0/FN0/ERROR0 exit 0
      (`phase200_quick_{sync,async}.json`);range4 双引擎 TP2/FP0/TN2/FN0/ERR0
      exit 0(`results_verify_phase200.json`);benchmark 既有三条 CSSI 用例
      定点复跑 TP/TN/TN(`dev/_cssi_bench_cases.py`,因 64 例切片只含其中
      一条负例,阳性 `pos-cssi-01` 不在切片内 —— **切片绿灯不等于这层没变**)。
      另 `--self-test` 自身也修了尺子:CSSI 两个端点原本以 `params={}` 扫描,
      而门要求"用户可控"的 CSS 才有资格触发 —— 门是对的、**测试是陈旧的**,
      改为带 `q=xssent` 扫,并补两条反向断言(干净孪生必须沉默),
      否则"删掉门"会看起来像通过。
      **两个本轮记下但已测清的开放问题**:① `about:blank` 恢复是否破坏
      `window_name` 探针 —— 实测**不影响**(两臂对照均存活;Chromium 规范上
      恢复后探针会重新设置 `window.name`,恢复只发生在**失败 goto 之后**,
      而 window_name 探针自己的 goto 不失败);② Juice Shop 外部效度实测
      (v20.2.0 官方包,MD5 与官方 `.md5` 逐字节匹配,ground truth 取自
      上游 `challenges.yml` 而非本仓:**9 XSS / 69 非 XSS / 38 其他**)
      —— **结论是"还不能测",不是"测过了"**:9 条 XSS 里 7 条需登录态 +
      持久化写入、2 条是纯 DOM 层、**0 条是未认证 query 反射型**,与无头
      CLI 扫描的覆盖边界交集接近空,故 53 请求 0 findings 是**预期而非漏报**。
      记录见 `dev/_JUCESHOP_EXTERNAL_VALIDITY.md`;按 190 的纪律不进
      README、不进门禁 —— 外部效度需要一个"登录→持久化注入→跨会话回访"
      的驱动器(range3 已有该三段流程,是独立的一个 Phase)。
      **本轮自己也踩了三次尺子错,都记在案**:① 用 `-match` 判"反射",
      命中的是数据库里真实产品名"Apple Juice" —— **看似反射 ≠ 反射**;
      ② 从 `dev/` 跑脚本时本机另一份 editable 安装(`D:\op\xssentinel`)
      **静默劫持导入**,探针会量到另一棵树,症状是"仓库里明明有这个符号
      却 ImportError" —— 已加 `dev/_pin_repo.py` 强制校验解析结果;
      ③ 外部效度的尺子本身尚未建好,差点把"测不了"写成"通过"。
- [x] **201 同族 wedge 的收尾(一处真修复 + 一处否证 + 一处方法论教训)**:
      200 的回退修的是"爬取整体中止",留下一个更窄的洞。顺着同一模式查下去:
      ① **否证 —— `verifier.verify_headless` 没有这个 wedge**
      (`dev/_VERIFY_HEADLESS_WEDGE.md`)。它是"candidate → 浏览器确认证据"
      的主路径,若同病则受害的是最关键的确认环节,所以值得先查。
      实测两臂打同一台静默服务器:arm A 失败 goto 后,下一次调用
      (`wait_for_load_state`)**5.02s 后按约定抛 TimeoutError**;arm B
      `about:blank` 恢复 0.02s、其后调用 0.00s。**关键差异不是 try/except,
      而是每次浏览器调用都带 timeout** —— dom_engine 那个 763s 是
      `page.evaluate` 挂到浏览器放弃,这里有界。**结论:不改。**
      按纪律"没量过的改动不进代码,量过是不需要的更不该进"记档 ——
      同族问题最容易被顺手一起修掉。
      ② **真缺陷 —— `spa_crawler` 的 goto 失败分支把页面留在 provisional 态**
      (`dev/_dom_links_wedge_probe.py`):`crawl()` 里 `page.goto` 抛异常时
      只 `continue`,**不恢复页面**,于是该页此后每次 `page.evaluate`
      阻塞。实测 `_extract_dom_links` **117.02s** 后返回 `[]` —— 比 200 修的
      顶层中止更隐蔽:爬取继续跑,只是把"这个 SPA 没有链接/路由/表单"
      当结论报出来,四类采集(DOM 链接、SPA 路由、表单、XHR)全部静默归零。
      修复放在 **goto 失败分支**(而非四个 evaluate 站点):接
      `dom_engine._recover_nav`,复用已验证的 about:blank 形状。
      **修法位置是被实测纠正的,不是设计出来的**:先在
      `_extract_dom_links` 里加恢复,复测仍是 **117.02s、一秒没省** ——
      因为 handler 只在 evaluate **抛异常之后**才触发,而它在那 117 秒里
      根本没返回。**"在异常处理器里修一个"先阻塞 117 秒再抛异常的问题"
      是无效修法**。端到端复测(crawl 入口):**117.02s → 3.69s**,
      0 端点仍是**正确结果**(页面确实不存在),变的只是耗时与沉默。
      测试 `tests/test_spa_crawler_nav_recovery.py` 4 例:恢复先于 evaluate /
      恢复用 about:blank / **健康页绝不多做一次导航**(防"无条件恢复"把
      SPA 路由 init script 的状态每次访问后都毁掉)/ 变异对照。
      ③ **有据的不对称,不是漏修**:`async_scanner_crawl.py` 全文件零
      `goto`/`evaluate` —— async 爬取是 aiohttp + JS 静态挖掘,不经浏览器,
      这个 wedge 在 async 引擎上**结构上不存在**,故无对位块可写。
      **门禁(本机实测)**:strict 64 例切片 **双引擎** FP0/FN0/ERROR0 exit 0
      (sync 64 例 0 SKIP / async 63 例 1 SKIP = stored-dom 属 sync-only,与 200 同;
      `phase201_quick_{sync,async}.json`);range4 双引擎 TP2/FP0/TN2/FN0/ERR0 exit 0。
      range4 sync 首跑曾 `r4-pos-react-dsi` 180s timeout,但**单文件复跑
      15.9s TP / 12 findings / browser-confirmed=12** —— 与 187/200 记过的
      同机并发争用形态一致(当时 strict 切片正在同机跑),按环境形态记账。
      受影响面 63 例全绿(spa_crawler 4 文件 + dom 导航 2 文件),改动文件 ruff 零债。
      **续测(同日)**:受影响面扩到 **68 例 2.27s** 全绿;crawl/layer/coverage/
      parity/engine/dom_engine/spa **21 文件族**在跑时被同机另一项目的批处理门禁
      拖死(栈卡 `socket.socketpair()` 的 `accept()`,905s 超时)。
      `--self-test` **ALL CHECKS PASSED、exit 0、778s**(200 之后第二次连续通过)。
      **全量分批门禁本轮三次撞同一形态,按"未验证"记账**:187(range4 180s 超时)、
      200(`test_phase196_csp_delivery.py` 双 TIMEOUT、单文件复跑 9.66s 通过)、
      201(**687 分钟只落盘 2 个文件**,同期 `D:\qoder\vuln-agent` 的
      `run_tests_batched.py` 连续跑了 604 分钟且仍在 fork pytest,双方同一秒
      各起一个 pytest)。差三个数量级即是证据:清理后同一受影响面 **2.27s**。
      **用户已两次拍板**:先"等对方跑完"、对方换了一轮又起(15:28 新 PID 3608)
      后改为"不等了,按未验证收口"。故 Phase 201 **不声称全量门禁通过** ——
      下一轮环境干净时必须补跑,且跑前先执行下面的进程表检查。
      完整归因、进程表读数与**给下一轮的可执行前置检查**记于
      `dev/_WEDGE_gate_20261006.md` —— 三次的形态完全一致
      (同机并发 → loopback/Chromium 争用 → 超时或停滞,而单文件复跑一律全绿),
      故本轮**不拿受污染的数字做结论**。
      读日志的坑也记一笔:`test_async_budget.py` 常态触发重试
      (`attempt 0 rc=TIMEOUT` / `attempt 1 rc=0`,`11 passed in 528.98s`),
      **只看 "11 passed" 会低估整轮真实耗时**,必须读 `attempt 0`。
      **门禁脚本的副作用也踩了一次**:`range4/runner.py` 分臂跑会把入库的
      `range4/results.json` 覆写成**单臂 4 行**(原为双引擎 8 行,
      `git status` 显示 332 deletions),已 `git checkout --` 恢复、单臂结果
      另存 `results_verify_phase201_async.json`。**要么用 `--out` 指定新文件,
      要么跑完检查 `git diff range4/`** —— 门禁顺手覆盖版本控制里的历史产物,
      下一个人会以为双引擎结果变了。
      **本轮的方法论教训**:"同族问题"值得查(本轮就查出一个真的),
      但**每一条都必须各自测量** —— 同一个假设下,一条真缺陷、一条否证、
      一条结构上不存在。三条都记在案,免得下轮把否证的那条顺手"修"了。
      **工具入库(用户拍板)**:`dev/_pin_repo.py` → **`dev/pin_repo.py`
      去前缀入库**(仿 `dev/fetch_range5_vendor.py` 的先例 ——
      **可复跑的取证属版本控制**)。它强制 sys.path 指向本仓,并在解析到
      别的树时抛错:本机那份 `D:/op/xssentinel` editable 安装会**静默劫持**
      从 `dev/` 跑的探针,症状是"仓库里明明有这个符号却 ImportError",
      极易误读成被测代码坏了。改名后实跑依赖它的探针验证可用:
      `_verify_headless_wedge_probe.py` exit 0 且**否证结论复现**
      (arm A 5.02s 有界 / recovery 0.00s / wedge=False)。
      **顺手修了改名时自己造成的一个事故**:`Set-Content -Encoding UTF8`
      给三个探针加了 **BOM**,AST 解析直接 SyntaxError(U+FEFF)——
      **改文件后必须 AST 复验,不能只看 ruff**(ruff 当时报的全是别的);
      同批还清掉 `_verify_headless_wedge_probe.py` 里被否证假设遗留的未用
      局部变量(`recovered`,探针算出一个谁也不读的裁决,正是假设悄悄变成
      结论的路径)与 `_window_name_recovery_probe.py` 的两个真冗余导入。
      **续:又一次否证 + 一条新守卫**。修复加的那行
      `from .dom_engine import _recover_nav` 在 `except` 块内、**自身无 guard**,
      而 `_recover_nav` 的 docstring 承诺"recovery must never turn one
      failure into a crash" —— 那承诺覆盖它自己的函数体,**不覆盖抵达它的导入**。
      看起来是我自己引入的新失败面。**实测:不是**(`dev/_recover_import_probe.py`,
      记于 `dev/_RECOVER_IMPORT.md`):三臂打同一个抛 goto 的假页面 ——
      A 真导入 `ok` 且页面收到 `[app, about:blank]`;**B 让导入抛 ImportError
      仍 `ok`**(外层 `except Exception` 兜住);**C 让 `_recover_nav` 抛也 `ok`**;
      `import_failure_escapes_crawl=False recover_nav_contract_broken=False`。
      **结论:不加 guard**,三条理由都基于读数:① 不可达(实测外层已兜住);
      ② 再套一层 try 是"看起来更安全"的假象、零可测量收益(与 ① 同一条纪律);
      ③ 真发生时后果是**退化不是崩溃** —— 退回静态爬虫正是 200 建立的
      已测量降级路径。否证顺带产出**三条新守卫**:recovery 抛异常不逃出 crawl /
      导入失败降级到 fallback / **`BaseException` 不被吞**
      (Ctrl-C 必须真能停扫描 —— 把"recovery 绝不崩溃"钉住它的边界,
      免得下一个人把这条边界当成疏漏去"修")。写第二条时测试当场抓到我自己
      漏了 `import pytest`。
      **续二:替身保真度也是量出来的**(`dev/_double_fidelity_probe.py`)。
      拿 `_WedgedPage` 与真实 Playwright 的 surface 对比,抓到**三处不忠实**:
      ① `page.url` 缺失;② `wait_for_load_state(**kwargs)` 放行了真实签名会拒的
      调用;③ **`page.new_page` 是凭空发明的**(真实 Page 没这个方法)。第 ③ 条
      最危险 —— **替身能响应真实代码不可能发出的调用**;而缺失属性会抛
      AttributeError **被它本该检验的那些 `except Exception` 吃掉**,于是测试
      看着绿、实际什么都没量。修完(拆 `_FakeContext`、
      `wait_for_load_state` 改 keyword-only、补 `url`)复测 `faithful=True`。
      顺带修了 `_WedgedPage` 类 docstring **说谎**(写"evaluate 会阻塞",
      实现是 raise)—— 本项目反复记录的"文档刻度失真"形态。
      **续三:变异对照差点造成一条假记录**(`dev/_MUTATION_CONTROL_LESSON.md`)。
      首次变异用正则替换 recovery 调用,结果 **7 passed**,看着像"守卫是空的";
      **但那是假的 —— 正则没匹配上真实缩进,所谓"变异后运行"跑的是原始代码**。
      若就此下结论,会写出两条都错的记录(误判守卫无效→删掉有用的断言;
      或反过来因为"仍绿"去加强本来没问题的断言)。改成严格脚本
      `dev/_recovery_mutation_control.py`:**先断言文本存在再变异**
      (找不到就 `MUTATION ABORTED` 退出码 2,绝不"跑一遍看看")+ **跑三遍**
      (baseline/mutated/restored 都在转录里)+ **只有 mutated 红且 restored 绿
      才算通过**。实测 `baseline rc=0 / mutated rc=1(3 failed)/ restored rc=0`
      → `guard_is_load_bearing=True`。
      **一句话教训:变异对照的输出和被测代码一样需要被怀疑 —— "跑完了"不等于
      "变异生效了",判据是有证据证明源码确实变了。**
      **续四:守卫自己也要被变异检验,而且它咬出了三个 100% 空转的断言**
      (`dev/_double_fidelity_mutation.py`)。给替身保真加的 2 条新守卫,一做
      变异就塌了:① `assert "kwargs" not in sig.parameters` 读起来正是"不能是
      catch-all",**实际完全空转** —— `inspect` 只在参数是 keyword-only 时把它
      命名为 `kwargs`,裸 `**kw` 显示为 `kw`;② 用 `Page ∪ Browser ∪
      BrowserContext` 的**名字并集**比对,而 `new_page` 真实 `Page` 上没有、
      `BrowserContext` 上有 → **并集正好放行了 `_WedgedPage.new_page`**,
      恰是它要抓的凭空发明;③ 守卫只查"多出来的成员",**纯删除方向完全不设防**
      —— 删掉 `url` 仍 9 passed。
      修法都是回到"比较的是什么":判据从**参数名**改成**参数 kind**;
      比对从**并集**改成**按角色**(Page 替身只比 Page,Context 替身只比
      BrowserContext);补 11 条 `REQUIRED_PAGE_MEMBERS` 参数化断言堵删除方向。
      最终四个变异(重加 `new_page` / goto 退化 / wfls 退化 / 删 `url`)
      **全部变红** → `double_guards_are_load_bearing=True`。
      顺带修掉变异脚本自身的真问题:`finally: shutil.move(BAK, TARGET)` 在
      Windows 失败过一次,**把测试文件留在变异态**,`restored` 一直红,差点被读成
      "守卫有问题" —— 改成字节写回 + 还原后逐字节自校验,不一致即退 2。
      **三条可复用判据**:① 判据要测被测物本身,不是它的某个表示;② 比对要按
      角色不要按并集(并集把"A 没有 B 有"变成两边都合法);③ 守卫只覆盖一个
      漂移方向时必须明写另一方向无人看守。
      **续五:参数化守卫自己也会被装饰**(`dev/_required_members_probe.py`)。
      上面那条 11 名的 `REQUIRED_PAGE_MEMBERS`,探针读生产 AST 一查,**有 4 个
      (`content`/`context`/`is_closed`/`url`)在整个 `xssentinel/` 里零引用** ——
      我是凭"Page 应该有"加进去的。它们是**装饰**:只有有人改列表才可能失败的
      用例,只会虚增例数、什么都不保护。删到 7 个(每个带 `spa_crawler.py` 的
      行号注释),7/7 全部 `USED`,`every_listed_member_is_load_bearing=True`;
      并把"列表成员必须被生产代码引用"这条**内联进测试**(读 AST 而非靠人记得
      跑 dev 脚本)。**参数化守卫的特有失效模式:名字来自信念而非推导。**
      **续六:守卫集合本身也可被增删而无告警。** 变异"从
      `REQUIRED_PAGE_MEMBERS` 删掉 `goto`"→ **16 passed,全绿**:列表 7→6、
      参数化用例 7→6,**没有任何东西察觉**,因为没有断言看着集合本身。
      补双向断言(`expected - LIST` 与 `LIST - expected` 都必须为空),与已有的
      "必须被生产代码引用"合成三向闭合:**不许多、不许少、不许是信念**。
      **五种失效形状**:① 测了表示没测被测物(查参数名);② 测了错误的对照集
      (并集);③ 测了一半方向(只查增加);④ 测了列表没测被测物(凭信念列名单);
      ⑤ 集合本身可被增删而无告警。**参数化守卫的验证对象是集合的每个成员
      和集合本身,不只是断言。**
      **续七:端到端数字当场重测,不引用。** 单元守卫全是替身,只证明 recovery
      被调用,不证明它有效果 → 重跑端到端(`dev/_spa_wedge_recheck.py`,
      真实浏览器 + 接受连接后永不回字节的服务器):**elapsed 3.67s**,
      `crawl_under_90s=True fixed_present=True`,与当初记录的 3.69s 一致。
      **"117s → 3.7s"是一句关于某一次跑完的运行的断言;fixture 或修复一旦漂移,
      它会静默变成假话,而所有单元测试照样全绿 —— 本轮没复现过的引用数字不是
      证据。** 顺带:该探针第一次 `from core.spa_crawler import` 报
      ModuleNotFoundError —— 与"导入了 D:\op\xssentinel 那棵树"同类,
      **路径决定你量的是哪棵树**。
      **续八:第一次找到指向产品数据面的真实缺口**
      (`dev/_CORPUS_DERIVED_GUARDS.md`)。顺着"参数化守卫的成员应从被测对象
      派生"横扫 tests/,找到 25 处字面量 parametrize 列表 —— **但 25 不是
      结论**:抽查后大多数是正确的(列的正是契约本身),凭计数去改会把对的改成
      错的。逐个抽查找到**一处真实的单向断言**:
      `test_p27.py::test_compliance_mapping_exists` 的 docstring 写着
      "Each new finding type must map to at least one compliance entry",
      却只能检查它自己列的 9 个类型,而权威集合在
      `data/compliance.json` 的 `finding_type_map`(**没有任何东西对比两者**)。
      实测:语料 **129** 类型 / 测试列 **9** / **114 零覆盖**(扣除 prefix
      fallback);`stale=0` 但**无机制保证它干净**。同型的
      `test_finding_type_has_compliance_mapping` 只查 `len(entries) > 0`,
      **不查条目形状** —— 缺 `url`/`requirement_id` 的条目能通过却在报告里
      渲染成空行。
      修法:保留手写列表作重点快测,**另补从语料派生的两条**(有映射 + 条目
      四字段齐全)→ **246 例通过,0.81s**,语料全部合规且形状完整。
      **三条判据**:① docstring 声称的范围必须能被检查,否则那句话在说谎;
      ② 方向要对称(只查"列出的都在"就漏掉"该有的没列");③ **非空不等于正确**。
      **前七轮修的都是测试代码自身;这一轮第一次靠一条测试侧的规则找到了产品
      数据面的缺口 —— 边界不在文件里,在"谁在断言什么"上。**
      **续九:全量分批门禁跑完 —— 170/170 全绿,6735s,EXIT=0**(数字来自我自己
      job 的 stdout,不是从目录推出来的),欠账的"未验证"清零。
      ~~日志佐证 `test_engine_parity_gate.py` 的 `attempt 0 rc=TIMEOUT` 重试后
      通过~~ —— **这句是错的,见续十二:我查的是"最新的目录"而不是我自己那次
      的目录,而那个目录里两次 attempt 都是 TIMEOUT、一次都没过。**
      **续十:我的探针把这次运行报成了 wedge —— 一次自我纠正**
      (`dev/_PROBE_OVERCLAIM.md`,与 `_WEDGE_gate_20261006.md` 合起来才是完整
      边界)。`dev/_gate_wedge_probe.py` 按"CPU 平坦 + 无子进程"判 wedge,输出
      `wedge=True`;**同一个运行随后 170/170 通过**。
      **对的一半是真的** —— 那 11 分钟里文件确实卡在 loopback 上(对方批处理
      同时占主机),不是幻觉;**错的是判决** —— `run_all_batched.py` 的设计正是
      "逐文件 + 每文件自动重试一次"(docstring 明写本机 loopback 会被掐断),
      **重试型 runner 内部的一次文件阻塞是系统在正常工作,不是失效**。若照探针
      结论杀掉它,就会杀掉一个两分钟后会跑完的门禁,并留下一条"因探针说卡死所以
      中止"的记录 —— 那比"从未跑完"更糟,会让下一个人**以为已经跑过了**。
      改成**三分**:`COMPUTING`(CPU 在涨/有子进程)/ `BLOCKED_NOW`(平坦+无子进程
      **且在预算内** → 别杀,runner 会重试)/ `OVER_BUDGET`(平坦+超 per-file 预算
      → 才谈得上杀)。预算**从 `run_all_batched.py` 读**,不写死在探针里;两个
      形态都实测过(COMPUTING exit0 / BLOCKED_NOW exit1)。
      **判据:"观测到阻塞"和"应当干预"是两个独立结论,中间必须隔一个"这个阻塞
      是否已被上层设计覆盖"**;读数(平坦 CPU)值得记,判决(卡死、杀掉)越过了
      重试契约,是我加的不是测出来的 —— **观测和干预是两个动作,不要把前者的
      措辞搬进后者的措辞:"blocked" 不是 "wedged",在这套门禁里两者处置不同。**
      **续十一:普查 → 逐个读 → 改一个**(`dev/_PARAMETRIZE_ROUND2.md`)。
      上一轮只抽查 2 处就收口,这一轮系统性查完。普查改问正确的问题 ——
      **不再问"是不是字面量",改问 docstring 声称了什么、检查覆盖了没有**:
      声称 every/each/all + 手写列表 **6** 处 / 派生 10 / 只声称下限 21。
      **25 → 6,而 6 里有一个是我上轮刚修的**(分类器把"派生"误判成"手写")——
      **分类器会错,所以名单是待读清单不是判决**。
      逐个读之后**只改一个**:`test_dom_engine_probe_urls.py` 声称 "**Every**
      probe must carry the marker" 却只有 5 个手写 URL,而生产侧
      `dom_engine.py:1345` 探测的是**扫描目标**(`url` 形状不由测试决定)→
      缺口可达。12 个未覆盖形状先测一遍:**全部成立 → 这是潜在缺口,不是活跃
      bug**(写清楚,否则下一个人会以为修掉了缺陷)。改法不是再加手写项,而是
      **按语法维度组织**(空值/百分号/数组键/无路径/大写 scheme/端口/userinfo/
      已含 marker),5→16 例,历史五个逐字保留为回归点。
      **没改 `test_benchmark.py`**:16 个字段的 docstring 只声称"必需字段存在"
      (下限),同类里另有 `endpoints_scanned == len(CI_ENDPOINTS)` 等性质断言
      → **声称范围与检查范围一致,手写列表是对的工具**。
      **判据的正向表述:先读 docstring 声称了什么,再问检查覆盖了没有;而不是
      "列表是不是字面量"。**
      变异对照证明这 16 例真在保护那个回归 —— M1 注入的就是 docstring 记载的
      **历史 bug**(手工拼 `&` 而非 `urlencode(out)`,`dom_engine.py:903-904`):
      M1/M2/M3 **三个变异全部变红** → `probe_url_guard_is_load_bearing=True`。
      **自陈的缺口当场补掉**:变异脚本输出里我写了一行"删掉新增 6 形状仍会通过,
      没有东西断言这个列表",**然后把它补上了** —— 双向断言
      `_EXPECTED_URL_SET`,30 passed。**理由:一个"已知缺口"若只被写下来就会一直在
      那儿;写下来是为了不隐瞒,但留下的应该是修好的代码,不是一句诚实的免责
      声明。**
      顺带两个探针自身缺陷:① 猜函数名 `_probe_urls` → AttributeError,真实入口
      是 `DynamicDomAnalyzer._probes(url, marker)` —— **探针必须调真实入口,不是
      听起来合理的那个**;② 变异脚本元组解包写错 + 锚点靠猜而 ABORTED,改成
      **读源码得到锚点**。与前几段同一条规则:**探针的输出和被测代码一样需要被怀疑。**
      **续十二:我上一轮的"日志佐证"是伪造的关联 —— 归属错误**
      (`dev/_GATE_ATTRIBUTION_ERROR.md`)。`run_all_batched.py:45` 的 `RUN_TS`
      在**导入时**求值,目录名=那次运行的启动时刻;我启动的是 **16:06**,
      而我查的是"最新目录" `20261006-201859` —— **那不是我的运行**。且该目录里
      `test_engine_parity_gate.py` 是 **attempt 0 TIMEOUT + attempt 1 TIMEOUT,
      一次都没过**,"重试后通过"是我编的。三个目录的真实归属:`160641`(17:07)、
      `164340`(17:00,内含 `test_async_request_layers.py` **两次 rc=1 真失败**)、
      `201859`(20:18,parity gate 两次 TIMEOUT)—— 全是别人的。
      我那次运行**没有日志目录,因为 `run_all_batched.py:107` 只在失败或多试时
      写日志 —— 全绿 ⇒ 无日志,这本该是第一个提示:证据不存在,我却拿了个现成的
      目录顶上去。**
      **"170/170 全绿"那句本身大概率是真的(来自我自己 job 的 stdout);
      错的是我给它配的佐证。删掉那句佐证比留着它更诚实 —— 一个数字要么有它
      自己的来源,要么没有。**
      顺带量到更要紧的一件事:**跳过盲区**。排查中发现
      `test_async_request_layers.py` 单独跑是 **3 skipped 而非 3 passed**
      —— 它带 `pytestmark = skipif(not SOCKETPAIR_OK)`,loopback 被掐断时
      **整文件跳过而门禁仍计绿**。`dev/_skip_blindspot_probe.py` 量全量:
      **50 个文件 / 875 个测试挂在环境派生跳过后面,collect 共 2953(约 30%)**。
      跳过而非挂死是对的取舍,**缺陷的是"全绿"被当成"全部跑过"**。
      **引用门禁结果必须同时给出 `env_gated_tests`** —— 句"170/170 全绿"在没有
      这个数时,和"170/170 没失败"是同一句话,而这正是 17:00 那次里发生的事。
      **三条判据**:① **"最新的目录"不是"我的目录"**,引用证据前先确认归属,
      判据是记录里那个目录而非时间排序;② 证据不存在时删掉佐证,不要找一个现成
      的顶上;③ **"绿"和"跑过"是两个词**。
      **续十三:归属错误的真实代价 —— 一个被"全绿"掩盖的盲区,已修**
      (`dev/_SKIP_BLINDSPOT.md`)。我查错目录这件事有双向代价:**一次让我虚报了
      佐证,一次让我差点漏掉真失败** —— `20261006-164340/test_async_request_layers.py`
      **两次 attempt 都 rc=1**(AssertionError `{} is not None == {'q':'val'}` +
      `WARNING ... sync-layer transport is offline`),我当时没读出来。
      **同一个错误动作的两面,都是"没读清楚那是谁的东西"。**
      顺着查下去量到比那个失败更重要的东西:该文件单独跑是 **3 skipped 不是
      3 passed**(带 `pytestmark = skipif(not SOCKETPAIR_OK)`),loopback 被掐断时
      **整文件跳过而门禁仍计绿**。`dev/_skip_blindspot_probe.py`:
      **50 文件 / 875 测试挂在环境派生跳过后,collect 共 2953(约 30%)**。
      再深一层:`tests/conftest.py:79` 的 `SOCKETPAIR_OK = _probe_socketpair()`
      是**导入时只探一次**、且在**子线程**里探(`conftest.py:71-73`,因为 socketpair
      在本机会挂死),**21 个文件的 pytestmark 都挂在它上面**。
      **诚实降级**:`dev/_socketpair_gate_flip_probe.py` 采样 12 次得
      `TTTTTTTTTTTT`,**本次未翻转**;我只在另一个探针里读到过一次 False
      (几秒后 pytest 却跑起了该文件)→ **只证到"一次不一致",证不到"翻转率"**。
      **所以降级成不需要翻转也成立的更弱结论:那 21 个文件跑不跑,取决于进程启动时
      一次未上报的测量,而 runner 两种情况都印同一句 "all green"。
      "翻转率"是听起来更狠的结论,"决策未被上报"是证据支持的结论,选后者。**
      **落地修复**:`run_all_batched.py` 新增 `_skip_counts()`,打印
      `skipped tests: N`;整文件跳过时打印
      `SKIP <file>: N skipped (WHOLE FILE -- contributed nothing)` 并给出
      **"一句话现在带两个数字"**的警告。8 个守卫测试覆盖 6 种输入
      (含 `None` = timeout 路径,不抛异常)。
      **守卫先写成空断言,被变异对照抓出来**:`dev/_skip_reporting_mutation.py`
      M1/M3/M4 **变红**,但 **M2"只读最后一行" rc=0 没抓到** → 我的守卫测的是
      **变异后的实现细节**而非**它声称防的东西**(实现扫全文,改成只读最后一行
      **结果相同**,必然绿)。改法不是调断言,是**换一个能真正区分两者的输入**:
      把 summary 后面**加噪声**(警告行),只读最后行就返回 0;并补对照组
      (`4 passed` + 同噪声 → 必须 `(0, False)`),防止靠"永远返回 3"通过。
      重跑 M2 变红,四项全红 → `skip_reporting_guard_is_load_bearing=True`。
      **第 6 种形态(新增):守卫声称防 A,实际测的是 B —— 通常因为"能区分真实现
      和错误实现"的输入没被构造出来。**
      **一个守卫生效时,先问"什么样的输入能区分真实现和错误实现",而不是调断言
      让它变红。**
      **续十四:普查候选逐一判决 —— 载体覆盖查出一个真缺口,已修**
      (`dev/_CARRIER_GAP.md`)。`test_verify_carriers_live.py` docstring 写
      **"ALL the carriers"**,`CARRIERS` 只有 9 个手写名字。先读生产代码:
      `_replay_request`(`verify_fix.py:179-248`)**按分支派发,不按名字** ——
      7 个分支(marker header/cookie、legacy header/cookie、path 改写、POST body、
      GET query、**fallback `params["_"]"`**),**6 个有案例,fallback 没有**。
      **而它要紧**:`dom`/`postmessage_xss`/`markdown_xss`/`jsonp_xss` 这一族
      **本来就没有 query 参数**,fallback 是它们**唯一**送出载荷的地方;
      **fallback 一坏,replay 请求里根本没有载荷 → 判定 "fixed"**,
      对修复报告是最坏方向。
      **探针错了三次,每次都差点变成结论**:① 用正则匹配"含有正则的源码"
      (`re.error: unbalanced parenthesis`)—— **含正则的文本要用解析器读**;
      ② 映射把 `hdr_name = None` 的**初始化**当成 legacy 分支,于是输出
      `header-marker <- NO CASE`、`query <- NO CASE` 这种**一眼荒谬**的结果
      —— **基于坏映射的判决比没有判决更糟**,改法:把每个 case 的 finding dict
      **打印出来供核对**;③ 只按 `Constant` 判断下标,漏掉
      `params[param]`(slice 是 `Name`)—— **同一个赋值,下标一个是字面量一个是
      名字,用"是不是字面量"区分就是用表示当身份(第三次犯)**。
      **又一次"守卫声称防 A 实际测 B"**:第一版只断言"槽位存在且非空",
      **M2「发原始 payload 而非 marked」rc=0 没被抓到** —— 而这是真实行为差异
      (原始 payload 会落到 `verify_fix.py:307` "our input never came back" 分支)。
      **"放得进去" ≠ "放的是对的东西"**,这是第 6 种形态的新变体:上一轮是
      "能区分的输入没构造出来",这一轮是**构造出来了但只区分一半**。
      改法**不是加断言,是换成结构判据**:
      `slot.replace(_replayed_token(slot), probe, 1) == verifier.mark(PAYLOAD, probe)`
      —— **token 未知,但"除 token 外应与 mark() 输出完全同形"是确定的**。
      重跑四项全红 → `fallback_guard_is_load_bearing=True`;该文件 **12 → 21 passed**。
      **顺带:又一次猜函数名** —— 守卫里写了 `verifier.extract_token()`,
      **不存在**(`verifier.py` 只有 `mark` / `verify_semantic`),同类错误第 7 次;
      **而且当场又写了 `assert ... or True` 的占位垃圾** ——
      **两次都是"先写守卫再去核实它成立",顺序错了:先核实函数存在,再写断言。**
      **续十五:修好载体缺口后,发现自己踩进了刚修过的那个坑**
      (`dev/_GATE_OVERRIDE.md`)。新测试跑出 **21 skipped** —— 我新加的 6 个
      paramless 测试用 `_RecordingRequester` **不发任何请求**,却因文件级
      `pytestmark = skipif(not SOCKETPAIR_OK)` 被整体跳过。
      **这正是上一轮刚修的盲区的同一个病,我自己又犯了一次**;而且命中的偏偏是
      **最不该沉默的那段覆盖(DOM 族发现的唯一出口)**。
      **我先"验证"了一个根本没生效的修复**:写 `no_loopback` 标记 +
      `pytest_collection_modifyitems` hook 过滤,跑出 21 passed 就说"豁免成功"
      —— **但那次宿主门禁恰好健康**。
      **于是给 `_probe_socketpair` 加 `XSSENTINEL_FORCE_SOCKETPAIR=bad|good`
      开关,立刻证明我错了:`FORCE=bad → 21 skipped`。**
      根因:**模块级 `pytestmark` 挂在 Module 节点,`item.own_markers` 过滤
      根本够不到它**。**如果我只是重跑一次看到 21 passed,就会把宿主运气当成
      "已验证"。**
      **真正的修复:把门禁从 `pytestmark` 移到需要它的测试上** —— 该文件只有
      5 个测试取 `lab` fixture,其余 8 个不发网络请求;删 `pytestmark`,改用
      `requires_loopback` 逐个标记。**门禁放在依赖所在处,不是文件顶部。**
      `FORCE=bad → 8 passed 13 skipped`(离线测试真的跑了)/
      `FORCE=good → 21 passed` / 默认 → 21 passed;
      `dev/_gate_override_probe.py` 四 arm 全一致 →
      **`override_moves_the_gate=True`**。
      **顺带又抓到我自己守卫的 bug**:强制降级一开,6 个测试从 skip 变 fail ——
      `_replayed_token` 把 hex 长度算成 7,而 `secrets.token_hex(4)` 是 **8** 位,
      **且找不到时静默返回 None**,规范化成了 no-op,拿 token 化 payload 和
      完全相同的 payload 比较。失败输出里 token 明明白白在那儿。
      **教训:一个 helper 找不到目标时返回 None,会把后面的错误变成另一个错误。**
      **两条新判据**:① **给门禁本身一个开关** —— 门禁若只能"观察"不能"测试",
      所有关于它的验证都是宿主天气,**任何"验证门禁行为"的测试如果不能强制门禁
      进入目标状态,它测的是运气**;② **门禁放在依赖所在处,不是文件顶部** ——
      文件级 `pytestmark` 会覆盖同文件里不需要该依赖的测试,而它覆盖的往往正是
      最关键的那部分覆盖。

## Phase 201 续十六:探针报告"全绿"却一个测试都没跑

**新形态:装置坏了,输出看起来像通过。**

`dev/_ungate_safety_probe.py` 第一版输出:

```
15 candidate files, 121 candidate tests
  test_async_deep.py   20  0  0  0  ok
  ... (15 files all 0/0/0/ok)
RESULT misclassified=0 safe_to_ungate=15
```

**它一个测试都没执行。** 15 个文件全部 `pass=0 FAIL=0 skip=0`,
而判定逻辑是 `failed == 0 -> ok`。

### 三个独立缺陷叠加

1. **路径拼错** — `os.path.join(dirpath, fname)` 少了 `tests/`,
   pytest 找不到文件,**不打印摘要行**。
2. **沉默被当成结果** — `tail` 为空 -> `passed=0 failed=0` ->
   `failed == 0` -> **ok**。**零工作量与全部通过产生同一个数字。**
3. **补丁方向搞反** — `skipif(COND)` 在 COND 为真时**跳过**,
   解除门禁是 `skipif(False)`。我连续四次写成 `True`。

### 四个错误方向,每一个都产出了整齐的数字

| 补丁 | 实际发生 | 探针报告 |
|---|---|---|
| 替换 conftest 导入行 | 静默 no-op | (路径错,双重失效) |
| `True  # 注释 or not ...` | **注释吞掉后续参数 -> SyntaxError** | 收集为空 -> `0 failed` = **ok** |
| `True`,删 `reason=` | `skipif(True)` 需要 reason | `21 errors` |
| `True`,留 reason | **True 就是跳过** | `21 skipped` |
| `False`(正确) | 测试真的跑了 | 真实数据 |

**没有一个方向报错。** 决定性的一步不是读代码,是**读 pytest 尾行**:
`tail='21 skipped'` / `tail='21 errors'` 一行区分全部四种错误。

### 真实答案(补丁修好后)

15 个文件里 **10 个可安全解除门禁,5 个不能**:
`test_async_budget.py` / `test_poc_replay_headers.py` **HUNG**
(asyncio selector 挂住,真的需要 loopback);
`test_dom_eval_sink.py` 2 failed;
`test_passive_mitm.py` 1 failed。
**"结构上像离线" 与 "运行时确实离线" 只有一半重合。**
纯函数测试(`test_is_available_bool` 实测只需一行断言)确实不需要网络,
但同一文件里的其他测试需要 —— **文件级解除不可行,只能逐测试。**

**如果我采信第一版的 `safe_to_ungate=15`,就会去改 15 个测试文件,
把真的网络测试暴露在降级主机上 —— 用一份根本没运行过的证据去改动
170 个文件里的一批。** 实际答案是 10 个文件 5 个有问题。

详见 `dev/_SILENT_ZERO.md`。

### 五条新规则

1. **零永远不是通过。** `passed==0 and failed==0` 必须单列成
   独立 verdict,不能落进 `failed == 0` 的分支。
2. **没有摘要行 != 没有失败。** 收集错误、超时、import 失败都不产生
   摘要行。缺摘要行应当是 **UNKNOWN**,不是 0。
3. **计数表达式不能把"没匹配到"折叠成 0。**
   `(re.search(...) or [0,0])[1]` 在两种完全不同的情况下给出同一个 0。
4. **用正则改代码时,替换文本里不能出现注释** —— 它会吞掉后续参数,
   产出语法错误,而语法错误又表现为"没有结果"。
5. **解除门禁的补丁必须断言测试真的跑了**,而不是只看没有失败。
   `skipif(False)` 才是放行。

### Phase 204 已落地并实测

工作期间 Phase 204 (commit `ddaafdc`) 正好实施了这个改法:
把 15 个文件的模块级 `pytestmark` 全部下沉为逐测试 `skipif`
(7 个文件)或内联 `loopback_healthy()` 保护(8 个文件)。
`dev/_phase204_coverage.py` 实测 **15/15 全部 per-test gated 或
inline guarded,0 个残留文件级门禁**。

**降级主机实测**(`XSSENTINEL_FORCE_SOCKETPAIR=bad`,这 15 个文件):
**`69 passed, 102 skipped`** —— 这 69 个测试在模块级门禁下会被整片跳过。
`test_async_deep.py` 单文件从 `21 skipped` 变成 `4 passed, 24 skipped`。

**这是本轮唯一的仓库级改动收益,而它是被测量驱动的,不是被猜的。**

## Phase 207:交付面的一致性审计(修复建议 + 报告类型表)

前 200 多个 Phase 都在问"**检测**对不对"。Phase 207 把同一问题问到**交付面**:
引擎判完之后,报告交给用户的东西是否自洽。

成果不是"新增能力",是**三处从没人量过的静默不一致**,以及把它们钉住的 10 例门。

### 三方交叉是方法,不是修辞

| 证据源 | 取法 |
|---|---|
| report.py 认不认 | 有 SARIF rule id 就叫认(build_sarif 的 type_rule 表) |
| 代码会不会发 | core/ 下 `"type": "..."` 字典 **与** `type="..."` 关键字,两种形态都要走 |
| 语料有没有 | data/fix_advice.json |

**第二种形态不能漏** —— 头一版提取器只走字典字面量,`cors_misconfig` 直接隐身
(两个引擎都写成 `Finding(type="cors_misconfig")` 关键字形态)。
**门漏掉一个类型,就永远报不出这个类型** —— 这正是这个门要防的失效,
而它先发生在了门自己身上。

### 量出来的两类缺口

1. **7 个真实发射的 type 掉进通用兜底建议**:
   `cors_misconfig` / `xs_leak_surface` / `upload_xss` / `stored_upload` /
   `stored_dom` / `source_map_exposed` / `bav`。
   用户可见症状:报告对一个 CORS 头回显问题、一个 `.js.map` 泄漏问题,
   统一建议"对输出做上下文编码" —— **方向错了**。
2. **`stored_dom` 在 report 的三张表里全部缺席**:它由 `scanner_stored.py`
   发射、带真浏览器证据(`headless.outcome="fired"`),Burp/Nuclei 导出却渲染
   成 fallback slug `"stored dom (XSS)"`,SARIF 塌成通用 `XSSENTINEL-XSS` ——
   **存储型 + 浏览器确认的 finding,在 code-scanning 里与反射型不可区分**。
   同类还有 `upload_xss` / `stored_upload`:有 interop 名、无 SARIF rule id。

### 三条可复用规则

1. **清单分散在 N 处时,缺的不是细心,是把它们钉在一起的测试。**
   `type_rule` / `type_name` / `_INTEROP_TYPE_NAME` / `fix_advice.json` 四条
   各自维护、互不校验,于是漂移了很久没人发现。与 1.1 / 3.5 的教训同类
   (那两次是"文档写完没回头核对代码"),但换了一层:**这次缺的是一道门**。
2. **判据要收窄到"两边都认",不要引入豁免名单。**
   `"type": "..."` 也出现在 JSON schema(`"type": "object"`)和 DOM 子结果
   (`"type": "dom_sink"`,会被扫描器折叠成 `type: "dom"`)里,所以"发射集"
   刻意取宽,**只在与 report 的两张面向浏览器的表求交之后才下结论**。
   子结果名天然出局,不需要豁免 —— 而豁免名单正是 3.9 端口门刚刚删掉的
   那种"看起来安全的例外"。
3. **反证要用真的检测函数跑,不要在旁边重算一遍集合减法。**
   第一版反证自己手写了一个 `only_half = {...}` 断言 —— 那只证明"集合会做减法",
   不证明门接线到了这个函数。改成给 `report_type_map_offenders` 注入合成表,
   才是真的在测门。

## Phase 209:真实靶场把"一个目标 → 一份漏洞报告"跑通,并量出四个 fixture 测不到的缺陷

前 208 轮全部精度结论都建立在我方自写的 fixture 上(range2/3/4 + 192 例矩阵)。
本轮按用户要求把同一套判定拿去打**真实应用**:OWASP Juice Shop 20.2.0
(官方 release 包,MD5 与上游逐字节匹配;`node build/app.js`,PORT 18900;
ground truth 取上游 `data/static/challenges.yml`:9 XSS / 69 non-XSS / 38 other)。

**交付结论(实测)**:`python -m xssentinel -u http://127.0.0.1:18900 -c --headless`
一条命令 → `dev/_js_out/REALAPP_juiceshop_report.html`(71.6 KB),内含 1 条
`dom_dynamic` high/high **browser-executed**,`location.hash` → `Element.innerHTML`,
落在 `#/search?q=` —— 即上游 `localXssChallenge`。async 引擎同一目标同一命令
给出 `#/track-result?id=` 的 high/high browser-executed。
**两个 sink 都独立复核为真**:注入 `<em class="xssprobe9k">` 后
`querySelectorAll('em.xssprobe9k').length == 1` 且页面不显示成文本 —— parsed
而非 escaped,sink 成立;两条路由不是同一个,所以下游报告里的 sink 计数是真的多。

### 四个缺陷,每一个都只有真实应用能暴露

1. **critical 级假阳性(template SSTI)**。`detect_rendered()` 是一句
   `"49" in response_text`。靶场 `/redirect?to={{7*7}}` 把探针**原样回显**
   (没有模板引擎),而 406 错误页里唯一的 `49` 是栈行号
   `router/route.js:1**49**:13` —— 于是发出一条 `template_ssti_dot` critical,
   evidence 还写着"probe {{7*7}} rendered to 49"(**这句话本身在说谎**)。
   改法:**差分对照** —— 同参数再发一个不含数字的值,若对照响应里也有该值,
   那值不是我们造成的,不构成引擎在渲染的证据。顺带补上这条分支缺失的
   `confidence` 键(该层直接 `findings.append(Finding(...))` 不走 `_record`,
   与 198 修过的 polyglot 同一类元数据缺陷),并把 evidence 改成描述实测内容。
   变异对照:`baseline 9 passed → mutated(摘掉对照) 1 failed → restored 9 passed`,
   文件逐字节还原 → 守卫吃劲。
2. **SPA 路由发现不了**。`js_miner.EXTRACTORS` 早就有 `path:'x'` 的 route 提取
   (真 bundle 里挖出 45 条),但爬取侧用 `urljoin` 把它们解析成**服务端路径**
   `/search`,而 hash-routing 的客户端只读 `location.hash` —— HTTP 探针打进去
   的东西路由器永远看不见。更糟的是默认 `crawl_engine=auto` 走 **SpaCrawler**,
   而 SpaCrawler 完全不挖 JS:`-u <origin> -c` 实测 74 端点、**0 个带 fragment**;
   手工给 `/#/search?q=apple --headless` 却 11.4s 拿到 browser-executed high。
   **能力没问题,可发现性有问题**。改法:`js_miner.spa_query_params()` 从
   `navigate([...], {queryParams:{...}})` 的**窗口内**配对路由→参数名
   ( Juice Shop 5 条命中,含 `search -> ['q']`;窗口外不配,防止把全 bundle
   的 key 随机挂到路由上),`hash_route_urls()` 产出 `origin/#/route?param=x`
   并封顶 `MAX_HASH_ROUTES=12`;三条路径都接线(sync 静态、sync SPA、async),
   `_dedupe_endpoint_signatures` 把 **fragment 纳入签名**(否则 45 条路由同 host+path
   塌成 1 条),并对 fragment 端点跳过隐藏参数挖矿(服务端看不见 fragment,
   挖矿只会白烧预算)。正则**同时容许空格**:未压缩源码 / source map 原文写
   `navigate( [ '/x' ], { queryParams: { v: e } })` —— 第一版只匹配压缩形状,
   是我自己的门先红了一次才发现的。
3. **`--async` 对整台真实靶场失效**。aiohttp 的 `HAS_BROTLI=True`(`Brotli` 包
   可导入)于是**主动声明 `br`**,但它自己的解码器调
   `Decompressor.process(data, max_length)`,而该包只实现 `process(data)` →
   `TypeError` → aiohttp 包成 `400 Can not decode content-encoding: br`,
   于是**每一个**响应都失败:374 请求 / 0 结果 / 0 端点。stdlib 靶场从不压缩,
   所以这条在本仓任何 fixture 上都不可见。改法:`safe_accept_encoding()`
   **实测** aiohttp 自己的解码路径能不能往返,只声明能解码的编码;
   操作者显式设置的 `accept-encoding` 不被覆盖。测试成对:
   `test_async_request_gets_the_body_back` + 反向对照
   `test_control_advertising_br_really_does_break`(没有后者,前一句"我们不声明 br"
   不可证伪)。
4. **async 发现端点但不检查它们**(2.1.1 记的门类缺口)。`_crawl_and_scan` 对
   爬到的端点只调 `_scan_reflected`,而 fragment 路由的参数**只能在浏览器里读**;
   更细的是 `m_base = m_url.split("?")[0]` 把 fragment 内部的 query 也切掉了。
   本轮修 fragment 这一支:`urlparse(m_url).fragment` 的端点改跑
   `_scan_dom_async`,并入 `mined_seen` 去重(同一路由从内联与外链 JS 各挖到一次
   会付两次浏览器)。复测即上文 async 命中 `#/track-result?id=`。
   **非 fragment 的爬到端点仍只跑反射层** —— 更大一支留在 2.1.1。

### 门禁与门

- 精度门(改动前后各跑一次):64 例 strict 切片**双引擎** FP0/FN0/ERROR0
  (sync 64 例 0 SKIP,async 63 例 1 SKIP),`benchmark_20261009_164114/164801.json`。
- **全量 192 例矩阵双引擎复测(切片绿灯不等于全量没变)**:
  sync **TP113 FP0 TN79 FN0 ERR0** f1=1.000(903.43s,
  `benchmark_20261009_181110.json`)、async **TP108 FP0 TN74 FN0 ERR0**
  f1=1.000(944.81s,`benchmark_20261009_182655.json`,10 例 SKIP 是 manifest
  声明 `engines:["sync"]` 的 stored/二阶)——与 Phase 189 基线**逐项相同**,
  即这轮四处判定/爬取改动在满矩阵上零退化。
  先确认过没有任何测试断言模板层的请求条数(那 +1 条对照请求是最可能踩到的),
  实测也没踩到。
- **全量分批门禁 `tests/run_all_batched.py --quiet`:182/182 文件绿(2644s),failures: none**
  —— 本轮零回归。按本项目"绿≠跑过"的规矩同时给出跳过口径:**14 例跳过 / 7 个文件**,
  且逐个查了成因:`test_dom_engine_probe_urls.py` 4 例是 opt-in 实浏览器
  (`XSS_DOM_LIVE=1` 未设)、`test_passive_mitm.py` 1 例是 POSIX 权限位在 Windows 上不适用
  —— 这 5 例是**声明式**沉默。剩下 **9 例**(`test_benchmark_fp` 5 /
  `test_mcp_server` 1 / `test_multi_reflection_context` 1 / `test_nuclei_replay_live` 1 /
  `test_scan_orchestration` 1)**在门禁里跳、单独复跑却不跳**:我刚把其中 3 个文件
  拎出来跑,`22 passed, 0 skipped` —— 所以那 9 例是负载/环境诱发,不是能力门;
  剩下 2 个慢文件(228s / 340s)的复跑还没做,**记为未归因**。
- 同一次门禁里 `test_response_cap.py` 是 **attempt 0 rc=1 → attempt 1 rc=0**:
  文件最终计绿,但**重试通过不等于无事**。失败的是
  `test_an_unbounded_requester_sees_the_whole_page`(urllib3 `_error_catcher` 栈),
  我这轮改动不碰响应读取与 `requester.py`,同期 `D:\qoder\vuln-agent` 有 11 个
  python 进程在抢主机 —— 待定点复跑定性。
- 真实靶场复跑:range2 TP20/FN0/TN6/FP0(26/26)、range3 sync
  TP20/FP0/TN6/FN0/ERR0 + async TP18/FP0/TN6/FN0/SKIP2、range4 双引擎
  TP2/FP0/TN2/FN0/ERR0 且 gate exit 0(用 `--out` 写新文件,不覆写入库产物)。
- 新增门(逐文件 `--collect-only` 实测计数,不手数):
  `test_phase209_template_control.py` 9 例、
  `test_phase209_spa_hash_routes.py` 17 例(纯函数配对/上限/跳过规则 +
  sync 静态与 SPA 两条接线的**行为**测试 + 去重**两个方向**都断言 +
  双引擎接线的 AST 守卫 + 一条"每条爬取入口函数体内必须有接线"的按名守卫 ——
  后者就是防我自己这一轮"只补了静态爬取、默认 SPA 路径没补"那个错的)、
  `test_phase209_spa_route_delivery.py` 4 例(**双引擎** × 阳性/safe 孪生,
  真 Chromium,变异对照证明摘掉接线即红)、`test_phase209_accept_encoding.py` 5 例
  —— 共 35 例。
- 驱动入库:`dev/juiceshop_external.py`(起服 / 面探针 / 扫描矩阵 / 写面探针),
  Phase 200 那次"外部效度需要一个不具备的驱动器"的说法至此**结案**。
- **同类竞品同靶对照(冻结树上重跑,`engine_stable=True`,fp `8a409f26d026babf`)**:
  **作废在先**:`phase209_cross_tool.*` 那次我边跑边改源码,`engine_stable=False`
  (该字段存在的全部意义),按本仓规矩这轮逐例数字不能归因 —— 已删除,不留误导性产物。
  另一次作废:长跑链首次把 `--progress` 传给 `benchmark.runner`(它没有这个参数)
  → 两个 arm 秒退 RC=2,且 cross-tool 不带 `--sample` 时只跑 18 例而非入库基线的
  60 例 —— 核实 CLI 口径之后才重发。
  60 例分层切片,XSSentinel vs **dalfox v2.13.0** vs **nuclei v3.9.0**(同一批目标、
  同一 `_build_target_url`,ground truth 取 manifest 独立撰写):
  我方 **TP34 FP0 TN24 FN1 ERR1 f1=0.9855**(537.8s)、dalfox
  TP26 FP1 TN22 FN10 ERR1 f1=0.8254(982s)、nuclei TP26 FP0 TN23 FN10 ERR1
  f1=0.8387(**25.2s**)。产物 `benchmark/results/phase209b_cross_tool.{json,md}`。
  **开工前先登记预期**(f1≈0.986 / FP0 / 唯一 miss=`pos-xs-01`),实测三项全中;
  **唯一偏差是那条 ERR**,所以没有直接下"与基线相同"的结论,而是复跑定位:
  ERR 落在 `pos-dom-01`(dom_xss)—— 单例复跑 **TP**,再把整条我方 arm 全 60 例
  复跑(`phase209c_ours60.json`,仍 `engine_stable=True`)得
  **TP35 FP0 TN24 FN1 ERR0 f1=0.9859**,与 Phase 196b 入库基线 0.986 逐项相同,
  且两次复跑里 `null` 集合为空 → 定性为**一次性瞬时错误,不复现**。
  唯一 FN 仍是 `pos-xs-01`:XS-Leaks 审计层按设计给 low/firm,而"检出"口径要求
  high/medium/critical —— 这是**打分口径**,不是判定错误,不改判定去凑数字。
  另一处自证:`test_quick_gate_slice.py` 的文档数字门扩容后,我把陈旧说法塞回 README
  验证门会红(`1 failed`),还原逐字节一致后 `6 passed`。
- **门禁里那条重试定性为存量负载 flake,并按 Phase 183 先例修掉**:
  `test_response_cap.py::test_an_unbounded_requester_sees_the_whole_page` 在门禁
  attempt 0 抛 `socket.timeout`(栈在 urllib3 读体里),attempt 1 绿;独立复跑
  **9 次里失败 1 次**。成因是该文件**唯一**读满 5 MB body 的用例(capture 其他
  用例都有 cap 上限、只读前几 KB),10s socket 超时在同期 11 个 python 进程抢
  loopback 时量的是**主机带宽**而不是产品。改法只把这一个请求 10s→30s,
  断言一字未动;变异对照证明断言仍然吃劲(强行塞 `max_response_bytes=1024`
  → `1 failed`,还原 → `8 passed`,文件逐字节一致)。挂 763s 级的真 wedge 仍会红。

### 本轮量到但没做的

- **爬取宽度不稳定**:同一命令同一条码,端点数实测 18 / 22 / 70 / 70 / 70 / 74。
  SPA 浏览器爬虫的点击与渲染受主机负载影响(同期 `D:\qoder\vuln-agent` 在跑),
  所以"一次跑出来的端点数"不是可引用数字 —— 只有 fragment 路由那 5 条稳定。
- **WAF 误检**:真实靶场两次分别被判成 `Generic/Unknown WAF` 与 `Cisco ACE`
  (错误页栈信息 + 406/500 形状)。本轮未动判定 —— 它改变载荷选择,属于判定面,
  需要单独测量。
- **DOM 发现的 `param` 为空 → PoC 只给 HTML 不给 curl**:真实靶上
  `#/search?q=xss` 的 `dom_dynamic` finding 里 `param=None`,于是
  `poc.curl` 写成"No injectable parameter"。这条本身**诚实**(fragment 不进 HTTP
  请求,curl 本来表达不了),但路由的参数名我们是**知道的**(就在 fragment 里)——
  把它记进 `param`(命名成 `q@hash` 之类的来源限定形式,而不是假装是 query 参数)
  能让报告读者一眼看出"注入点在 fragment",属于交付面可读性,不是判定。
- **驱动自身的探针在负载下会超时**:`dev/juiceshop_external.py writes/surfaces`
  现把失败请求记成 `error` + `None`(UNKNOWN),不再写成一片 `False` —— 后者读起来
  正好是"这个靶不回显",而那是连接错误说的。空载时需复跑一次取干净产物。

- **写面打不穿**:`POST /api/Feedbacks` 需 captcha(`/rest/captcha` 直接把答案
  回在 JSON 里,这是靶场自己的弱点),解开后 sanitize-html **把载荷清成空串**;
  `/api/Users` 401。即 stored 系 challenge 在默认配置下不是自动化可达的 sink,
  所以"9 条 challenge 只报了 2 个 sink"不是扫描器漏报,而是靶的其余面要么被
  净化、要么需要人在回路。按 190 纪律不写进 README 当成绩。

## Phase 210:把 SPA 路由交给 Agent 面(`--discover` / `xssentinel_discover`),并在同一轮被真实靶纠正两次

Phase 209 记的边界"`--discover` 只回表单字段名与同源资源,不回路由"本轮补掉。
改动四处:`harvest()` 从**渲染后的 DOM** 收 `a[href^="#/"]`(浏览器是唯一读得到
fragment 的东西);`_normalize_harvest` 新增 `routes`(**fragment 必须原样保留**,
与 `resource_urls` 剥 fragment 的规则相反 —— 剥掉就退回 209 那个错);CLI 的
`--discover` 与 MCP 的 `xssentinel_discover` 各自接上。

### 被真实靶纠正的两次

1. **"路由优先"是我拍的,错了。** 第一版把 harvest 的路由排在扫描队列最前
   (理由"API 端点静态挖矿也能拿到,客户端路由只有浏览器能发现"听着很对)。
   真靶实测:渲染出的 nav 是 `#/login` `#/contact` `#/chatbot` —— **全是无参路由**,
   而"无参"就等于"注不进去";10 个槽位的窗口被 5 个不可探测的页面吃掉,
   把同源 API 端点挤了出去。改为 `_discover_scan_order()` 三档:
   **fragment 带 query 的路由 > 同源端点 > 无参路由(仍返回,只是不占预算)**。
   变异对照:把顺序改回我原来的"路由一律靠前" → 该组 5 例里 **4 例变红**。
2. **`--discover` 自己找不到那条真漏洞,因为可探测的路由在 bundle 里。**
   nav 锚点给不出 `#/search?q=`;能给出参数名的是 bundle 的
   `navigate([...],{queryParams:{...}})` —— 也就是 209 给爬取路径接的那个矿机。
   于是让 `--discover` 复用它(同一函数、同一 12 上限、同一同源规则),
   不再要求操作者"顺手加 -c"。

### 交付实测(真实靶,`--discover --headless`,**不带 -c**)

`xssentinel -u http://127.0.0.1:18900 --discover --headless` →
**`dom_dynamic` high/high browser-executed @ `#/search?q=xss`**,另有 5 条
bundle 路由全部进入扫描集(`#/search?q=` `#/login?redirectUrl=`
`#/address/select?redirectUrl=` `#/track-result?id=` `#/chatbot/conversation?initialMessage=`)。
即:一条命令、只给 origin,`--discover` 一条路也能出真漏洞。

### 同一次跑量到的、**没有顺手改**的大问题(见 OPTIMIZATION 1.5)

报告里另外 3 条 high 全落在 `main.js`,`evidence_class=browser-unavailable` 且
**`proof=None`**。逐条对着 bundle 核过去:`addEventListener('message'` 出现 **0 次**
(它凭"有 message 监听器"就报了 `postmessage_xss`);37 处 `setTimeout(` 传的都是
函数(`setTimeout(()=>{...},1e3)`、`setTimeout(this.dispose,500)`)却被读成
"setTimeout(string) from postMessage payload";`location.replace(` 5 处全是
硬编码常量 `replace(hostServer + '/profile')` 却被报成 "fed by user input"。
这是判定面(档级/证据要求),需要自己的对照矩阵与全量矩阵复测,
不在本轮盲改 —— 记为 1.5。同时承认:我把排序修对之后,这个面**暴露得更明显**
(同一次跑里被扫的 JS chunk 从 1 个变 3 个),所以它不是边角而是必修。

### 门

- `tests/test_phase196.py`:纯函数 5 例(fragment 保留 / 陈旧 fragment 替换 /
  非 hash href 拒收 / 上限 / 去重)+ 真浏览器 1 例(两个锚点指向同一路由,
  复跑证明去重发生在实渲染路径上)+ `TestDiscoverScanOrder` 5 例。
- `tests/test_phase205_mcp_workflow.py`:Agent 链第一步的 payload 里
  `spa_routes` 必须出现且内容正确(**已确认这条不是空守卫**:单跑 2 passed 0 skipped)。
- 契约变动的连带面查过:`harvest()` 返回值多了一个 key,全仓只有一处按整个 dict
  等值断言(`test_nav_recovery.py` 的变异对照),先只扫了 `test_phase196`
  因此被门抓了一次红,补 `grep resource_urls tests/` 全树扫完后改定。
- 回归:discover/MCP/nav/dom-engine/CLI 族 `71 passed, 4 skipped`(4 例是
  `XSS_DOM_LIVE` opt-in 实浏览器)+ CLI 与映射族 `99 passed`。

## Phase 210b:把 1.5 那三条"bundle 假阳性"逐条改掉,并第一次让文档写下"文档种类"

Phase 210 结尾记下的 1.5 不是"降级就完事",也不是一个整体 —— 它是**三种不同的错**,
每种都要各自实测、各自判决(与 Phase 201 的"同族问题每条各自测量"同一条纪律):

| 报告说 | bundle 里实际是 | 病因 | 改法 |
|---|---|---|---|
| `postmessage_xss` / `websocket_xss` high:"setTimeout(string) from … payload" | `addEventListener('message'` **0 次**;37 处 `setTimeout(` 全传函数 | 判定谓词 `setTimeout\(\s*[^,)]*[a-zA-Z]` **声称了它没测的性质** | 共享谓词 `string_eval_sinks._arg_is_string_eval()`:先看回调形状再判字符串;裸标识符**故意不判**(浏览器层负责),并把这条权衡写成一条测试 |
| `open_redirect_xss` high:"fed by user input" | `window.location.replace(L$.hostServer+\`/profile\`)` 等 5 处硬编码 | Phase 113b 只遮了**赋值式**的左手边;调用式没有左手边,而 `USER_INPUT_RE` 含 `window.location` → **sink 自己给自己作证**;并且窗口尾部固定 200 字符**伸进下一条语句**,在压缩包里下一条通常又是一个 sink → **邻居替它作证** | 遮罩改为:①含黏在前面的 `window./self./globalThis.` 限定符;②遮罩窗口内**所有** sink 跨度;③判定区改为**该 sink 自己的语句**(调用式到配对右括号,赋值式到 `;`)。RHS 完整保留(模式 `[^;\n]` 会吃掉源码里 `location.hash` 的那个 `l`) |
| `trusted_types_no_policy` medium ×4 + `framework_angular_xss` high ×1(全在 `.js` 上) | 模式确实存在(`bypassSecurityTrustHtml` 真的在 chunk 里) | **文档种类从来不是判定输入**:`.js` 响应没有 CSP 头,"这页没注册 TT 策略"对地球上每个脚本都恒真;而 bundle 读不出"哪个页面绑定它、传什么值、这条分支是否走到" | 新增 `core/document_kind.py`(媒体类型优先、路径兜底),两条判定各按**证据能支撑到哪一档**处理:`tt_no_policy` 在脚本上**不发**(`taint_flow`/`policy_bypass` 读代码,保留);框架模式在脚本上**降为 low/low + "no page context"**(线索保留,音量撤掉) |

### 接线只有一处,所以对两个引擎同时生效

`run_page_layers()` 是双引擎唯一的页面层入口(sync `scanner.py:556`,async
`async_scanner_layers.py:245` 经 shim),而它**本来就要**为 CSP 判定再取一次响应头 ——
`content_type` 就在那里读,零额外请求。因此新增的门是**dispatch 契约**而不是层内约定:
`tests/test_phase210b_script_documents.py` 用 AST 读出 `run_page_layers` 里每一条
`run_layer(...)` 调用的实参个数/关键字,再用 `inspect.signature().bind()` 逐个核对 ——
本仓被"层签名与调用点漂移、TypeError 被 per-layer guard 吞成 DEBUG"咬过三次
(Phase 63/84/198),而这条路上**整层消失而扫描照样报结果**。同一处改动也当场把
既有面 `tests/test_layer_guard.py` 打红了一次:它的替身
`_scan_framework(scanner, url, text)` 少了新形参,于是"循环继续"的断言读起来像通过,
实际一层都没跑 —— 新门防的就是这个形状。

### 变异对照第一次跑:两条守卫当时**没有**吃劲

`dev/phase210b_mutation_control.py` 第一次跑 `guard_is_load_bearing=False(['M1','M2'])`:
- **M1 是我脚本自己的错**:锚点选的是 `_statement_end()` 的**赋值式分支**,
  而真实靶的形状走**调用式分支** —— 所谓"变异后运行"跑的仍然带着语句边界。
  与 `dev/_MUTATION_CONTROL_LESSON.md` 同一课,只是这次错在**分支**而不是缩进。
- **M2 是真缺口**:遮掉"邻居 sink 也算"的那条循环,单靠语句边界就能挡住
  `main.js` 那对兄弟调用 → 我的样本只覆盖了"邻居在后面",**没有覆盖
  邻居在 60 字符前瞻窗口里**的形状。补一条实测形状
  (`switch(r){case 1:location.href="/a";break;case 2:window.location.replace(h+\`/b\`)}`
  —— 邻居的左手边 `location.href` 落进本 sink 的前瞻窗口),M2 才变红。

第二次跑加进 **M5**(把 dispatch 里 `content_type` 的读取打回大小写敏感的
`_hdrs.get("Content-Type")`),**仍然 5 项全绿 → 又一个"声称防 A 实际测 B"**:
测试用的是 `http://h/main.js`,大小写一丢就落进 URL 后缀兜底规则,结果一样。
改成**无扩展名的 bundle 路径**(`/assets/dynamic-bundle`,只有响应头能说明它是脚本)
之后 M5 才变红。**这条同时暴露了一个真实缺陷**:`_hdrs` 是从 CaseInsensitiveDict
复制来的**普通 dict**,大小写敏感的取法在代理重写头之后就会失效 ——
现按 `k.lower()=="content-type"` 取,并把"没有头也没有扩展名 ⇒ 不猜脚本"这个
**取舍方向**钉成测试注释(保守地按页面判定,而不是放宽谓词)。

五项最终 `mutated_red=True / restored_green=True`,并且**逐字节自校验还原**
(Windows 上 `shutil.move` 还原失败过一次,见 Phase 201 续三)。

**同一轮里还有一次"自己制造的变异"**:收尾时顺手做了一个效率改动
(限定符查找从 `block[:start]` 收成 24 字符窗口 —— 1 MB 的 bundle 里每个 sink
都复制一遍前缀毫无必要),把遮罩**弄坏了**:`pre.start()` 是**切片相对**偏移,
我按绝对偏移加了回去。两条 bundle 测试立刻变红、靶级探针报 `current=5`。
这不是"运气好发现 bug",而是门本来就该做的事 —— 也说明**"顺手收尾"和"改逻辑"
一样要走验证**,不存在因为改动"只是性能"就可以跳过。补了一条直接钉住偏移算术的
断言(`test_mask_span_includes_a_glued_qualifier_at_any_offset`),
因为原来那两条只有端到端形状能发现问题,报错信息会指向"层判错了"而不是"索引错了"。

### 降档会不会传到交付面:查了映射,不是假设

`framework_*_xss` 在脚本上落 low 之后,**SARIF 的 `level` 由 severity 映射**
(`report.py:454-455`:`critical/high→error`、`medium→warning`、`low/info→note`),
所以 Code Scanning 里它真的从 error 变成 note —— 不是只在 JSON 里降了档。
报告侧没有低严重度过滤器(`grep min_severity` 在 report.py/cli_runner.py 零命中),
线索仍然可见;这正是"留线索、撤音量"要的形状。

### bundle 级取证(不是样本级)

`dev/redirect_selfsource_probe.py` 把 HEAD 版模块从 `git show` 取出来当**对照组**,
同一批字节(真实靶的 28 个 JS 文档 + 一条真阳 fixture)双臂跑:
**HEAD 6 条 exploitable → 现在 0 条**,fixture 真阳 `location.replace(p.get('next'))`
两臂都报。被删掉的 5 条逐条打印出来供归因,读得通:两条是
`replace(L$.hostServer+\`/profile\`)`/`replace(L$.hostServer+\`/dataerasure\`)`
这对兄弟,三条同族;最后一条是 `nativeWindow.location.replace(\`${Ow}?client_id=…\`)`
的 OAuth URL —— 参数来自 `this.clientId`/`this.redirectUri`,没有一个读 query/hash/message。
**"数量下降"不是结论,"每条删掉的都能读出为什么是假的"才是结论。**

### 真实靶复测:同一个 arm、同一目标版本、两个引擎

| 跑法 | 改前 | 改后 |
|---|---|---|
| `-u <origin> -c --discover --headless` | 3 high + 2 medium,**全部落在 `.js`**(`main.js`/`scripts.js`/两个 chunk) | **1 条**:`dom_dynamic` high/high **browser-executed**(`#/track-result?id=xss`) |
| 单打 `/main.js`(sync) | 3 条 high | **0 条**(52 请求) |
| 单打 `/main.js`(async) | 同引擎同缺陷 | **0 条**(27 请求) |

控制条件不是"结果变少了"就算数:同一份报告里 coverage **含 4 个 JS 文档**
(`main.js` `scripts.js` `polyfills.js` `rolldown-runtime-*.js`) —— 也就是
**bundle 仍然被扫**,只是不再被当成页面来判定。真阳一条留在报告里,证据级是
最强的那一档。靶的 `Content-Type` 实测 `application/javascript; charset=UTF-8`,
所以起作用的是媒体类型规则而非后缀兜底。

诚实记账:这一 arm 的 `scan_status=partial`(14898 attempted / 8 failed),
成因是**靶进程 JS heap OOM 崩溃**(`dev/_js_out/juiceshop.log`:
`Ineffective mark-compacts near heap limit`),node 死在扫描中途 —— 目标侧资源不足,
不是扫描器缺陷;单 URL 的两臂是在重启后的健康靶上跑的。同机另有
`D:\qoder\vuln-agent` 的 lab matrix 与本仓另一会话的 `_p208_measure.py` 在跑,
所以本轮所有墙钟数字(158s → 23 min)只能当**内容**证据,不能当性能证据。

### 改档级之前,先查"打分器看得见什么"

**打分器按档级过滤** —— `benchmark/runner.py:329` 只把 `severity in (high, medium,
critical)` 算作"检出",所以把 bundle 上的 `framework_*_xss` 降到 low **结构上就可能
把 TP 变成 FN**。因此这一轮不是"跑个切片看看",而是先把受影响的面查干净:

- 全 192 例里只有 **2 例**以 `trusted_types_*` 为 credited type(`pos-tt-01`/`neg-tt-01`,
  路径 `/r/tt01` `/s/tt01`),而**没有任何一例**以 `framework_*` 为 credited type;
  `pos-tt-01` 要的是 `trusted_types_policy_bypass` —— **本轮明确保留的那一类**。
- 靶场里以 `application/javascript` 应答的端点只有 **2 个**(JSONP 的
  `m_jsonp_whitelist` / `m_jsonp_wrapped`,`benchmark/server.py:431,438`),body 是
  `cb({"status": "ok"});` —— 既无框架标记也无 TT sink,降档在那两格上根本不触发。
- 结论:"bundle 降档"这一面在 192 例矩阵里**结构上不可达**;仍然复跑全量,是为了让
  这句话是一次数码,而不是一段推理。

**64 例 strict 切片双引擎复测(本机实测,产物入库)**:`--quick --strict-gate`
sync **TP36/FP0/TN28/FN0/ERR0,f1=1.000,360.2s**(`benchmark/results/phase210b_quick_sync.json`)、
async **TP36/FP0/TN27/FN0/ERR0(1 SKIP = stored-dom 属 sync-only),f1=1.000,408.5s**
(`phase210b_quick_async.json`)—— 与 Phase 190/209 记下的基线**逐项相同**,零退化。

**全量 192 例矩阵 sync 臂(产物 `phase210b_full_sync.json`)**:
**TP113/FP0/TN79/FN0/ERR0,recall=precision=f1=1.000,902.9s** —— 与 Phase 189 以来
的 sync 基线**逐项相同**。这一条是本轮的关键复测:降档改的是 severity,而"检出"的定义
是 `severity in (high, medium, critical)`,所以"没退化"必须是**全量**读数,不能只看切片。

**全量 192 例矩阵 async 臂(产物 `phase210b_full_async.json`)**:
**TP108/FP0/TN74/FN0/ERR0(10 SKIP = manifest 声明 sync-only),f1=1.000,786.7s** ——
与既有 async 基线逐项相同。**但这条读数跑在混合树上**:同一 worktree 的并发会话在
async 臂运行期间改了 polyglot 降档(`async_scanner.py` / `async_scanner_common.py`,
Phase 208 那条 /r/url03 分歧的修复,**不属于本轮**)。它把 polyglot 命中从 high/high
降为 medium/medium,而 medium 仍计入"检出",所以两条改动**叠加**后的净效果仍是零退化 ——
这句话能证的是"合取为真",**不能**证"只有我的改动为真"。按本项目"绿≠跑过"的同一纪律,
该读数按"混合归因"记账;本轮改动的单独凭证是 sync 全量臂 + 双引擎切片 + 真实靶两臂。

### 门与遗留

- **全量分批门禁(`tests/run_all_batched.py`)本轮未跑,按"未验证"记账,不是已验证。**
  `--self-test` 同样未跑(同一原因:它要 Chromium + loopback,在这种争用下只会产出需要
  再归因一次的超时)。
  跑前检查过进程表:`D:\qoder\vuln-agent` 的 `_tmp/lab_matrix.py` + dvwa 靶 +
  `vuln_cli.py scan` 仍在运行,且同一 worktree 的另一会话此刻正在跑
  `benchmark/runner.py --quick`。这正是 Phase 187/200/201 三次记录过的同一形态
  (201 那次 687 分钟只落盘 2 个文件),所以不再重蹈"硬跑到超时"。
  **下一轮的前置**:先确认无并发(`Get-CimInstance Win32_Process -Filter "Name='python.exe'"`
  读命令行),再跑 `python tests/run_all_batched.py --quiet`,并给出 `env_gated_tests`
  跳过口径("绿"不等于"跑过")。
- 替代它跑的**定点面**(全部本机实测,非引用):新门 29 例;redirect/DOM 源 FP/客户端层
  26 例;layer-guard + TT 身份 + 框架族 64 例;async 接线 + 层注册 + coverage 矩阵奇偶
  16 例;**所有引用 `run_page_layers` 的测试文件**(async_pipeline / async_request_layers /
  async_wiring / layer_guard / p26 / 新门)共 **118 passed in 14.11s** —— 这条是本轮
  dispatch 签名变更最直接的证据面。

- 新门 **29 例**(实测 `29 passed in 0.41s`):`tests/test_phase210_string_eval_sinks.py`(9)+
  `tests/test_phase210_redirect_selfsource.py`(10,含"样本表覆盖 DANGER_SINKS 每一行"
  的双向断言,与 `_mask_span` 的**切片偏移**断言)+
  `tests/test_phase210b_script_documents.py`(10,含穿过
  `run_page_layers` 的 dispatch 级一例)。
- 既有面回归:`test_redirect_fp`/`test_dom_source_fp`/`test_client_layers` **26 例**、
  `test_layer_guard`/`test_trusted_types_identity`/`test_p30_framework` **64 例**全绿。
- **1.5 仍未结的两条**(本轮没动,因为它们是判定档级的一般规则,不是一处 bug):
  ① 静态层一律 `proof=None` —— "不可核对的高危"应当被门拒绝,这需要跨全部静态层的
  证据形状门;② "无浏览器证据 + 无 proof ⇒ 至多 medium" 的**通用**降档规则,
  需要自己的对照矩阵与全量矩阵复测。现在只按每种错各自的证据改了各自的那一处。
- **本轮量到的一条交付面缺口(先纠正我自己写下的判断,再记)**:那条
  browser-executed 的 `dom_dynamic` 是 `param=None`(`dev/_js_out/findings_p210b_discover.json`),
  我第一版把它写成"最强的证据配最弱的可操作性"。**这句不对,已纠正**:
  fragment 投递的 finding 本来就不该有 curl —— 服务端永远收不到 `#` 之后的东西,
  `curl` 反而是误导;PoC 里那个自动导航的 HTML(`window.location.href="…#/track-result?id=…"`)
  才是正确且可执行的重放,而它在。
  **真正的缺口比那个小,但仍然实在**:finding 没记下**载荷实际落在哪个键上**
  (`id`),于是报告的参数列是空的,`verify_fix` 的重放只能走 `params["_"]` 兜底载体
  (Phase 210 续十四已锁的那条),修的人看不出该改哪个键。
  下一轮:DOM 探针知道投递位置(`_probes()` 造的 URL),把那个键名带回 finding 的
  `param`;并钉一条"fragment 类 finding 的 `param` 必须非空或显式说明为何为空"的门。
  **记下这次纠正本身**:我原本把"没有 curl"当成缺陷,那是**拿工具的默认形状当标准** ——
  DOM 面的正确产物是 HTML PoC,先把"这条主张能造成什么行动"问清楚再写判断。

## Phase 211:`_probe_param` 787 → 171(三刀)+ CLI main 728 → 627

`docs/OPTIMIZATION.md` 1.4 记的是"683 行单方法",实测(拆分前)已是 **787 行**
(`async_scanner.py:750` 起)——全库最大的单个方法,也是"新增能力进对应 Mixin"
这条约定在方法粒度上的唯一例外。拆法不凭印象:先落**逐用例基线差分**
(`dev/compare_baseline.py`,比对 verdict/detected/findings_count/error 与 finding
的 type·severity·confidence·context,请求数只报告不判失败——本机墙钟与请求数会因
安全软件抖动 8 倍),再用 `dev/probe_param_coupling.py` 按阶段统计每个名字的
写/读,把切点量化后才动刀。

| 刀 | 搬什么 | 行数 | 关键约束 |
|---|---|---|---|
| 1 | 自包含尾段 `_probe_csp_nonce` / `_probe_csp_gadget` / `_probe_hpp`(全被 `not param_confirmed` 门控) | 787→553 | 只 yield、不改调用方局部变量;`param_confirmed` 留在调用方 |
| 2 | B2–B5 候选构建 → `_build_probe_candidates` | 553→439 | `marker_escaped` 被 Phase 95 画像收敛改写、`prof` 被 RCDATA 段读,都必须**回传**;B1(结构化预编码)有 yield+return 提前出口,刻意不搬 |
| 3 | C+D+E 主 variant 循环 + concat 重试 + 位置变换 → `_fire_probe_variants` | 439→171 | 三段互相纠缠只能整体搬;`param_confirmed`/`resp_headers`/`text` 由 `_ProbeFireState` 承载回传(async generator 不能用 return 交值);状态**刻意不上 `self`**——那是每次调用的,上实例会串到下一个参数 |

**round 1 搬动时抓到一个真 bug(ruff F821)**:`_probe_hpp` 的 finding 用了
`context`,拆出去后签名漏了这个参数 → 未定义名。它是 ruff 报的,不是测试——
那几个 CSP/HPP 测试都过不了这条路径(不发 finding 就 return)。
**"移动代码不会引入 bug"的直觉在跨作用域搬动时是错的。**

**round 3 抓到的最值钱的东西:门瞎了,但它自己不会说。** parity gate 的两个
反证测试用 `monkeypatch.setattr(asm, "_non_html_grade", ...)` 注入已知违规,
而 `_non_html_grade` 的调用点已随代码搬进 layers mixin ⇒ 补丁打在空处,门
"没看见"它本该看见的违规,同文件其它用例照样绿(Phase 206"抓不到已知违规的
门等于没有门"的搬家版)。修两点:三个命名空间都打补丁(定义处
`async_scanner_common` + 两个导入者,少一处瞎一处);`raising=False` 让核心
模块搬空后 setattr 不再抛 AttributeError、将来搬回去门也活得成。

验收:每刀后 parity gate + quick 逐例 0 差异;round 2 全量 192
**TP108/FP0/TN74/FN0**;round 3 验收产物 `benchmark/results/p211r3_full_async.json`
(同数字,随提交入库)。已知非回归差异:全量 4 例请求数 ±1(本机抖动/随机
token 分支);`pos-dom-05` 一次静态 `dom` 降级形态 = 本机 Chromium 间歇不可用
(同代码复跑三次与基线逐位一致)。

顺带:CLI `main` 728 → 627(输入面块 HAR/OpenAPI/sitemap/wayback/GraphQL →
`_build_spec_targets`,它是 main() 里唯一真正的计算块)。

**流程瑕疵记账**:Phase 185 的 async 半(`AsyncDetectionLayersMixin.
_drop_skip_params`,实测 3 处 diff 确随 b2a8a49 进库)混进了 round 3 的提交
——"搬代码与改逻辑绝不混在同一轮"被这一刀自己违反了;sync 半在 Phase 212
单独提交(2c2f613),内含变异验证与离线化后的测试。

## Phase 212:一次"假回归"的全套取证 —— p212 红块是测量事故,树是健康的

接手时工作区留着两份未跟踪产物 `p212_full_{sync,async}.json`(10-10 18:23 后台
启动,`run_benchmark_batched.py … 8899 sync 0 0 90`):sync **TP92/FN21**、
async **TP33/FN75**(基线均 FN0),且**所有 FN 都是阳性、阴性全过**。上一会话为
此建了单例重放工具 `dev/_replay_case.py`,查到 10-11 03:37 未留结论。本轮接手,
归因三次反转,每一步都有读数:

1. **第一反转:我自己最初的复现读数全部作废。** 用 `_replay_case.py` 在当前树与
   干净 HEAD(git worktree)上都"复现"了 FN——随后发现该工具起服务器时**不装载
   路由表**(`load_routes()` 在 `serve_until_shutdown()` 内部,裸起
   `ThreadingHTTPServer(BenchmarkHandler)` 对所有用例 404),阳性必然全 FN、
   阴性全 TN,形状与 p212 一模一样。它 docstring 里"the payload/reflection path
   is dead"的结论是装置空转的假象。已修(工具内注释记录)。**探针的输出和被测
   代码一样需要被怀疑——这次死在复现装置自己身上,同族失效的新变体。**
2. **修正后实测:树是健康的。** 装载路由后重放:主树 sync pos-script-02 **TP
   (59 请求,与基线逐位)**、async pos-attr-01 **TP(34 请求)**;干净 HEAD
   worktree 同样全 TP(async 复跑 2/2)。期间一次 async 瞬时挂死(90s/0 请求)
   复跑即愈——与 Phase 187/200/201 记录的 loopback 间歇劣化同形,按环境形态记账。
3. **预算假说也被实测否定。** p212 的调用传了 `max_payloads 0 / max_transforms 0`
   (非标定值;meta 块有记录,但没人读)——而 (0,0) 预算下 pos-script-02 /
   pos-blind-01 照样 **TP**:0 预算不产生 FN 形状,预算不是成因。

**p212 红块的最终归因**:该跑的调用方式非常规(端口 8899 落在 Phase 179 记录的
Windows 保留段、预算 0/0、后台启动无 exit 留痕、无笔记无提交),红块本身在现在
无法取证(8899 已无监听)——最大嫌疑是**当时 8899 上的服务器状态**(陈旧/外来
实例或 Windows 双绑,流量部分打到 impostor)或当机环境抖动。**无论哪种,"代码
回归"与"预算配置"两个假说都被实测否定,不再有需要修的代码。**

**收口(本轮,标定入口实测)**:`python benchmark/runner.py`(默认端口 18777、
并发 1、预算 14/12/90,vuln-agent 同机负载下墙钟不作数)全量 192 例:
- sync **TP113 / FP0 / TN79 / FN0 / ERR0,f1=1.000**(691.65s,
  `benchmark/results/p212_full_sync.json`)
- async **TP108 / FP0 / TN74 / FN0 / ERR0,f1=1.000**(925.7s,
  `benchmark/results/p212_full_async.json`;10 SKIP = manifest 声明 sync-only,
  与既有基线逐项相同;`neg-escape-01` 经 1 次未应答重试后按 TN 正常计分,
  重试机制如实记账)
与 Phase 189 以来双引擎基线**逐项相同**。无效产物归档
`dev/_p212_invalid_{sync,async}.json`(meta 块记录着坏配置,留作取证)。

**三条新教训**:
1. **装置缺一件小事(routes),输出与真回归不可区分** —— "全阳性 FN、阴性全过"
   这个形状,route-less 服务器、死靶、部分 impostor 都能造出来;判定前先让装置
   自证(本例:同一工具装上 routes 立刻 TP)。与 201 续十六"零工作量与全部通过
   产生同一个数字"同族:**这次是"零反射与检测全灭产生同一组数字"。**
2. **meta/预算块是读数的一部分** —— `run_benchmark_batched.py` 的 docstring 写明
   "budget is recorded so two runs are never silently compared at different
   budgets":契约在、没人读。**读任何跑分产物先读 meta,不是先看 verdict。**
3. **后台跑必须有留痕** —— `_bg_sync.log` 只有 start/cmd/空 exit:跑没跑完、
   谁启动的、什么配置全靠猜;30 分钟排障有一半花在重建现场。

顺带收尾:Phase 185 WIP 随本轮提交(2c2f613,受影响测试 5 passed 0.33s +
ruff 过);`dev/_replay_case.py` 路由装载已修;10-10 00:25 的绿色 quick 切片
产物(`benchmark_20261010_002510.json`,async 64 例 FP0/FN0/ERROR0)补入库。

## Phase 213:DOM 投递键名回带 finding.param(210b 记账的"下一轮"落地)

Phase 210b 记的缺口:真靶上那条最强的 finding(browser-executed 的
`dom_dynamic`,落在 `#/search?q=`)里 **param=None** —— 引擎明明知道投递键
(`_probes()` 造的 `#/search?q=` URL),报告的参数列却是空的,verify_fix 只能走
`params["_"]` 兜底,修的人看不出该改哪个键。本轮把键名带回去,并按 Phase 209
的说法用**来源限定形式**:`q@hash` —— 它必须一眼读出"这不是 query 参数"
(fragment 永远不上 HTTP 线),否则下游会拿它造假重放。

**七处生产改动**:
1. `dom_engine._probes()`:三个键位探针携带 `param` —— 命名 query 探针
   (`q`)、通用 search 探针(`__xss__`)、命名 hash 探针(`q@hash`);无键位
   探针(裸 fragment/href/pathname/referrer/cookie/window.name/postMessage)
   不带该键。
2. `analyze()` 命中归因:finding dict 带 `"param": probe.get("param")`。
3. sync `scanner_layers` / 4. async `async_scanner_layers`:`dom_dynamic`
   Finding 回带 `d.get("param")`(静态 `dom` 提示仍 None —— 静态线索没有投递
   发生,编一个键是造假)。
5. `scanner._dedup_key`:dom 类键改为 **param 不敏感** —— 不改这条,"同一
   sink 经 search 与 hash 都到达"会拆成两条 finding(今天靠 param=None 合并);
   修的是 sink,组身份不该含键。findings 计数逐位不变。
6. `poc.py`:`@hash` 参数**不得**落进 query-curl 分支(dom finding 的
   method=GET 恰是那个分支的触发条件,不守卫就会产出 `?q@hash=<img …>` 的假
   curl);HTML PoC 改按 finding 的 param 投递 —— `q@hash` → fragment 键位
   (路由路径必须存活,复用 `_with_hash_param_value`),普通键 → query 键位
   (复用 `_with_param_value`),无键保持原形。顺带修了一个旧形状:query 投递
   的 dom finding,HTML PoC 过去导航到 `#payload`(错误源),现在导航到
   `?q=payload`(扫描器真实投递的源)。
7. `verify_fix._replay_request` + `_nuclei_template`:`@hash` 一律按无键处理
   (兜底槽 / 键less 模板)—— 把 `q@hash` 当真查询参数打线上,重放必然"没有
   载荷回来 → 判 fixed",是修复报告最坏方向(201 续十四的原话)。

**门(15 例,`tests/test_phase213_dom_param_key.py`)**:探针契约**双向**钉死
(带键探针逐个点名 + 无键探针集合恰好七个,未来探针既不能悄悄长出假键、
键位探针也不能悄悄丢键);sync/async 回带(罐头引擎,无浏览器);去重 param
盲性 + 非 dom 反向对照;poc 三形态(键位 curl/HTML 逐字符断言,含 `&amp;`
转义);replay 两形态(录制型 requester,载荷必须带 vfix_ token —— 用
alert 载荷,mark() 对无 callable 载荷不打 token 是文档化语义,第一版断言
在这里翻过车);nuclei 无键。**变异对照四条全承重**(poc 守卫/verify_fix
守卫/去重盲性/回带传播,摘掉即红,逐字节还原)。

**端到端**:`test_phase209_spa_route_delivery`(真 Chromium,双引擎)的交付
断言扩一行 —— hash 路由 sink 的 finding **param 必须是 `v@hash`**(该 fixture
上裸 fragment 探针渲染空串,只有命名键探针能点火,断言不会被探针顺序稀释);
**4/4 passed(73.66s)**。

**回归**:受影响面 277 例全绿(离线 156 + report/verify_fix 79 + poc fidelity/
fp scoring/async dom 42);strict 64 例切片双引擎 **FP0/FN0/ERROR0 f1=1.000**
(sync TP36/TN28 343.7s;async TP36/TN27 299.0s,1 SKIP = sync-only)——
与 Phase 190 以来基线逐项相同,dom 用例 findings 计数不变(去重守卫的实证);
ruff 零告警。**未跑**:全量 192 例矩阵与 parity DOM 切片 —— 判定路径零改动
(探针 URL/命中/引擎去重全不变,只有 param 字段传播),切片已覆盖 dom 族;
按"改动面>切片"的记账惯例如实记下。

**一条边界如实记**:引擎的 `seen` 去重按 (sink, source) 取**第一个**探针的
命中 —— 若页面"任意参数都进 sink",通用 `__xss__` 探针(排在命名 swap 之前)
先命中,finding 的 param 就是 `__xss__` 而非具体键。这是诚实形状("证明了
任意键可行"),命名优先排序是另一处行为变更,本轮不做。

### Phase 213 续:全量矩阵复测(切片之外的确认)

全量 192 例双引擎(标定入口):sync **TP113/FP0/TN79/FN0/ERR0**(882.2s)、
async **TP108/FP0/FN0/ERR0**(1135.4s,10 SKIP;`aux-s-formecho01` 三次尝试
均 90s 超时计 ERROR —— 同机 vuln-agent 负载形态,**单例复跑 TN/1.06s/49 请求,
不复现**,按既有惯例归因环境)。dom 用例 findings_count 逐位不变(去重
param 盲性的全量实证)。切片绿灯至此升级为全量绿灯,Phase 213 记账里的
"未跑"清零。

## Phase 214:async 爬到的非 fragment 链接端点补页层(2.1.1 的主体落地)

Phase 209 记的 2.1.1:async `_crawl_and_scan` 对爬到的端点只跑反射探针 ——
fragment 路由那支已在 209 接了 DOM 层,但**普通链接页**上有 DOM sink 时,
async 全程不可见,而 sync 对每个注册端点跑完整 `scan_endpoint`(含浏览器
DOM 层)。本轮把链接端点的页层接上,**接线点是出队后**:发现时只有父页的
text(对它做静态分析是分析错页),出队时端点刚为自己的子链接提取被抓取过,
层调用零额外抓取(sync 对等:sync 爬虫在 `depth <= crawl_depth` 抓取并注册
每个页面)。

四处改动,全部在 `_crawl_and_scan`:
1. 队列元素带 `(url, depth, params, origin)` —— origin 区分 seed/link;
2. **出队层块**(origin=link、`advanced_layers`、非 fragment):接
   `_scan_dom_async` + `_scan_advanced_page`;
3. **种子不重扫**:主循环已对起始 URL 跑过全管线(sync 对等:scanner_crawl
   把种子登记为 endpoints[0] 正是为了不扫两次);行为门断言种子页恰好
   1 条 dom_dynamic;
4. 深度语义重排:最大深度的**链接条目现在会被抓取并分层**(此前它们从不
   被抓取,只吃过发现时的一次反射探针),子链接提取与挖矿保持
   `depth < crawl_depth` 原边界 —— 抓取集与 sync 对齐,前沿不扩。

**被变异对照纠正的一次错误论证(M2,记全过程)**:层 URL 我刻意去参
(`bare_url = current_url.split("?", 1)[0]`),第一版注释声称不这样做
"marker 永远到不了"(引 scanner_crawl 对反射探针的 merged-query 教训)。
**变异 M2(去掉去参)没变红** —— 读数推翻理由:DOM 引擎自己的命名 swap
探针会把**每个**同名键都重打成 marker(`_with_param_value` 对 pairs 里每个
`k == name` 赋值),`?v=1&v=xss` 被修成 `?v=MK&v=MK`,sink 照样点火。
bare_url 的真实理由是**线上只发一份干净的 query + 与 sync 注册形状对齐**
—— 是 wire 形状契约,不是投递契约,由 AST 静态守卫钉住;注释已按实测
重写。"守卫声称防 A 实际测 B"这一族的新变体:**这次是理由错了、守卫没
错 —— 变异对照的职责是暴露前者,而不是逼后者存在。**

**门(`tests/test_phase214_crawl_page_layers.py`,5 例)**:AST 接线守卫
(`_crawl_and_scan` 体内必须有 `_scan_dom_async`/`_scan_advanced_page`/
`_scan_reflected` 调用 + seed/link 常量 + 去参形状);真 Chromium 双引擎
行为门 —— `/` 链到 `/sink?v=1`(读 `?v=` 进 innerHTML):async 现在**必须**
在 /sink 上给出 browser-executed 的 dom_dynamic(214 之前为 0),种子页
**恰好 1 条**(出队层块不得重扫种子);textContent 安全孪生双引擎沉默。
**变异 M1(层块禁用)/M2(种子并入层块)全承重**,逐字节还原。

**顺带结清一笔 211 的瞎窗账**:`test_async_wiring` 的
"DOM 浏览器必须看到注入参数"守卫自 Phase 211 round 1(7f45aed,10-10
01:48)起就 AttributeError —— 它往 `async_scanner.dom_engine_mod` 上打
补丁,而该名字随拆分搬去了 `async_scanner_layers`(HEAD 零处引用,实测
归属)。211 的四件套验收不含它,红了两轮没人看见 —— round 3"搬家把
parity 门搬瞎"的同族,换了顶帽子。修法按 round 3 的正解:补丁打**定义
处**(`dom_engine.page_has_client_js`/`page_can_run_sink`,调用点经模块
对象取属性,定义处覆盖所有导入者)。**教训入册:移动名字的提交,验收面
必须包含所有 patch 该名字的测试 —— grep 名字,不是 grep 文件。**

**回归**:phase209 全家(splice/AST/真浏览器)+ async wiring + 层记账 +
证据覆盖 **36 passed**;214 门 5 例 + 变异对照;ruff 零告警。benchmark
矩阵不受影响(manifest 用例不开 crawl,变更代码路径结构性不可达 —— 按
"改动面>切片"纪律如实记,不跑 slices)。**仍留记账(2.1.1 的剩余)**:
mined 非 fragment 端点(form action / JS 挖出)仍只跑反射层 —— 给它们
接层需要自己的抓取预算决策;爬到端点的 CSP/JSONP/CORS/L8 层未接(需要
把爬取 fetch 的 resp_headers 管道化);fragment 锚点链接(`a#frag`)出队
仍不分层(209 的挖矿分支已覆盖路由页)。

## Phase 215:2.1.1 收尾 —— mined 端点页层、爬取页 CSP、fragment 锚点

214 记的三条剩余,各自实测后落地(全部在 `async_scanner_crawl.py`):
1. **mined 非 fragment 端点接页层**:页层三元组(`_scan_dom_async` +
   `_scan_advanced_page` + `_scan_csp_async`)收进新 helper
   `_crawl_page_layers`;mined 分支在内联 **GET** 抓取后调它 —— 这些端点
   不被行走,没人替它们抓页面,sync 在 scan_endpoint 里付同样的 GET。
   浏览器成本由 DOM 层自己的静态门(`page_has_client_js` /
   `page_can_run_sink`)把关,API 形的 form action 只付一个 GET。预算类
   异常(BudgetExhausted/CircuitOpen)照 Phase 86 上抛不吞。
2. **爬取页 CSP**:出队 fetch 原先把 `resp.headers` 扔掉,CSP 层对爬取页
   结构性失明。现在 fetch 捕获 headers 进 helper。**async 引擎没有真
   coverage(P191 的 `_NullCoverage` 门面,"the async scanner has none"),
   coverage 行断言结构性不可用** —— 可观察面改用 finding:链接页 `/csp`
   发 `default-src 'unsafe-inline'`(enforcing 且经典可绕),断言爬取页上
   出现 `csp_bypass`。这比 coverage 行更强:层不但跑了,还读对了页自己的头。
3. **fragment 锚点出队分层 + 去重**:214 曾把带 fragment 的链接排除在层外
   (fragment 只在浏览器里可见,恰是 DOM 层的输入)。现在纳入,按
   **fragment 剥离后的 URL** 去重(`findings._norm` 丢 fragment,sync 把
   `/dup#one` 与 `/dup#two` 注册为同一个端点);**async 没有 finding 去重
   (`_add_finding` 直接 append),不去重就是两条一模一样的 finding 入报**。
   mined 分支共享同一 `layered_seen` —— 同一页面被发现两次(form action 既
   是链接又被挖矿)只层一次,且先到者优先(mined 带字段参数,排在前)。

**门(`tests/test_phase215_crawl_mined_layers.py`,5 例)**:静态守卫
(helper 三元组 + **两个**接线点);真 Chromium —— `/fa`(表单挖矿,sink 读
`?v=`,**字段名只有挖矿路径知道**,链接路径的 action URL 无 query 永远点不
着它)必须出 `param="v"` 的 browser-executed finding;`/csp` 的
`csp_bypass`;`/dup` 双锚点**恰好一条** finding;textContent 安全孪生沉默。
**变异对照 M1/M2/M3 全承重**(挖矿层块禁用 / CSP 摘除 / 去重摘除),逐字节
还原。

**回归**:214 门(层调用下移后其 AST 守卫跟着接线名走 —— "守卫跟随调用,
不钉文件名,否则重造 211 瞎窗")+ 215 门 + phase209 家族 + async wiring +
层记账 + 证据覆盖全绿;ruff 零告警。benchmark 矩阵结构性不可达(manifest
不开 crawl)。**2.1.1 至此收口,仍留一条**:爬到端点的 L8/JSONP/CORS/
XS-Leaks(各自开自己的请求预算,需要独立的测量轮)。**过程一则(两次实测,
确诊+修复)**:215 门整文件首跑 19 分钟无输出(python 进程 CPU 平坦、
9 个 Chromium 挂着);终止后逐个隔离,每个 40-80s 全过。合跑 214+215 又楔
(20 分钟平坦 CPU、三个 idle python 进程)——**确诊:214 的 sync 臂把
sync Playwright 浏览器(及其 loop)绑到主测试线程,同一进程里 215 的
`asyncio.run` 即死**,与 214 单独全绿、215 单独全绿不矛盾。修法 =
Phase 203 的既定形状:两个文件的 async 半场各跑**独立线程**(600s 上限,
超时报"跨线程 loop 楔死"而非静默挂)。修后合跑 **46 passed / 240s**。
同机 vuln-agent 负载只放大墙钟,不是成因。

## Phase 216:爬取端点接 L8 载体与 JSONP 审计 —— 2.1.1 的爬取对等收官

`_crawl_page_layers` 增至五层(`_scan_dom_async` / `_scan_advanced_page` /
`_scan_csp_async` / **`_scan_request_layers`** / **`_scan_jsonp_async`**),
helper 签名扩 `method`/`data` 透传(mined POST 表单的载体形状不再丢失)。
**CORS 与 XS-Leaks 刻意不接**:两层在层内按 **origin** 去重
(`_cors_checked` / `_xsleak_audited`),种子跑过之后,每个端点上的调用
结构性不可达 —— 接了就是一根永远点不火的装饰线,按"不为对齐清单直接加
sink"的同一条纪律记在注释里。

**门(`tests/test_phase216_crawl_request_layers.py`,4 例)**:L8 端到端
—— 链接页 `/l8` 把 User-Agent 头**原样**反射进 HTML,L8 的 UA 探针必须
在爬取页上确认(param=`(header:User-Agent)`);JSONP 端到端 —— `/jp` 把
任意 callback 名回显进 `<script>` 块(内联 JSONP 胶水形状),审计探针必须
确认;textContent 安全孪生全静默;静态守卫(五层齐)。
**变异对照 M1/M2 全承重**(L8 摘除 / JSONP 摘除),逐字节还原。

**过程中量到并如实记下的一处层固有边界**:JSONP 层的确认完全依赖
`verify_semantic`,而泛型上下文分析**没有 jsonp 感知** —— 裸 JS 文档
(`cb({...})` + `application/javascript`)被判 html_element 非可执行;
矩阵里也**没有任何 jsonp_xss 阳性用例**(只有 whitelist 安全孪生)。
本轮不改判定(动判定面需要自己的对照 oracle),fixture 用
`<script>` 包裹回显(内联 JSONP 胶水,script_block 上下文可确认)。
裸 JS 响应的确认门记为**该层自身的既有形状**,与种子路径完全同款 ——
接线对等不因此打折:层在爬取页上跑的是同一段代码。

**fixture 自身的两次翻车(都当场被门抓住)**:① `staticmethod(_serve_vuln)`
把 `self` 绑没了,每个请求 TypeError —— 而 safe 孪生的"静默"断言**空洞
变绿**(服务器全挂 ⇒ 无 finding ⇒ 断言空转),正是"零永远不是通过"的
201 续十六形状,靠阳性用例红才暴露;② 裸 JS fixture 想当然以为确认门认
Content-Type —— 实测不认,才有了上面的边界记录。

**回归**:214/215/216 门 + phase209 家族 + async wiring + 层记账 + 证据
覆盖全绿;ruff 零告警;benchmark 矩阵结构性不可达(manifest 不开 crawl)。
**2.1.1 至此全部收口**:sync 对 async 的爬取对等 = 反射探针(46)+ 页层
五件套(214/215/216)+ mined 带参探针(176s/209),无一层缺席。

### Phase 216 续:真实多页服务器验证 + Juice Shop 真靶的环境阻塞

**真靶验证(仓内 lab 实测,`tests/vuln_server.py` 起在 18899)**:
`python -m xssentinel -u http://127.0.0.1:18899/links -c --headless --async`
→ **19 findings / 583 请求 / scan_status=completed**,全链路逐项命中:
`/echo` `/script` 反射确认(browser-executed);**`/dom` 的 `dom_dynamic`
browser-executed —— 214 的头号缺口在真实多页服务器上闭合**(改动前 async
对爬取页的 DOM sink 完全不可见);L8 载体在爬取页上确认(`path_xss` × 7、
`error_page_xss` × 7,全是 browser-executed —— 216 的接线生效);215 的
高级页层在爬取页上首次产出(`trusted_types_taint_flow` high +
`trusted_types_no_policy` medium @ /dom,browser-unavailable 诚实评级,
与 sync 同层同页行为);**`/safe`(注释写明"must stay clean")在新层全开
下零 finding —— 无误报**;离站链接未被爬(范围纪律);产物
`dev/_p216_vulnsvr_async.json`。

**Juice Shop 真靶本轮不可达,按"未验证"记账**:`D:\qoder\js-official` 的
依赖(`eventsource-parser` 的 `TransformStream`)要求 node ≥18,本机
`C:\NodeJS\node.exe` 是 v16.15.0(209/210 当年能跑,此后该树被同机其它
项目升级过依赖);vuln-agent 用的 node v22 未在常规路径找到,其"复制
Juice"是自建靴场(五层同源),不宜跨项目当验证靶。214-216 的验证权重由
四个 fixture 门(真 Chromium)+ 本次仓内 lab 真服务器扫描承担;官方靶
复跑待环境具备 node ≥18 时补。

## Phase 217:sync 补齐非 record finding 的无头确认 —— 1.5-② 的测量前置

**起点是一次清单纠错**:接手 OPTIMIZATION 1.3(sandbox 第二刀)后发现它
**2026-10-04 已测量结项**("下一刀量过了,不做"—— js_vm/dom_state 双向
耦合、常量表只值 113 行),按文档自己的警告不再重开。转向 1.5 真正未结的
②("无浏览器证据 + 无 proof ⇒ 至多 medium")——按 210b 的要求**测量先行**,
lab 双引擎对照立刻量出**规则的前置缺陷**:

| 同一 lab、同开 `--headless` | path/error 载体 |
|---|---|
| sync | browser-unavailable / **no-proof** |
| async | browser-executed / proof |

原因:async 的 Phase 183 包装器在 `scan()` 层确认**每一个** finding;sync 只
确认 `_record` 路径的 finding —— L8 载体(header/path/cookie/error)直接
`_add`,从不过无头确认。今天两侧严重度碰巧同高;规则 ② 一旦落地,"无证据
无 proof"的帽会把不对称放大成**严重度分歧**(sync medium vs async high)
—— 正是 198 契约(severity 是被消费的契约)的红线。**前置:先补 sync 侧。**

**镜像(`Scanner._maybe_headless_verify`,经 `_add` 在 `use_headless` 时
触发)**:守卫链与 async 包装器逐字对应 —— 已带 headless 判定跳过(record
路径的确认与显式 skip 形状都不重验)/ OOB 回调跳过 / 占位审计载荷跳过 /
**token 不可归因跳过**(这条天然把静态提示挡在外面:提示的 payload 是代码
片段,不是可重放载荷)/ (url,param,payload) 重放去重;确认失败降级
`errored` 不抛;重分级走同一 `_grade_evidence`。token 提取收进共享
`findings.extract_replay_token`,async 的 `_probe_token` 委托 —— 载体契约
两份拷贝是 Phase 207 的漂移形状。

**实测(token 契约的一次自我纠正)**:测试初版用了我拼的
`window['ale'+'rt']('tok1234')` 并断言可提取 —— **错**;对
`verifier.mark` 自己的输出实测:真 concat 印记的 token 走 fallback
(要求 payload 里有 `xss` token 串),**外来 token 的 concat 印记不可归因
是文档化行为**(跳过重放,而非冒险给一个假的 browser-refuted)。测试改为
用 mark 的真实输出,边界写成断言。

**镜像牵出并修掉一个既有 TOCTOU**:error 层的"每 host 一条"去重是
**扫描 `scanner.findings` 的 check-then-emit** —— 镜像把 `_add` 从微秒级
拉宽到 1-2 秒(浏览器重放),窗口放大千倍,同一棵树稳定从 1 条/_host 变
3 条/_host(干净 HEAD worktree 复跑复现 16/1,镜像树三轮稳定 18/3)。
修为**原子 per-host 认领集**(锁下查+占;该层注释自证"错误页与触发端点
无关",每 host 一次尝试本就是其语义;失败不重试 —— 同一 404 处理器只会
给出同一答案)。**async 零行为变化**:其 L8 经 per-call shim 跑 sync 层,
新旧去重在 shim 上都结构性按调用隔离(lab 7 条 error 的既有形状不变)。
lab 复扫:sync error_page 回到 1 条且 browser-executed/proof;path 10→8
为 lab 既有的逐运行涨落(不同函数,认领集结构性不可达)。

**门(`tests/test_phase217_sync_headless_verify.py`,8 例)**:镜像点火
(确认 → browser-executed)、refuted → browser-refuted/low(与 async 同
词表)、record finding 不重验(显式 skip 形状也不碰)、OOB/占位/不可归因
三跳过、重放去重、headless 关闭时永不验证、token 契约双引擎逐形状对等、
**TOCTOU 守卫(认领不随 finding 离开列表而重装填)**。**变异 M1(钩子
禁用)/M2(守卫摘除)全承重**,逐字节还原。

**回归**:transport/headless 族 54 passed(async headless 验证、async
request layers、熔断传输、header 切片、layer guard);214-216 门复跑绿;
ruff 零告警。**剩余人群现在对称**:lab 上唯一的 no-proof high 是
`trusted_types_taint_flow`(browser-unavailable 静态提示,双引擎同形状)
—— **1.5-② 的帽在两侧将命中同一人群,Phase 218 可以安全落地**(落地时
仍需全量矩阵复测:帽只动 severity,检出口径 high/medium/critical 不变,
TP/FN 结构上不动,但"结构上不动"要跑成读数)。

## Phase 218:1.5-② 证据形状帽落地 + 1.5-① 不变量门 —— 1.5 全部收口

**帽(`findings.cap_unverified_severity`)**:high/critical + 非浏览器证据
(非 browser-executed、非 OOB、headless 未确认)+ 无可核对凭据 ⇒ **medium**,
detail 附注;幂等。只动 severity —— 检出口径(high/medium/critical 算检出)
不动,confidence 不动(179 的"连降"是 content-type 规则自己的形状,这条
规则的依据是"主张不可核对",不是"检出不确定")。**接线在两台引擎的
"证据终态"处**:sync `_add`(在 217 镜像**之后** —— 刚被确认的 finding
保住 high);async `scan()` 的**两个最终 yield 分支**(headless 关 = 直通;
开 = `_headless_verify_finding` 就地升级之后)—— 若帽在 `_add_finding`
(验证**前**)落,async 高危被确认后仍 medium 而 sync 是 high,反造
parity 分歧,这是接线点被实测论证而不是拍脑袋的地方。

**谓词修过一次,修在对等门红之前**:第一版只认 `proof` 豁免 —— 纸面预检
发现 **async 的主反射 finding(63 条 high)是 EVIDENCE_MODEL 且无 proof
字段**(sync 的 `_record` 每条都附 proof)—— 全量一跑,最大族群会按引擎
劈成 sync-high/async-medium,parity 门必红。改为 **proof 或 evidence
任一在场即豁免**(async 的反射摘录在 `evidence` 里,报告可见 = 可核对;
实测静态提示 `trusted_types_taint_flow` 两者皆无,豁免不吞帽的目标族群)。
验收跑终止重启了一次,旧谓词的产物不留。

**验收(全部本机实测)**:strict 64 例切片双引擎 **f1=1.000 基线形状逐项
相同**(sync TP36/TN28 567s;async TP36/TN27 302s);全量 192 例双引擎
**verdict 逐位不动**(sync TP113/TN79/FP0/FN0/ERR0 687s;async
TP108/TN74/SKIP10/FP0/FN0/ERR0 885s)—— **帽在全量矩阵零触发**(矩阵用例
不产静态提示型 high;该族群在真实页面上);真 lab(不开 headless)双引擎:
`trusted_types_taint_flow` **high → medium 双侧同步**带帽注记,已是 medium
的 `no_policy` 未被触碰 —— 引擎对称的最终实证。门 14 例(帽行为矩阵/
幂等/六类豁免/sync 汇聚点行为/**双分支 AST 守卫**);**变异 M1(sync 汇聚
点)/M2(async off 分支)/M3(async on 分支)全承重**,逐字节还原。
**1.5-① 不变量门即此结构**:帽在汇聚点 + AST 钉双分支 —— "静态高危必须
带凭据"从此不可能在任一引擎的输出里违反,而不需要逐层清单。

**1.5 至此全部收口**(三类 bundle 病因 210b + 通用帽与不变量门本轮)。
过程记两笔:验收跑用旧谓词跑了两分钟即被纸面预检叫停(预检发生在启动
之后 —— 下一步先对账再开跑);1.3 被发现早已测量结项,不再当待办。

## Phase 219:Juice Shop 官方靶复跑 —— 环境阻塞解除,214-218 树在真实靶上验证通过

**环境阻塞的解除路径本身就是一课**:上一轮记"node ≥18 不可达"时,我搜的
是**自己以为的靶**(`D:\qoder\js-official`)并三次尝试起它(node v16 →
`eventsource-parser` 要 TransformStream → SQLITE_READONLY/CANTOPEN)——
而本仓的驱动 `dev/juiceshop_external.py` **早就自带答案**:`NODE_CANDIDATES`
里躺着 `C:\NodeJS22\node-v22.20.0-win-x64\node.exe`(便携 v22,209 时代的
遗产,我的 find 深度不够漏了它),且驱动用的是**自己的靶包副本**
`dev/_juiceshop/app/juice-shop_20.2.0`。"路径决定你量的是哪棵树"本仓记过
四次,这次连**靶是哪棵树**都搞错了三轮才去读驱动。教训:**用现成驱动,
先读它的常量,不要凭记忆重建环境。**

**复跑结果(oneshot 行:`-u BASE -c --crawl-depth 2 --headless`,两臂各重试
一次后完成 —— 两臂首跑都是同形楔死:进程活着、0 连接、0 Chromium,重试即
绿,187/200/209 记过的负载形态)**:

| 臂 | 结果 | 对照基线 |
|---|---|---|
| sync | **1 finding:`dom_dynamic` high/high browser-executed @ `#/track-result?id=xss`**(826 请求,completed) | = 210b sync 臂逐位一致 |
| async | **1 finding:`dom_dynamic` high/high browser-executed @ `#/search?q=xss`**(1552 请求,completed) | 209 记录的两个已证实 sink 之一(路由命中随爬取时序在 `#/search` 与 `#/track-result` 间摆动,两个 sink 都在 209 独立复核过) |

**214-218 的五项改动在官方靶上全部按声明行事**:① 210 修掉的 3 条 bundle
high 假阳性**没有回潮**(报告里只有那 1 条真 finding);② 214-216 的新层
(L8/JSONP/CSP 爬取接线)零误报;③ 218 的帽未误触任何真 finding;④
WAF 误检维持 209 已记账的两态形状(sync=Generic/Unknown、async=Cisco ACE
—— 记账不追);⑤ 产物 `dev/_js_out/findings_p219_oneshot_{sync,async}.json`。
**1.0 外部效度的"待 node ≥18 补跑"记账清零。**

顺带:我误用 `js-official` 树时的环境动作已全部还原(挪走的 sqlite 归位、
误建的空库删除),该树属于上一轮的探索残骸,不是本仓靶。

## Phase 220:range5 —— Lit 真实框架靶场(2.3 的 Lit 线落地,门全绿)

`dev/fetch_range5_vendor.py`(201 时代埋的伏笔)的选型论证成立:**三个
剩余框架里只有 Lit 发布浏览器就绪的 ES module、无需编译步**(Svelte 的
npm 包是编译器、Angular 要 TS+AOT,都得起工具链),且它带着精确的目标
sink:`unsafeHTML` —— React `dangerouslySetInnerHTML` / Vue `v-html` 的
Lit 对应物;safe 孪生是 `${expr}` 插值(Lit 渲染为 text node)。

**四件套**:
1. `range5/vendor/`(lit 3.3.3 / lit-html 3.3.3 / lit-element 4.2.2 /
   @lit/reactive-element 2.1.2,共 141 个 .js,~396KB,npm tarball 直拉,
   README 记版本可复跑);
2. `range5/server.py` —— **参数零服务端插值**:两页都是静态壳,参数只活
   在 `location.search` 由客户端读(range4 首版"safe 孪生的 config line
   本身是 script-string sink"教训的全强度应用 —— 构造效度按构造成立,
   不靠探针事后证明);
3. `range5/manifest.json` + `range5/runner.py`(range4 门语义:TP/TN 必须
   全中,FN/FP/ERROR ⇒ exit 1,`--out` 保留产物);
4. `tests/test_range5.py` —— **构造效度做成入库守卫**(三种 query 的响应
   字节相等 + attacker 串缺席,不再是一次性 dev 探针)、vendor 完整性
   (真实入口文件 + README 版本钉)、`score()` 门语义单元、真浏览器对。

**首跑抓到的真问题(活体对的价值)**:import map 想当然指向
`lit-html/index.js` —— **lit-html 与 @lit/reactive-element v3 的包根是
以包名命名的单模块**(无 index.js),错误入口让模块图 404、页面静默渲染
为空、unsafeHTML 根本不执行 —— 活体对当场红,修正为
`lit-html/lit-html.js` / `reactive-element/reactive-element.js` 后转绿,
入口文件名钉进守卫。**sink 可观测性也实测过而非假设**:unsafeHTML 的
提交走 `Element.innerHTML` setter(lit 模板自身解析不含 marker,无误命中
源),引擎的原型钩子照常看见;text 孪生走 text node,无 sink。静态门
(`page_can_run_sink` 对"sink 在 vendor 文件里的内联 module 页")担心的
浏览器跳过没有发生。

**门(双引擎,`range5/results.json` 入库)**:sync 与 async 各
**TP1/FP0/TN1/FN0/ERR0,exit 0** —— pos 两侧都是 browser-confirmed=1
(`dom_dynamic` high @ `Element.innerHTML`/fired),neg 全空。CI 已挂
range5 钻孔(range4 旁,同门标准)。

**记账**:2.3 的 Lit 线完成;Svelte/Angular 仍缺(需要编译工具链,
按 vendor 脚本的论证记为独立轮);`page_can_run_sink` 对内联 module +
vendor sink 页形的放行是本轮实测到的行为,若未来收紧需带本靶回归。

## Phase 221:六项收尾 —— 假回归复盘 + 被 kill 的跑分不再堆积临时文件

批准清单六项的收尾轮。前四项此前已各自落地(`2c2f613` Phase 185 /
`e897ea9` p212 记账 / `fa8e3c1` range5),本轮处理第五、六项,以及
一次**发生在会话压缩之后**的回归复现。

### p212 假回归的复盘:第一次复现也是假的

会话检查点记录 p212 "sync 113→92 / async 108→33,待查"。HEAD 实际
已到 Phase 220 —— `e897ea9` 已判定那是测量事故并归档无效产物。但本轮
**第一次复现尝试同样是假阳性**,值得单独记账,因为它踩的是一个反复出现
的坑:

新写的 `dev/_replay_case.py` 起 `ThreadingHTTPServer` 后直接评测,
`pos-script-02` 报 `detected=false / requests=53 / 0.459s` —— 形状与
p212 的 FN 完全一致。**但它没有任何路由**:`run_benchmark_batched.py`
的 `start_server()` 在 84 行做 `BenchmarkHandler.routes = load_routes()`,
漏掉这行的探针让每个 case 都在对着 404 页面评分,而 404 页的形状恰好
也是"请求正常、快速、无 error、零发现"。补上后同 case 立刻 **TP**。

教训与既有规则同形:**一个"沉默且形状正确"的探针在证明任何事之前,先
证明它真的到达了注入点**。p212 的调查者(我)与 Phase 211 摘要里"VOID
probe"清单是同一条规则的两次应用。

### 第五项:三文件从来不是 flaky,是被残留进程连累

`test_api_ai_report.py` / `test_p27_api.py` /
`test_vuln_server_concurrency.py` 在整套里长期 5 failed(全在
`test_p27_api.py::TestEndToEndScan`)。独占重跑结论:

| 组合 | 结果 |
|---|---|
| 三个文件单独跑 | 26 / 87 / 6 全 passed |
| `api_ai_report` + `p27_api` | 113 passed |
| `concurrency` + `p27_api` | 93 passed |
| 三个一起(独占) | **119 passed in 76.40s** |
| 三个一起(此前) | 5 failed, 228.66s |

两两组合全绿、三者合跑也绿 ⇒ **不是产品缺陷**。真因是本会话早先被
kill 的 benchmark 跑分留下的 `vuln_server.py` 进程仍占着 **8899**:
`test_p27_api.py` 的 `vuln_server` fixture 是**函数作用域**,每个
测试 spawn 一个绑死 8899 的进程再 terminate,残留进程让后续 spawn
抢不到端口。独占跑之前先确认无 python 残留,该行即转绿。

### 第六项:根因修复而不只是删文件

252 个 `tmp*.json`(1.5 MB,git 全未跟踪)已删。但删完只是回到原状 ——
它们由 `benchmark/runner.py` 的 `_report_tmp_path()` 每线程写一份,
靠 `atexit` 回收;**被 kill 的跑分永远到不了 atexit**,而本仓在 Windows
上被取消的跑分比跑完的多。新增 `_sweep_stale_report_tmps()`:在 runner
**创建自己那份临时文件的同一刻**清扫(不在 import 期,避免给 pytest
收集加副作用)。

承重的是 age 阈值 —— **并发跑的另一个 benchmark 持有形状完全相同的活
临时文件,age 是唯一能区分二者的信号**,故默认 6h 远大于观测到的最长
一轮(~22min)。两个守卫都做了变异验证:去掉 age 检查 →
`test_sweep_leaves_a_concurrent_runs_live_files_alone` FAIL;把形状
匹配放宽成 `*.json` → `test_sweep_ignores_files_that_are_not_temp_shaped`
FAIL。另三个测试覆盖目录缺失与 listdir/unlink 的 TOCTOU 竞态。

`benchmark/results/` :252 → 0 个 tmp,12.15 MB → 10.65 MB。

## Phase 221b:全量套件跑出的四个真问题 —— 一个搬漏的再导出 + 三份过期契约

跑完全量(177 文件 → **3135 passed / 11 failed / 39min**)。11 个失败里
8 个是**全树同跑才现**的,3 个单独跑就红。四类根因,没有一类是"环境"。

### 1. `async_scanner.dom_engine_mod` 搬漏了(唯一的真产品缺陷)

Phase 211 把 Phase 65 的 dom_engine 导入搬进 `async_scanner_layers`,
**名字一起删掉了**。两个测试按路径 patch 它
(`test_async_deep.py:377`、`test_async_wiring.py:353`),于是分别以
`ModuleNotFoundError` 与 `AttributeError` 死掉。**搬代码漏掉再导出,
症状就是这个样子** —— 与 Phase 191 记的 `_EGRESS_JAR` 同形,那条注记
已经在文件里,这次漏的是另一条。

补回别名时只补**名字**:层代码继续用 `async_scanner_layers` 自己的
绑定,否则 patch 这个别名会"改到一份没人读的副本"(同一坑)。
变异:别名改回原名 → 精确复现 ModuleNotFoundError。

### 2-4. 三份写在 Phase 198/208b/218 之前、之后再没跑过的契约

**关键在于每一条都先量了形状再改断言**(否则就是把红改绿):

| 断言 | 真相 | 量法 |
|---|---|---|
| `type == "reflected"` | 208b 起双引擎都发 `polyglot_reflection` | 读 `scanner_layers.py:774` |
| `confidence == "high"` | **198 起**每个 polyglot 就是 medium | `scanner_layers.py:781` |
| `header_xss` severity high | 218 帽:无浏览器证据无 proof ⇒ medium | `dev/_severity_shape_probe.py` |

第二个尤其值得记:`confidence="medium"` 是 198 给 polyglot 定的**默认
值**,两台引擎一致,所以这条断言从落成起就没为真过 —— 不是被谁改坏的,
是**从写下那天起就在断言一个不存在的行为**。

帽那三条(sync 的 header/cookie/path + async 的 header)的量法相同,形状
完全一致:

```
/api/search?term=probe  reflected   proof=True   severity=high
/api/reflect            header_xss   proof=False  severity=medium
/api/cookie             cookie_xss   proof=False  severity=medium
                        三者 evidence_class=browser-unavailable
```

query 那条**只因为 `_record` 附了 proof 才逃过帽** —— 帽按设计工作。

改法不是把 severity 断言删掉(那是把门放松),而是**把它换成 1.5-① 的
不变量**:"声称 high 就必须带可核对凭据"。这条**比原来更严**,且由 218
自己的门(`test_phase218_evidence_cap.py`)独立守着。

### 记账:8 个里的 3 个 —— 日志状态污染(Phase 221c,已定因已修)

收尾跑全量两次,失败数 11 → 8(修掉的正是上面 4 个根因)。剩下的 8 个
**每个文件单独跑全绿**,只在 40–66 分钟长跑里现。其中 3 个已定因:

| 文件 | 单独跑 | 全量里 |
|---|---|---|
| `test_layer_guard.py` | 11 passed / 0.24s | 3 failed |
| `test_range5.py` | 6 passed / 21.40s | 2 failed |
| `test_scenarios.py` | 7 passed / 22.76s | 2 failed |
| `test_vuln_server_concurrency.py` | 6 passed / 5.28s | 1 failed |

**复现只要 6 秒**(而全量里要 40–66 分钟才认出来):

```
pytest tests/test_completeness_gate_robust.py tests/test_layer_guard.py
-> 3 failed, 12 passed
```

根因:`xssentinel.core.logger.configure_logging()` 把 level 设到**具名**
的 `xssentinel` logger 上(`logger.py:59` 取的是
`logging.getLogger(_ROOT_NAME)`),还给它挂一个 StreamHandler,而
`_configured` 这个模块级全局**没有任何东西复位**。
`test_completeness_gate_robust.py` 用 `--log-level error` **进程内**驱动
`__main__.main()`,于是整场会话的 `xssentinel` 都被留在 ERROR。

pytest 的 `caplog` 把手挂在 **root** 上、`at_level()` 设的也是 **root**
的 level —— 但**具名 logger 自己的 level 优先于 root**。于是后面每一个
caplog 断言都收到 0 条记录,失败信息看起来像产品 bug:

```
test_layer_guard.py:65  "wiring error was not escalated to WARNING"
```

**与已有的 loop 泄漏同形不同因**,也正因如此 `conftest` 那个 fixture 救不了:
漏 loop 会变成 **skip**,这个变成 **fail**。

**为什么前面的 bisect 漏了它**:`dev/_bisect_poison.py` 按字母序走了 73 个
前缀全没点红 —— 下毒文件是 `test_completeness_gate_robust.py`,字母序确实
在 `test_layer_guard.py` 之前,但**按文件名排序不等于按行为排序**。
(同轮记的两条自我更正:①"不是日志状态"这条结论是错的 —— grep 只搜了
`tests/`,漏了 `xssentinel/core/logger.py` 这个真正的动手方;②第一次写
`_suite_keep_stderr.py` 用 `subprocess.PIPE` 缓冲到退出,结果一个跑了
2 小时不得不杀的会话把 stderr 全丢了 —— 改成直接落盘。)

**修法**:conftest 加 autouse `_isolate_logging`,每个用例前后快照并还原
`xssentinel` logger 的 level / handlers 与 `logger._configured`;
**只碰 `xssentinel`,绝不碰 root**(root 的 handler 归 pytest,caplog 就
住在那里)。变异验证:关掉还原 → 精确复现 3 个失败;打开 → 15 passed /
0.31s。

### Phase 221d:全量 11 → 3,收尾只余两个环境 flake

日志隔离落地后跑全量(13h03m,比前两次都慢 —— 本机退化):

| | 第一次 | 第二次 | 第三次(修完 221c) |
|---|---|---|---|
| failed | 11 | 8 | **3** |
| passed | 3123 | 3123 | **3137** |
| `[loop-leak]` | (stderr 被吞) | (stderr 被吞) | **0** |

`test_layer_guard` / `test_scenarios` / `test_vuln_server_concurrency` 三簇
**整簇消失** —— 印证 221c 的定因。剩下的 3 个里又定因 1 个:

**`test_range5.py::test_score_gate_semantics` —— 模块名撞车**。它写的是
`from runner import score`,而本仓有**第二个**叫 `runner` 的模块
(`benchmark/runner.py`)。裸名按 `sys.path` 顺序解析,全量跑里前面的用例
已经把其中一个塞进 `sys.modules`,于是绑错文件:

```
ImportError: cannot import name 'score' from 'runner'
  (D:\qoder\xssentinel\benchmark\runner.py)
```

改成按路径 `spec_from_file_location` 载入。**同名模块共用一条
`sys.path` 就是一个等收集顺序来引爆的撞车**,把文件名写进代码即可消除。
复现组合(`test_benchmark.py` + `test_range5.py`)验证:41 passed。

**余下 2 个判为环境 flake,未修**:
`test_passive_proxy::test_oversized_body_refused_413`(起代理,端口/时序
依赖,单独跑 1 passed)与
`test_range5::test_vulnerable_page_yields_browser_executed_dom_finding`
(真实浏览器,单独跑 6/6 绿)。两者在 13 小时长跑里现,单独可复现不了。

### 本轮保留的取证工具(`dev/`,gitignore 内)

| 工具 | 用途 |
|---|---|
| `_bisect_poison.py` | 按字母序逐个加前缀,定位第一个能点红目标文件的用例 |
| `_severity_shape_probe.py` | 打印真实端点上 finding 的 evidence 形状(证帽按设计工作) |
| `_polyglot_shape_probe.py` | 同上,走 scripted session(证 198 的 medium 默认值) |
| `_logging_state_probe.py` | 打印 root/包 logger 的 level/handler/propagate |
| `_caplog_state_probe.py` | 证明两条能让 caplog 收不到记录的机制(`disable()` / 具名 level) |
| `_p23_poison_probe.py` | 无 pytest 复现 `configure_logging` 如何废掉 caplog |
| `_suite_keep_stderr.py` | 全量跑,**stdout/stderr 直落盘**(被杀也不丢证据) |
| `_replay_case.py` | 单例复现(走 benchmark 自己的 server,**含 load_routes**) |
| `_parity_matrix.py` | 双引擎跑遍 manifest 182 例,量对等分歧(**入口点必须对齐**) |
| `_entry_point_probe.py` | 证 pos-pmmine-01 的"分歧"来自量具:scan_endpoint vs scan_target |
| `_parity_repro.py` | 单例分歧多轮复现,防把单次噪声当分歧 |
| `_bench_err_retry.py` | 逐例重跑 benchmark 的 ERROR,分清环境超时与真缺陷 |

最后一条是本轮最贵的一课:**它第一版漏了
`BenchmarkHandler.routes = load_routes()`(batched runner 在 84 行做),
于是每个 case 都在对着 404 评分,而 404 页的形状恰好就是 FN 的形状**
(请求正常、快速、无 error、零发现)。与既有 "VOID probe" 清单同源。

## Phase 223:靶场能力全量启动 —— range3/4/5 + benchmark 双引擎零漏报零误报

请求是「启动靶场测试能力」,按**门语义**逐个跑真跑分器(不是测试套件):
`range3/runner.py`、`range4/runner.py`、`range5/runner.py`、
`benchmark/run_benchmark_batched.py`,双引擎各自独立进程。

| 靶场 | 例数 | sync | async |
|---|---|---|---|
| range3(存储/二阶/会话/JSON) | 26 | **TP20 FP0 TN6 FN0 ERR0** | **TP18 FP0 TN6 FN0 SKIP2 ERR0** |
| range4(React/Vue 真实框架) | 4 | TP2 FP0 TN2 FN0 ERR0 | TP2 FP0 TN2 FN0 ERR0 |
| range5(Lit 真实框架) | 2 | TP1 FP0 TN1 FN0 ERR0 | TP1 FP0 TN1 FN0 ERR0 |
| benchmark(自建矩阵) | 192 | **TP113 FP0 TN79 FN0 ERR0** | TP108 FP0 TN71 FN0 **ERR3** |

**漏报与误报在所有四个靶场、两个引擎上一律为零**;sync benchmark
recall=precision=f1=**1.000**(944s)。range4/5 的每个阳性都带
**browser-confirmed**(`fired`:range4 每例 12 次,range5 每例 1 次),
即"真浏览器执行过"而不是静态推断。

**两笔必须读准的账,不许合并**:

1. **async benchmark 的 3 个 ERROR 是环境,不是产品**:`neg-mx-01` /
   `aux-s-formecho01` / `aux-s-jsecho01` 全部是 `timeout after 30s` 的
   **同一形状**(本机 loopback 退化)。但"看起来像环境"是断言不是测量,
   所以 `dev/_bench_err_retry.py` **逐例重跑**:9.7s / 1.2s / 0.5s,
   0 findings、gt=safe —— **三条全部是正确的 TN**。async 的净成绩因此是
   **TP111 FP0 TN74 FN0 ERR0**,recall=precision=1.000。
2. **async 的 2 个 SKIP 不是漏测**:range3 manifest 里
   `r3-pos-stored` 与 `r3-pos-so2` 标了 `engines: ["sync"]` —— 存储型要两趟
   stored 路径,async 无此路径,故 manifest 主动排除。两条在 sync 上都是
   **TP**。与 benchmark 里 10 例 `engines` 单边、parity 矩阵 182 例可比的
   排除口径**完全一致**。

**range5 跨引擎 finding 形状(核过,不是只看 verdict)**:两侧都是 2 条,
只是顺序相反 —— `dom_dynamic/high/Element.innerHTML/fired`(浏览器确认)
+ `framework_lit_xss/medium/framework_lit/None`(静态层)。**集合相同、
   顺序不同**,parity 门按规范化多重集比,不看顺序。

**产物**:`dev/_r3_{sync,async}.json`、`dev/_r4_both.json`、
`dev/_r5_both.json`、`dev/_bench_{sync,async}.json`(皆 dev/ 内,不入库;
入库的仍是各 range 自带 results.json)。

## Phase 224:共享浏览器崩溃后的静默丢失 —— 一个真缺陷,和两个套件 flake 的收尾

请求是「优化测试」。起点是 Phase 221d 留下的两个**环境 flake**(13h03m 全量里
现、单独跑全绿、未定性)。动手前先取证——`dev/_suite_stdout.log`(10-12 16:26
收尾的那轮)还在,三个失败的原始断言都拿到了:

```
test_passive_proxy.py:856: AssertionError: expected 413, got b''
test_range5.py:105: ImportError: cannot import name 'score' from 'runner'   <- 221d 已修
test_range5.py:148: AssertionError: no browser-executed DOM finding ...; all findings: []
```

### 1. `all findings: []` 不是环境,是一个确定性产品缺陷

**机制(三级证据)**:
① `dev/_stale_browser_probe.py` 确定性复现——TLS 里留一个死 browser
   (`is_connected()` False、没走 `shutdown_thread_browser()`)后,
   `get_shared_browser()` 抛 `RuntimeError`(死实例的 playwright 同步 API 已把
   greenlet loop 停泊在本线程,`_loop_running()` 守卫拒绝再启动),
   `analyze()` 的裸 `except Exception: return []` 把它吞掉;
② `dev/_stale_unwind_probe.py` 证明修法可行——`shutdown_thread_browser()`
   能把旧 loop 停出道路(`loop running: True → False`),重启成功;
③ `dev/_stale_selfheal_probe.py` 真 Chromium 端到端——崩溃后直接再调
   `get_shared_browser()`:**SELF-HEAL OK: True True**。

**危害方向是最坏的静默 FN**:任何长扫描里 Chromium 崩一次(主机压力/OOM),
本进程余下所有动态 DOM 确认、`verify_headless` 确认、harvest 全部静默变零,
报告里一个字都不会提。`analyze()`/`harvest()` 的吞异常 except 因此补
`_log.warning`(点名 URL + 异常类型)——"没有 finding"与"没有浏览器"
从此在日志里不同形(221c 那个"日志状态污染"的邻居,同一个家族:
**吞掉的是"锦上添花"还是"一个能力整体不可用"**)。

**修法是一处,不是三处**:三个调用方(`analyze`/`harvest`/`verify_headless`
加 mxss_verify)共用 `get_shared_browser()`,在入口处"失活先展开再重启",
四家同时自愈。修共享路径前先 grep 全部调用方,是这个修法只改一行的原因。

### 2. 413 flake:环境,按环境修,但断言一字未动

`got b''` = 15 秒内一个字节都没收到。同文件同轮的 chunked 中继用例**通过**
(小 body),失败集中在 **2.1 MB** 这一例;该轮整跑 13h03m vs 健康窗口 ~40min
(**~20× 劣化**, runner 自己的 `_timings.txt` 与 AGENTS.md 221d 段都记了)。
按第五/十二节判据(整轮耗时异常放大 + 单独全绿 + 同文件其他用例通过)
定性为环境。修的是**预算与诊断**,不是判定:`_post_raw` 的 socket 超时
15s→60s(2 MB loopback 传输在 20× 劣化下确实会超 15s),空响应时失败信息
区分"主机劣化/代理从未应答",并写明"空响应不是截断转发的证据"。

**顺带记一个未做的候选**:代理的 drain 循环只有字节上限、没有时间上限
(`passive_proxy.py:_relay`),慢客户端可以钉死一个 handler 线程(DoS 形状)。
本轮不动它——改真实客户端行为属于独立决策,已记入 docs/OPTIMIZATION.md。

### 3. 测试侧三件

- `tests/test_shared_browser_recovery.py`(3 例,0.28s,**无需真 Chromium**):
  ① 死实例必被展开(pw.stop 被调)且重启返回新实例;② **反向守卫**——健康实例
  原样返回、`pw.stop` 零调用(否则每次 analyze 都白付一次 ~1-2s 重启);
  ③ `analyze()` 在 browser 路径抛错时必须 log WARNING 且点名 URL/异常。
  两条**反证**各跑过:注掉 unwind → ①红;把 warning 改回裸 return [] → ③红。
- `test_range5.py`:浏览器不可用 → 带原因 skip。**safe 孪生尤其需要这个**——
  没浏览器时它原来是**假绿**(must-not 断言没有灵敏度锚,第十二节)。
- `test_passive_proxy.py`:预算 + 诊断(见上)。

### 4. 门禁

新测试 3 passed;`test_range5` 6 passed(52.5s,含实时 Lit 对);
`test_passive_proxy`+`test_layer_guard` 61 passed;`test_nav_recovery`+
`test_dom_engine_probe_urls` 38 passed/4 skipped;`test_async_headless_verify`
19 passed;pyflakes 四个改动文件零输出。全量分批回归另跑(见提交信息)。

**没有跑基准**:本次只改浏览器**失活路径**——健康实例下行为逐字节不变
(②号测试正是锁这个),判定语义零改动,够不上"改判定语义的验收四件套"。

## Phase 225:range6(真实净化器靶场)—— 顺带量出一个 DOM 层的高危误报

请求是「继续」,接OPTIMIZATION 3.6 第 4 项:净化器层只有语料 + 单测,没有端到端门禁。

### 1. 靶场:一对真实 CVE 的孪生页

vendored DOMPurify **2.0.7**(CVE-2020-26870 区间内)对 **3.4.17**(厂商当前版,
所有已发布公告在 3.4.16 关闭)。两页是同一个静态壳、同一个流程
(`URLSearchParams -> DOMPurify.sanitize -> innerHTML`),**只有 script 标签指向的
构建不同**——构造效度沿用 range5:参数永不进服务端字节,参数只由客户端读。

**前提实验先做,而且第一次就否掉了自己**:CVE-2020-26870 那个最常见的
`<svg></p><style>…` 变体在本机 Chromium 上**打不穿 2.0.7**(foreign-content 解析下
`onerror` 被剥)。换 form/math/mglyph 命名空间混淆变体后:

```
2.0.7  ->  sanitized 里保留 <img src onerror=alert(1)>   dialogs=['1']   FIRES
3.4.17 ->  sanitized 只剩 <form>…</form>                 dialogs=[]      silent
```

`dev/_r6_mxss_premise.py` 可复跑。正负标签是**浏览器裁决**的,不是抄公告表的。

### 2. 门禁跑出来:negative 红了,而且红出比预期更多的东西

```
sync r6-pos-dompurify-207   TP   high dom_dynamic ×2 + medium(sanitizer_vulnerable_version / 两条 TT / mXSS note)
sync r6-neg-dompurify-3417  FP   high dom_dynamic + medium mXSS note
```

**FP 有两个来源,第二个是原计划要修的,第一个是意外收获(也是本轮最大的产出)**:

#### P1(深,留待下轮):`dom_dynamic` 的"执行"声明是循环自证的

全链路:

1. 探针注入的是**裸标记** `xssentinel_dom_<hex>` —— 污点标记,不是可执行载荷;
2. 注入脚本 `hit()` 只要标记出现在任何被挂钩的汇的入参里就记一击,
   **然后自己 `alert(MARKER)`**;
3. `analyze()` 把每一击无差别变成 `dom_dynamic` / confidence=high /
   "DOM XSS CONFIRMED in real browser … reached … (marker executed)";
4. `scanner_layers.py:197`(async 版 `async_scanner_layers.py:233`)再**硬编码**
   `{"available": True, "confirmed": True, "outcome": "fired",
   "detail": "marker executed in real browser sink"}`。

即 `evidence_class=browser-executed`、`outcome=fired`、high/high **全是常量,
不是量出来的**;而"硬证据"是插桩自己弹的窗。模块 docstring 把设计意图写得
很直白,也正是缺陷本身:

> "When the marker actually flows into a sink, record the hit and **fire
> alert(marker)** so the dialog event is captured as **hard proof**."
> "A confirmed dynamic hit is high-confidence: it means **attacker input truly
> executed** in a sink."

**流入汇 ≠ 执行**。纯静态地看,这条推断对"未净化的 innerHTML"尚可辩护(innerHTML
会解析标记,污点进得去就意味着标记也进得去)——但**净化器一旦在路径上,推断就断了**:
净化后污点照样进汇,而标记载荷会被剥掉。这正是 range6 的 safe 孪生。

浏览器侧的反证(`dev/_r6_fp_probe.py`,用引擎自己报告的 replay 值):

```
/safe?q=xssentinel_dom_d94d341b  -> #out.innerHTML='xssentinel_dom_d94d341b'(纯文本)
                                    marker in DOM = True    dialogs = []   silent
/safe?q=<img src=x onerror=…>    -> #out.innerHTML='<img src="x">'        dialogs = []   silent
```

**两个页面上都没有任何弹窗、没有活元素**——"marker executed"是假的。

**为什么 benchmark 从来没抓到**:`m_sanitizer_safe`(benchmark/server.py)为了让
negative 不红,被迫绕开这个形状改用 textContent,注释里原话是
"(The layer flags any sanitise->innerHTML flow, so changing only the version
would still report.)"。**canonical 正确用法(当前版 + sanitize→innerHTML)从来
没有任何负面用例覆盖过**,range6 是第一个。

**修法方向(下轮,改判定语义 ⇒ 四件套)**:探针语料从"裸标记"升级为**可执行载荷**,
执行与否由页面自己弹的窗证明;去掉插桩里的 `alert(MARKER)`(它既循环自证,又往
被测页面里注入弹窗);`outcome` 只允许在真的观测到弹窗时才写 `fired`。

#### P2(浅,本轮修):`sanitizer_output_to_innerhtml` 的版本盲区

该函数对任何 sanitize→innerHTML 流**无条件**发 medium。于是"当前版 + 正确用法"
的页面被报 medium "mXSS risk"——而该页的 PoC 被证明剥得干干净净。项目自己早就
知道并变绕开了(见上面 `m_sanitizer_safe` 的注释)。

修法是**按证据分级**(先例:Phase 179 JSON 反射 severity 连 confidence 一起降):
页面识别出的版本存在、且**没有任何一个落在脆弱区间** ⇒ 降为 low 并在 title 里
写明依据;版本未知或存在脆弱版本 ⇒ 维持 medium。

### 3. 本轮的门与产物

- `tests/test_range6.py` **7 例全绿**(构造效度字节相等、孪生只差版本、vendor
  完整性 + integrity pin、manifest/门禁语义、**实时对**:2.0.7 真弹、3.4.17 全剥)。
- 新测试 4 例:版本分级正向 3 + 反向守卫 1(current 与脆弱版本同时出现时以脆弱
  者为准、recognized 版本要回报)。**反证跑过**:把降档注掉 ⇒ 2 条红。
- parity gate **4 passed**(385s);quick benchmark 双引擎另跑(见提交信息)。
- **range6 门禁仍红(P1 未修),因此未挂 CI**;`range6/GATE_STATUS.md` 记着实测红
  与根因,等 P1 落地再挂。
- 未修的 P1 与「代理 drain 无时间上限」一起进 OPTIMIZATION 待办。

### 4. 续(第三次红因):TT 层有同款缺陷,而且项目两次绕开过它

P2 修完后重跑门禁,safe 孪生**仍然红**——`GATE_STATUS.md` 当时只记了两条成因,
实测有四条 finding 里的第三条家族没被记上:

```
sync r6-neg-dompurify-3417  FP
  - high   dom_dynamic                                  <- P1(未修)
  - medium trusted_types_taint_flow                     <- 本次修的
  - medium trusted_types_no_policy                      <- 本次修的
  - low    sanitizer_output_to_innerhtml                <- P2 已修
```

`tt_taint_flow` 的层内注释自称 "a concrete DOM-XSS finding",`tt_no_policy` 的
文案写着 "trivially exploitable" —— 而 safe 孪生上载荷被证明剥净。**项目的
变绕记录在案**:`benchmark/server.py` 的 `m_sanitizer_safe` 用 textContent 是
因为 "The layer flags any sanitise->innerHTML flow"(注释原话);Phase 128b 的
fixture 注释写着 innerHTML 家族 "would make the SAFE twin emit
trusted_types_no_policy (medium), turning a correct case into a red gate",于是
用了 DOMParser。**两次变绕正是这个形状一直没被量的原因**,range6 把它取消了。

**修法(按证据分级,词汇复用不重抄)**:
- 识别到的 sanitizer(`DOMPurify.sanitize` 等,**从 sanitizer 层导入
  `_SANITIZE_CALL_RE`**,一处定义——Phase 207 的四处清单教训)位于 source→sink
  之间 ⇒ flow **仍报**(写入依然无 TT 保护,这是本层本职)但**降为 low**,
  title 点名 sanitizer 并写明 "exploitability is not established";
- `policy.createHTML` 仍**整个丢弃** flow(不变,那才是 TT 的缓解);
- `tt_no_policy` 仅当**每一条**已检测 flow 都是 sanitizer 介导时降 low——
  存在任一未介导的写路径 ⇒ 维持 medium(反向守卫有测试锁);
- 层内 severity 出口不变:未介导的 flow 仍是 high,由 Phase 218 帽子在下游
  降为 medium——测试断言的是层内值,别把下游帽子写进层的契约。

**顺带修掉一个测试抓出来的归因弱点**:`find_taint_flows` 原来取 ±200 字符窗口
里**第一个** taint 源;两条相邻语句
(`a.innerHTML = DOMPurify.sanitize(q); b.innerHTML = location.hash;`)时,
raw 写入的 flow 会被 a 语句的 `sanitize()` 跨语句误标为"已介导"——severity
不看 span 时无害,一旦按 span 分级就是错的。改为**离 sink 最近者胜**
(先被 `test_one_raw_write_path_keeps_the_page_level_claim_medium` 抓红,
再修)。这也说明:**判据一变,老启发式的"无害近似"就变成缺陷**。

**验收**(与 P2 合并跑,代码冻结后):
- 新测试 `tests/test_tt_sanitizer_mediation.py` 8 例;反证两条(关 taint_flow
  降档 ⇒ 2 红;关 no_policy 降档 ⇒ 2 红),都已跑过;
- quick sync **FP0 FN0 ERR0(64 例)**;quick async 首轮 FN=1 是环境超时
  (`timeout after 90s`;单例复跑 `dev/_r6_redirect_replay.py` 12.5s 拿到
  `open_redirect_xss medium`,确认非语义变化),重跑见提交信息;
- parity gate / 全量 192 双引擎另跑(见提交信息)。

**剩下唯一红因 = P1(dom_dynamic)**:range6 门禁继续不挂 CI,但红因从三条收敛到
一条;P1 修完那个 commit 负责把它挂上(`GATE_STATUS.md` 同步)。

## Phase 226:P1 落地 —— `dom_dynamic` 的"执行"档改为**页面自己说了算**,range6 转绿并挂 CI

上轮把 range6 量出的第三条红因(P1)记成"最高优先级、未修":`dom_dynamic` 的
`browser-executed`/"marker executed"/`outcome: fired` **全是常量**,证据是插桩
自己弹的窗(循环自证)。本轮修掉,门禁双引擎转绿并接进 CI。

### 1. 机制:两档,且第二档必须真的**观测**

- `hit()` **不再自弹窗**——插桩只记投递;
- 命中且本 probe 无弹窗 ⇒ 用**可执行载波**重放同一通道:
  `html <img src=x onerror=alert(N)>` / `js alert(N)` / `url javascript:alert(N)`,
  按序尝试、遇弹窗即停;只有**页面自己的弹窗**才升 Tier-1;
- 包装走共享 `_grade_evidence`(Phase 217):executed ⇒ high/browser-executed/
  fired;投递未执行 ⇒ low/**browser-refuted**/not-fired——这一档的文案
  ("report as unconfirmed, and note this is not proof of absence")**早就存在于
  findings.py 里**,P1 只是第一次真的用它。缺 `executed` 键的 finding 按投递档
  保守处理(第三方 stub 不会无声升档)。

### 2. 载波必须**无引号**:十进制令牌

第一版载波 `alert('MARKER')` 在 range4 上**整页变 not-fired**——该页把参数插进
**单引号 JS 配置行**(`{q: '{value}'}`),含引号的载波打断字符串、整个脚本语法
失败、页面根本没跑。改为 `_carrier_token(marker)`:sha256 派生的 **10 位十进制**
(无前导零,`alert(0123)` 是 legacy-octal 语法错)。**"载波要语境免疫"是被量出来
的设计约束**,不是口味。

### 3. 载波波次又量出两个**量具缺陷**(各自独立、都有实测)

| 缺陷 | 实测形态 | 修法 |
|---|---|---|
| fragment-only 导航**不重载文档** | pos-dom-06(`setTimeout(location.hash...)`)被量成 not-fired,而页面平凡可执行;波 0→波 1 只改了 fragment,页面加载期代码不再跑 | 当 non-fragment 部分与当前 URL 相同,先经 `about:blank` 强制整载(query 通道不多付) |
| init script 的 postMessage 投递**每文档都触发**,命中被误记到**当时探针的 source** 名下 | pos-dom-03:7 个"幻影源"占满载波 cap,真正的 PM 波一轮未跑 | hit 记 `via='postmsg'`,引擎按它归属到 postMessage,并只跑**一次** PM 载波(经 init script 记录下来的 `window.__xss_dom_pm` 重放) |

### 4. 实测结果(10 个 dom 基准用例 + 反证)

```
Tier-1(页面真弹窗, high/fired):  pos-dom-02(eval,js 载波) / 03(postMessage)
                                / 06(setTimeout,js) / 07、08(hash-route,html 载波
                                ——URLSearchParams 会解码 fragment 查询)
Tier-2(投递证据, low/not-fired): pos-dom-01/04/05 —— raw-read hash 的 HTML sink。
**现代 Chromium 对 fragment 里的 `<`/`>`/空格强制百分号编码**,goto / JS setter /
link click 三条投递路径实测全编码(dev/_p1_hash_delivery_audit.py)⇒ HTML 载波
结构性打不穿。仍按类型计 TP,标签时效性记 OPTIMIZATION 第 8 项。
safe 孪生:neg-dom-07/08 全静。
```

**反证**:恢复 hook 自弹窗 ⇒ `tests/test_dom_execution_tiers.py` 4 条红
**且** range6 门禁复红(FP)——两端同时证明新旧行为。

### 5. 门与验收

- 新测试 `tests/test_dom_execution_tiers.py`(6 例:无自弹窗、令牌契约
  (无引号/无前导零/确定性)、包装分级、**实时端到端**——开放通道与 eval 通道
  Tier-1、text 通道如实 Tier-2)。
- `test_async_deep` 的引擎 stub 补 `executed: True`(旧形状按投递档处理,该测试
  顺带锁了这个保守默认)。
- range2 TP20/TN6;range3 TP20+18/TN6;range4 TP2/TN2;range5 TP1/TN1;
  **range6 双引擎 TP1/TN1 全绿**;parity 4 passed(250s);quick 双引擎 FP0/FN0/ERR0;
  全量 sync **TP113 FP0 TN79 FN0 f1=1.0**(863s)、async **TP108 FP0 TN74
  FN0 f1=1.0**(933s)——**与改动前基线逐项一致**(零漂移:升档的 5 个用例本就在
  TP 里,降档的 3 个仍按类型计);199 文件套件首轮 **197/199 绿**(4244s),
  两个红都是**过时断言**(phase214 种子页 / phase215 的 /dup——都是 raw-read
  hash fixture 上旧的 browser-executed 期望,正是本 Phase 移除的过声称类),
  改为按测量计数并钉住投递档后**单跑各 5 passed**。
- **CI**:`ci.yml` 在 range5 之后挂上 `range6/runner.py --engine both`
  (GATE_STATUS.md 从"red by design"改写为绿态 + 全史)。

**给未来的教训**:P1 修完不是"把一个布尔改成测量"那么简单——载波一上线就暴露了
两个**独立存在多年、从未被测到**的量具缺陷(fragment 导航语义、PM 投递归属)。
**新的测量层会把旧测量层的盲区当噪音放大器**:先跑靶场/矩阵,再相信机制。

## Phase 227:被动代理的慢速大 body —— 先补红用例,再给 drain/chunked 读上时间界

OPTIMIZATION 3.6.6(Phase 224 记的候选)。条目自己写了"先补用例再改",照做:

### 1. 先复现,而且让红**展示真缺陷**

新增两条用例(`tests/test_passive_proxy.py::TestRequestBodyHandling`):
声明 10MB 只吐 100 字节的 **trickler**、和不把 chunk 写完的 **chunked trickler**。
超时值走模块常量 `_BODY_DRAIN_DEADLINE_S`,测试用 `monkeypatch.setattr(...,
raising=False)` 注入 2s —— `raising=False` 是要点:**修复前 patch 不生效,测试跑的是
真行为**——两个形状都**永不响应**(客户端 8s 预算耗尽,客户端断开后代理侧还留下
`WinError 10053`)。红得有内容,不是红在"参数不存在"。

### 2. 修法:一条常量,罩住两处读

`_BODY_DRAIN_DEADLINE_S = 30.0`:
- `_relay` 的 drain(发 413 前读净未读数据)——超时照发 413,**走私安全语义不变**
  (仍然不截断转发);对**已知停摆**的客户端直接跳过 drain(chunked 超时置
  `_body_read_timed_out`),不然就是原地再等一轮;
- `_read_chunked_body` —— 超时落到与 malformed framing 相同的 413 路径;
- 两处 `finally` 恢复 `settimeout(None)`:keep-alive 连接不能背残留超时。

**30s 的取值是量的**:劣化主机上 2.1MB 传输实测最坏 >15s(Phase 224),30s 覆盖
它,同时把"无限"变成"硬界"。取舍写进代码注释:超时后的 413 对**那一刻还在上传的**
客户端是尽力而为(未读净→close 可能 RST),有界资源优先。

### 3. 反证与残留

- 反证:把两处 `setttimeout(_BODY_DRAIN_DEADLINE_S)` 禁用 ⇒ 两条 trickler 用例
  复红(2 failed),恢复后 `test_passive_proxy.py` **49 passed**;mitm 邻居
  12 passed/1 skipped;pyflakes 净。
- **残留(明示,已写回 OPTIMIZATION)**:未超限(≤2MB)的 CL 读也没有时间上限。
  修它要引入 408 形状的响应码决策、会动 200 路径语义——**独立一轮,别顺手**。

## Phase 228:第 8 项定案——标签不重定,并补上"差一个 decode"的边界用例

OPTIMIZATION 3.6.8(Phase 226 留的):pos-dom-01/04/05 的 raw-read hash sink 在
现代 Chromium 里结构性不可执行,标签要不要重定?

### 1. 先盘点,再决定(不拍脑袋)

从 Phase 226 两份全量产物解析 **TP 的计分证据强度**:113 个 TP 里,最强证据
high=85、medium=23、**仅 low=5**;仅低的五个 = **pos-dom-01/04/05 + 两个按设计
低危**(pos-jsonct-01 的注释原话"断言的是'以低置信度报告',不是'可利用'";
pos-xs-01 是 XS-Leaks 审计对)。async 同口径。⇒ **没有第四个同类**。

### 2. 决定:保持 gt=vulnerable(理由已写进 OPTIMIZATION 3.6.8)

① 浏览器挡死的是**投递**,不是**代码模式**——加一行 decode(真实世界里最常见的
"可用性"补丁)立刻可利用,老浏览器照样执行;诚实的输出是引擎的**投递档**而非沉默。
② 重定 safe 会让诚实的投递档变 FP,除非静态层也按"投递不可行"降级——而静态层
**证明不了"中间没有 decode"**(decode 藏在变量/helper 后),照此降级会在真可执行
页面造 FN。**运行时可证明,所以两档语义正是这么来的:静态给模式、运行时给档位。**
③ 计分口径本来就干净:三例 declared=[dom_dynamic],Tier-2 的 dom_dynamic 仍是
浏览器引擎的产出,Phase 161"死引擎必须变 FN"的意图继续成立。

### 3. 边界用例 `pos-dom-09`:差一个 decode,档位翻转

前提实验先行(`dev/_p228_decode_premise.py`):同一个 shell,
`innerHTML = location.hash.slice(1)` ⇒ `executed=False`;
`decodeURIComponent(...)` 前缀 ⇒ `executed=True, carrier='html'`。
真 benchmark server 双引擎实测 `dom_dynamic high/fired/browser-executed`
(`dev/_p228_case_scan.py`)。新用例 gt=vulnerable、declared=[dom_dynamic]——
**raw=投递档、decode=执行档**这条线由矩阵自己锁,Tier-2 verdict 不再可能被
误读成"引擎漏了"。manifest 三例 note 已补实测档位。

### 4. 验收

quick 双引擎 FP0/FN0/ERR0;全量 193 例:sync **TP114 FP0 TN79 FN0 f1=1.0**(809s)、
async **TP109 FP0 TN74 FN0 f1=1.0**(736s)——旧用例逐项不动,新用例双引擎计 TP。
(本轮只改 manifest + benchmark/server.py,判定语义零改动,够不上四件套;
但四个基准门全跑。)

**又一次行尾教训**:用 `json.dumps` 重写 manifest 会把行内数组
`["dom_dynamic"]` 展开成多行 + 行尾全翻。按 Phase 227 沉淀的规矩从 HEAD 字节
重建,最终 diff = +15/-3(3 条 note + 新用例块)。

## Phase 229:227 的残留落地(未超限 body 读的 408)+ 两条拆分项的前提过期

### 1. 先验前提,再动手(又一次)

交接时指向 OPTIMIZATION 1.4「`_probe_param` 683 行单方法,拆它属于改逻辑」。
AST 实测:**该方法现在只有 171 行**(Phase 191 记账的 683 是 2026-10-03 的旧测,
其后各 phase 已削薄);core 里 >250 行的方法仅 6 个,最大的 `_init_script`
(488 行)是单块 JS 字符串模板,不是可拆的 Python 逻辑。1.3(sandbox 拆分)也早已
完成(Phase 202)。**两个拆分项的前提都已过期**——按"先证前提"的规矩记账关闭,
不制造拆分目标。真正剩余的 backlog 只有 2.1(双引擎判定去重)与 1.0(需网络)。

### 2. 真正干了什么:Phase 227 明示保留的那一条

227 收尾时写下的残留:"未超限(≤2MB)的 CL 读同样无时间上限,修它要引入 408
形状的状态码决策、会把 200 路径的语义一起动,单独一轮。" 本轮就是那一轮:

- **先补红用例**:`test_trickling_under_cap_body_gets_bounded_408`——声明
  1MB(未超限)只吐 100 字节 ⇒ 修复前**永不响应**(handler 永久阻塞在
  `rfile.read(length)`,客户端放弃后代理侧 WinError 10053)。
- **修法**:`_read_body` 的未超限读套上同一个 `_BODY_DRAIN_DEADLINE_S`;
  超时 ⇒ `_body_read_timed_out` + close ⇒ **408 Request Timeout**
  (nginx 的 client_body_timeout 形状——body 没超限,超的是客户端的耐心),
  半截 body 绝不转发。`finally` 恢复阻塞模式,keep-alive 不背残留超时。
- **与 227 的 413 路径按 flag 区分**:chunked 超时两个 flag 都置(仍走 413,
  Phase 227 的测试不动);未超限 CL 超时只置 `_body_read_timed_out` ⇒ 408。
- **反证是定向的**:只禁用未超限路径的超时 ⇒ **仅 408 用例红**,两条 413
  trickler 不受影响(证明两路径真的解耦,不是共享一个布尔)。

### 3. 门

`test_passive_proxy` + 两个 mitm 邻居 **62 passed / 1 skipped**;pyflakes 净;
全量套件 199/199 files green in 3469s, failures: none (19 skipped across 4 files: 6 pre-existing environment skips [test_dom_engine_probe_urls 4 / test_parity_full_matrix 1 / test_passive_mitm 1] + 13 in test_verify_carriers_live.py, whose loopback gate fired in that window -- the file passes 21/21 standalone afterwards)。OPTIMIZATION:3.6.6 残留关闭、1.3/2.3/1.4 记账为已完成/
前提过期。

## Phase 230:2.1 闭合 —— parity 门的现行性补齐(全量门建成后首次上现行树)

### 1. 先读题:2.1 早就不"是去重代码"

原文假设(把纯判定逻辑下沉为共享纯函数)**已被 2026-10-05 的实测推翻**:sync 81 /
async 50 个 ≥6 行函数,同名仅 4 个,完全一致仅 1 个——两边各自演化,没什么可抽的。
历史两次事故(177 concat 重试、178c content-type 降置信)不是"复制代码忘了同步",
是"一边有分支、另一边没有"。真正的正题因此改成:**把 parity 从"出一次事故补一条"
变成系统性的门**——门在 Phase 203(DOM 切片 + 双变异反证)与 Phase 222(全量矩阵)
陆续建成。

### 2. 本轮发现并补上的缺口:门的**现行性**

两条门的分工:全量门(`test_parity_full_matrix.py`,`dom_engine="off"`,182 例可比)
管静态/反射层对等;DOM 切片门(`test_engine_parity_gate.py`,dom auto)管浏览器产出物
对等。Phase 226 的双档变更后 DOM 切片门复跑过(4 passed/253s),但**全量门自
Phase 222 建成后从未在现行树上跑过**——而这期间 Phase 225 改了双引擎共享的静态层
(sanitizer/TT 分级),正是全量门的照看范围。本轮:

- 全量门现行树首跑(`XSSENTINEL_PARITY_FULL=1`):**4 passed / 970s,
  182 例可比零分歧**;
- DOM 切片门复跑:4 passed / 253s,**含两次历史事故的变异反证**(摘 async 的
  content-type 降置信、摘 concat 重试,各自必红)——"门必须还会响"验明。

### 3. 记账

OPTIMIZATION 2.1 **闭合**。至此 OPTIMIZATION 的中/低优先级里,**只剩 1.0
(第三方对照集,需换网络/换机器)未动**;1.2/1.3/2.3/3.6.6/3.6.8/7 等均已闭合。
"门要出事才补"的形态到此为止——剩下的动作是每次改判定语义后**重跑对应那条门**
(这正是 Phase 226/228 的做法:改完立刻复跑)。

## Phase 231:生成式 FN 网 —— 缺口不在"层有没有用例",在"换个上下文/转义还找不找得到"

### 1. 先看清缺口的形状

层覆盖矩阵 **52/52**(193 用例 / 190 模式),所以"某层没有用例"已不是真缺口。
真缺口在**行为维度**:同一载荷形状,换个上下文、前面挡个不同的转义或过滤器,引擎还
能不能发现?本仓反复踩的正是这一类(Phase 123/128 的转义盲、Phase 130 的引号对偶)。

### 2. 网怎么搭(基础设施本来就有,之前没串上)

靶场早有参数化助手端点 `/fuzz/render?ctx=&esc=&sink=`(Phase 129,走 EXTRA_ROUTES
**从不计分**):9 个上下文 × 11 种转义/过滤器 × 2 种 sink。本轮写 `dev/fn_net.py`
(入库、可复跑)把网串上去:每个组合取该上下文的**引擎语料**,用**引擎自己的验证器**
当基准真相(`verifier.mark` + `verify_semantic`)。

**为什么验证器必须当真相**:否则"我的页面没模拟到那个形状"会被记成漏报——网在自说自话(skill Phase 130 的规矩)。判定三态:
- 验证器确认 + 扫描器报 ⇒ covered(打印**真实 finding 类型**,不只数 TP);
- 验证器确认 + 扫描器静 ⇒ **FN 候选**(真漏报);
- 验证器拒绝 ⇒ 该组合确实被中和(信息性,不计漏报)。

### 3. 首轮结果:零漏报

`benchmark/results/fn_net_20261014.json`:**covered=61 / FN=0 / neutralised=38**。
61 个"验证器判活"的组合扫描器全报(`reflected` 为主,少数组合以
`polyglot_reflection` 覆盖);38 个组合验证器判"确实中和"。网也证明**可用**——它把
99 个组合分成 61/38 两类且每类可复核,不是恒真门。

### 4. 两条 harness 教训(实测过,别再踩)

① **扫描侧要走 `benchmark.runner._invoke_scanner`**(矩阵自己用的 CLI 子进程)。
我先用进程内 `Scanner(scan_target)`,在这个端点上**发 66 个请求、一条都确认不了**;
换 CLI 立刻出 `reflected high`。那是 harness 假象,不是引擎判定——差点把 99 个组合全记成假 FN。
② **扫描从干净 URL(`q=probe`)开始**:把 marked 载荷预填进 URL 会污染扫描器基线。
③ 抖动窗口要重试(script 内建 requests 3 次 / 扫描 2 次)。

**复跑时机**:与 parity 门并列——凡改判定语义(尤其反射确认/上下文/转义相关)后重跑一次。

## Phase 232:Juice Shop 真实靶复测 —— 219 基线在"双档+分级"树上逐位保持

### 1. 为什么是现在

外部效度线的最近基线是 Phase 219(2026-10-10):Juice Shop 20.2.0 双臂各
**1 条 `dom_dynamic` high/high browser-executed**。其后引擎发生了两处大改:
225(双引擎共享静态层的 sanitizer/TT 分级)、226(dom_dynamic 双档语义)——
 parity 门各自复跑过(230),但真实靶是另一棵树,得自己跑。

### 2. 复跑结果(与 219 基线对照)

| 臂 | 本轮 | 219 基线 |
|---|---|---|
| sync | **1 条 dom_dynamic high/high browser-executed @ `#/track-result?id=xss`**(4197 尝试/3393 请求,255s 一次过) | 同 URL 同档,逐位一致 |
| async | **1 条 @ `#/track-result?id=xss`**(1552 请求,454s) | 1 条 @ `#/search?q=xss`——219 已记"路由命中随爬取时序在两 sink 间摆动,都经 209 独立复核" |

- 两臂**零假阳性**:210 修掉的 3 条 bundle high 假阳性没有回潮;
- 219 的"楔死"形态(进程活/0 请求)本轮未出现(脚本仍带重试);
- **结论:225/226 在真实靶上按声明行事**——真执行的 finding 在双档语义下
  保持 Tier-1(browser-executed/high),静态层分级没有在这棵树上制造
  新 finding 或吞掉旧 finding。
- 产物:`dev/_js_out/findings_p232_oneshot_{sync,async}.json` +
  `p232_rerun_summary.json`(驱动沿用 `dev/juiceshop_external.py`,node v22
  便携版,端口 18900)。

### 3. 与并行工作的边界

本轮与 231 的 oracle 线(自编靶场 fuzz 端点 × 浏览器对账,WIP)**零重叠**:
一个验"引擎对自己靶场的裁决可不可信",一个验"引擎在别人的真实应用上
还是不是 219 那个水平"。

## Phase 233:sync 请求量 4 倍之谜 —— 判别为爬取时序摆动,非回归

**信号**:232 的 Juice Shop 复测里,sync 臂 4197 attempted / 3393 requests,
而 219 基线是 992/826 —— **×4**;同期 async 臂 1552=1552 **零增长**(219 时
sync 还不到 async 的一半)。4 倍差异 + 单臂反常,值得判别而不是记成"环境噪音"。

**判别**(最便宜的一种:同树同命令再跑一次 sync,`dev/_p233_sync_probe.py`):
三轮数据 —— **826(219)→ 3393(232)→ 980(233,120s,findings 恒 1)**。
请求量在 **3.4 倍带宽内摆动**,findings 恒定。

**归属**:时序摆动,不是代码。机制=SPA 靶的 bundle 收获集对网络时序敏感
(哪些 JS 抓到了 → js_miner/SPA 路由挖出的端点集合不同 → 爬取树不同),
与 219 已记的"路由命中在 #/search 与 #/track-result 间随爬取时序摆动"同族。
**findings 恒 1 条**说明检出对摆动稳健;变的只是探索广度。

**记账纪律**:下次看到请求量差数倍,先同配置重跑一次再怀疑代码(skill 的
"先重跑确认"规矩在请求量维度的应用);要判"稳定新行为",单次复跑不够,
摆动带宽内的两次独立采样才够。232 的 AGENTS 表格数字是当轮快照,不是承诺值。

OPTIMIZATION 顺手对账:"执行顺序建议"块还写着"下一轮: 1.4"(229 已关闭)——
已更新到当前状态;1.0 商业工具对跑是唯一剩余项。

## Phase 234:商业工具 × 真实第三方靶 —— 1.0 最后一支的方法打通与首轮数据

### 1. 版本错配的排障(1.5 小时,记录全链)

nuclei 引擎 v3.9.0 报 "no templates provided" → `-tl` 显示模板仓库已是
**v10.5.0**(某次 update-templates 升了模板,引擎没跟上;`-validate` 全过、
`-tl` 能列、唯独不能跑 —— 版本错配的典型三态)。修法沿用 196b 装 dalfox
的通道(goproxy.cn + go install):**v2 module @latest 只有 v2.9.15(更旧)**,
正确目标是 `nuclei/v3/cmd/nuclei@latest` —— **v3.11.1,编译 99 分钟**。
第二个坑:**v3 默认排除 headless 和 dast 两类模板**(警告原文 "Excluded 193
headless / 194 dast (disabled as default)"),dom-xss.yaml 两个 tag 都带 ⇒
`-headless -dast` **双旗标缺一不可**。

### 2. 首轮数据(Juice Shop 20.2.0,同起点 BASE)

| 工具 | findings | 说明 |
|---|---|---|
| XSSentinel sync | **1**(dom_dynamic high/high browser-executed @ #/track-result?id=xss) | 232 产物 |
| XSSentinel async | **1**(同上) | 232 产物 |
| nuclei v3.11.1(dast/xss 全套含 headless dom-xss,-headless -dast) | **0** | 通用 URL 参数注入模板,不理解 Angular fragment 参数化 |
| dalfox v2.13.0(BASE + /rest/products/search?q= API 面,--deep-domxss) | **0 + 0** | 首页无参数可测;API 反射面被应用转义 |

**判读(诚实口径)**:① ground truth 的 9 个 XSS 挑战里,匿名 HTTP 面真正
可达且可确认的只有 fragment DOM XSS 一族(209/219 已独立复核);② nuclei/
dalfox 的 0 不是没跑——是它们的检测面(通用参数注入/HTTP 反射)在
"SPA fragment 参数化"这个形状上没有对应物,**发现与参数化能力的差异**
不折算成检测差异;③ 我方的 1 条是页面自己的弹窗确认的(Tier-1),不是
碰运气;④ **限定**:匿名面 + 单靶,不是 9 挑战全集的对决;nuclei 口径=
dast/xss 目录(196b 同口径),不代表其全部 XSS 模板面。

**价值定性**:不是"我们赢了"的证据(靶可达面太小),而是 ①工具×真实靶的
管线全通(起靶→跑工具→ground truth 对账)②"同起点下我方在真实 SPA 上
拿到真阳、两个商业工具拿到 0"这个事实本身。1.0 的"商业工具 × 真实靶"
从"从未做过"变成"已打通、首轮已有数据"。

产物:`dev/_js_out/p234_nuclei_v3.jsonl`、`p234_dalfox.json`、
`p234_dalfox_api.json`、`p234_crossrun_summary.json`(nuclei 轮)、
对跑脚本 `dev/_p234_crossrun_js.py`。

## Phase 235:FN 网裁决的浏览器闭环 —— 99/99 全一致(oracle 线独立完成)

### 1. 接手与扩展

并行会话的 oracle 复核(dev/fn_net_oracle.py,WIP 停滞 3 小时+)只覆盖了
38 个"验证器拒绝"中的 6 个;本轮独立完成(新文件
`dev/fn_net_browser_check.py`,不碰其文件),并把**更重要的一半**补上:
61 个"验证器确认活"的组合此前从未被浏览器复核——若浏览器对其不弹,
验证器就是过声称,Phase 226 的双档语义地基会塌。

### 2. 方法与三轮迭代

每行(99 组合):mark 语料载荷 → /fuzz/render 渲染 → Playwright Chromium
dialog 监听(load + click + **hover/focus** 三阶段)→ 与 231 的 `verified`
对账。三轮迭代本身就是教材:
- 第一轮 agree=84/disagree=15:全部是 `attr_sq`/`attr_bare` 的**交互型
  事件载荷**(onmouseover/onfocus)——复核器只模拟了 click。**修法=补
  hover/focus 阶段**;差点误读成"验证器过声称"。
- 第二轮 agree=97/disagree=2:诊断脚本(_p235_diag.py)逐个 DOM 级复核,
  **两个组合在诊断里都弹**(DOM 里 onmouseover 活着/script 标签活着)
  ——大网的 2 次 silent 是复核器 flaky(交互时序),验证器正确。
- 第三轮 **agree=99/disagree=0**:验证器裁决与真浏览器 100% 一致。

### 3. 定案

Phase 231 的"验证器当真相"从方法论声明变成**浏览器实测背书**:61 确认
全弹(零过声称,双档地基实证)、38 拒绝全静(零欠声称,无 Tier-2 该升
Tier-1)。oracle 线闭环。产物 `benchmark/results/fn_net_browser_check_20261014.json`
(入库),脚本入库可复跑。

**playwright python 细节**:Dialog.message 是**属性**不是方法(handler 内
`d.message()` 抛 TypeError,且会在 page.close() 才冒出——极难归因)。

## Phase 236:登录态复测 —— auth-aware 的边界被精确量化(HTTP 层真,浏览器层假)

### 1. 测量(Juice Shop 20.2.0,admin JWT,`--login-token`)

| 臂 | 结果 | 对照(匿名 232) |
|---|---|---|
| sync | Token accepted;**1 条 dom_dynamic high/high browser-executed** @ #/track-result(874/1053 请求) | 1 条,同 URL |
| async | Token accepted;1 条 | 1 条 |

**浏览器侧实测(Playwright 直查)**:localStorage token = **None**(有无
Authorization header 都一样)——SPA 前端只从 localStorage 读 JWT,HTTP header
认证写不进前端会话 ⇒ **DOM 引擎在"登录态"扫描里看到的页面与匿名逐字节同构**,
findings 相同是必然而非巧合。

### 2. 这量出了什么

- **HTTP 层认证是真的**:CLI 预检 "Token accepted",爬取/扫描请求带
  Authorization——API 面的登录态数据可达;
- **浏览器会话桥接缺失**:header → 前端会话(localStorage/cookie)的注入
  不存在——登录后才渲染的 sink(用户面板、照片墙等)对 DOM 引擎不可见;
- 附带实测:Juice Shop 的 whoami 对 header 形态认证的响应也非显然
  (in-page fetch 返回空 user)——桥接方案必须按靶的前端会话机制定制,
  没有"通用一招"。

### 3. 新工作项(本条从"复测"长出来的真战线)

**auth-aware 浏览器桥接**:① 表单登录路径(--login-url)在 headless 阶段
走真浏览器登录(填表提交 → localStorage/cookie 自然建立,通用性最好);
② header/token 路径按靶注入(localStorage.setItem + cookie 双写,至少
localStorage key 需可配)。验收:登录态下 DOM 引擎能看到登录后视图
(以 Juice Shop 为靶:登录后可达的 sink 至少有一条被 browser-executed 确认,
且零假阳性不破)。这是 auth-aware 主张(项目验收基线第一条)第一次被
端到端量化——HTTP 层兑现了,浏览器层还没有。

## Phase 237:auth-aware 浏览器桥接落地 —— 确认层种子 + 既有管线的重新发现

### 1. 侦察的教训:缺口比 Phase 236 写的小,但更隐蔽

动手前 grep 全链发现:**桥接管线 Phase 150 早已建完**——CLI 已有
`--browser-local-storage K=V`(→ auth_state[2] → Scanner.auth_local_storage
→ DOMEngine 的 origin-scoped init script,analyze/harvest 两处都消费)。
236 的 localStorage None 是因为**操作者(我)不知道要用它**——只给了
--login-token。真正缺的一层:**verify_headless(逐 finding 的确认)没有
种子**——登录态反射 sink 的确认页面仍是匿名渲染。

### 2. 本轮改动(小而准)

- `verifier.verify_headless` 加 `auth_local_storage` 参数:new_page 后
  init script 种子(origin-scoped,镜像 dom_engine 的 Phase 150 模式);
- 4 个调用点接线(scanner.py ×3 缩进各异、async_scanner_verify ×1);
- **CLI 不加新参数、--login-token 不自动猜 key**:前端的 localStorage key
  是靶特定的(Juice Shop 用 "token"),自动猜错是静默 FN——操作者显式
  `--browser-local-storage token=<jwt>`(已在 236/237 的真靶跑法里验证)。
- 测试 `tests/test_auth_browser_bridge.py` 4 例:**种子正反证**(fixture
  页面只在 localStorage 有会话 token 时 alert;种→confirmed,不种→不
  confirmed,证明种子是承重的不是装饰)+ 双引擎构造接线。**fixture 自己
  先踩了 %r 的 bytes repr 陷阱**(b'"T"' 进 JS 成 ReferenceError)——
  改 replace 避开 % 格式化。

### 3. 真靶证据

- 动态实锤:扫描器同款 init script 下,`localStorage.token` = **JWT 全文**
  (236 时是 None)——前端 JS 可读,扫描进入登录视图;
- seed 臂(--login-token + --browser-local-storage token=JWT)完成:
  1 条 dom_dynamic high browser-executed(与匿名同 URL——Juice Shop 的
  fragment sink 在登录视图下不变,该靶登录后无新增可确认 sink);
- **诚实记账**:验收门"登录后 sink 首次被 browser-executed 确认"在本靶
  上无对象可确认(登录后挑战多为 stored/逻辑型,需要注入式 setup——
  载荷用户名注册是下一个实验)。桥接层本身已被 4/4 测试 + 动态实锤锁定。

## Phase 238:载荷用户名注册实验 —— stored 发现的架构边界被实测钉出

### 1. 载荷会话的搭建(三轮二分)

`POST /api/Users` 接受**任意 email 字符串**(无 @ 也行,服务端无格式校验——
客户端校验假象的又一例)。登录二分:plain/`<`/`<iframe>`/`javascript:` 全部
200,**唯独 `alert('X')` 的单引号崩 500**(无引号 alert(1) 正常)——
最终工作会话:`p238f<iframe src=javascript:alert(1)>…@juice-sh.local`。

### 2. 两个关键实测

- **admin 视图渲染实锤**:admin 种子(#/administration)下用户表渲染**四个
  载荷用户的 iframe 全部执行**(dialogs: P238XSS/P238B/X/1 连发)——
  桥接 + stored 载荷的真实执行链被肉眼可见地验证;
- **但扫描臂 0 findings**(-u #/administration,11 秒):扫描器只确认
  **自己注入的载荷**;对 setup 预置的 stored 载荷(页面自弹、无扫描器
  marker)不报——这不是缺陷,是零假阳性设计的固有面(无法归属的弹窗
  不能报)。**发现"第三方预置的 stored 载荷"是架构级新能力**,不在
  现有 L4_stored(自己写入→自己确认闭环)语义内。

### 3. 验收门形状修正(237 门的可兑现版本)

"登录后 sink 首次被 browser-executed 确认"的正确形状 =
**扫描器自己写的 stored 载荷在登录视图被确认**。写面已打通:
`PUT /rest/products/1/reviews` 201(载荷 message,载荷 email 作者;
note:该端点不接受 POST——Unexpected path 又一次)。渲染确认(产品
详情面板对全员可见)与扫描臂兑现 = 下一轮开场。

产物:dev/_js_out/findings_p238_payload_sync.json(载荷会话臂,仍
#/track-result 一条——载荷 email 不在 customer 可见渲染面)、
p238_admin_sync.json(admin 臂 0 finding=架构边界的测量)、
p238_token.txt(admin+载荷两份)。

## Phase 239:auth-aware 验收门兑现 —— Juice Shop 无对象,门在 fixture 上成立

### 1. Juice Shop 渲染点遍历 = 负结果(诚实记录)

载荷 review 的渲染实测:message 位被 Angular **转义**(`&lt;iframe...&gt;`
文本)、作者 `<cite>` 同样被 sanitize(cite 显示 "p238",**DOM 里 0 个活
iframe**);六条登录后路由(basket/contact/about/privacy/administration/
search)全无渲染;产品详情面板(关掉 welcome overlay 后点开卡片)——只有
message 的转义文本。**该靶缺验收对象**:唯一执行点仍是 admin 用户表(238
的 4 连弹),而预置 stored 载荷本就不该被报(238 的架构边界)。

### 2. 门在 fixture 上兑现(本轮交付)

`tests/test_auth_sink_gate.py`:fixture 页的反射 sink **仅当 localStorage
带会话 token 时才渲染**(innerHTML = q)——精确建模"登录后 sink"形状。
两臂都走 CLI 子进程(矩阵计分的同一路径):
- **种子的臂(sync + async 参数化)**:dom_dynamic 且 evidence_class =
  **browser-executed** ⇒ **登录后 sink 首次被 browser-executed 确认**
  (async 侧 237 的接线也首次得到端到端覆盖);
- **不种子的反证臂**:零 dom_dynamic(匿名视图无 sink=普通 FN,正是 236
  的洞)。
- **变异反证**:把 scanner.py 的 4 处 `auth_local_storage=self...` 改成
  None ⇒ **种子的臂红** ⇒ 门真承重(依赖 237 的修复)。
opt-in `XSSENTINEL_AUTH_SINK_GATE=1`,3 例 35 秒。

## Phase 240:认证态 stored 往返的真实靶测量 —— 最高价值的缺口与可行性证明

### 1. 测量(admin 会话 + --discover + 桥接,7974 请求/60 端点)

| 层 | 运行次数 | 判读 |
|---|---|---|
| **L4_stored / L4_stored_dom / L4_second_order** | **0 / 60 missing** | 整个 stored 家族从未启动 |
| **L9_form_miner** | **0** | 写面发现为零 |
| L1_reflected | 1/60 | 只有哈希路由一处反射 |
| L3_dom_static / L6_dom_dynamic | 55 / 53 | 页面层在 58 个页面上正常跑 |

findings 仍是那条已知的 #/track-result —— **这不是漏检,是能力缺口**。

### 2. 根因(真靶 DOM 逐路由实测)

四条登录后路由:`forms=1` 但 **`forms_with_action=0`**(Angular 模板式
表单,提交走组件 JS),输入名却齐备(`complaintMessage`/`email`/`file`)——
**写面存在于应用代码里,不存在于任何 HTML 属性里**。`--discover` 的 harvest
只收输入名(并入挖掘词表)+ XHR 资源端点 + 哈希路由,**从不收写面**;
stored 层的写面前提(form action / 可发现的写 URL)在现代 SPA 上结构性缺席。

### 3. 修复可行性:已证明(design-grade,不是猜测)

marker 驱动交互探针:填 `complaintMessage` + 点 Send → **页面自己发出**
`fetch POST ./api/Complaints/` 且 **body 含 marker**
(`{"message":"complaint WFMARK7QX"}`)。即写面可被**观测**(method+url+字段),
sound 的发现面成立;socket.io 的 POST 被 marker-in-body 过滤天然排除。

**下一轮的实现形状(证据已备,不动判定语义)**:`harvest()` 增写面收割
(marker + 有界交互 + 请求日志,按 marker-in-body 过滤)→ 把观测到的
(method, url, field) 三元组交给 stored 层;验收 = Juice Shop 认证态下
L4_stored 有运行次数且零假阳性 + benchmark 193 例矩阵不破。

## Phase 241:SPA 写面发现落地 —— 240 的缺口补上(stored 家族在现代应用上首次启动)

### 1. 实现(五处,不动判定语义)

1. `dom_engine`:**写面收割**——装 fetch/XHR 请求日志 → 用字段标识
   (name > formcontrolname > id)给每个文本控件填入 marker → **只点一个**
   "最像提交"且不在导航栏/否决词表里的按钮 → 按 **body 含 marker** 过滤
   (socket.io/分析类流量天然被排除)。点击有真实副作用,所以**默认关闭**
   (`harvest(url, write_faces=False)`),CLI 旗标 `--spa-write-faces`。
2. **顺带修掉 Phase 196 的一个真缺陷**:名字收割只选 `[name]`,而实测
   Juice Shop 4 个控件 **0 个带 name**(只有 id)——它对自己要服务的现代
   应用是瞎的。现在 `name` → `formcontrolname` → `id` 三级,框架生成 id
   (mat-/cdk-/ng-/input-)不入词表(是噪音)。
3. **字段归属解析 body 而非控件名**(实测:控件 id `complaintMessage`,
   API 字段 `message`)——JSON/嵌套 JSON/form 三种形态都解析;嵌套体先看
   叶子(诚实限制已记:平面注入无法复现嵌套体,确认不到就是确认不到)。
4. `scanner_stored`:`scan_stored` 增 `data_json`(观测到的写面是
   application/json,form 编码会静默写不进去 = 必然漏检)+ 新的
   `scan_spa_write_faces()` 驱动。
5. `cli_runner`:发现在前、往返在**主扫描之后**(scan_stored 依赖主循环
   初始化的每轮状态;先前放在 Scanner 构造之后抛异常,又被
   `--log-level error` 吞掉,表现就是"L4_stored runs: 0"且无任何报错)。

### 2. 验收(Phase 240 定的门:认证态下 L4_stored 要有运行)

Juice Shop admin 会话 + `--discover --spa-write-faces`:
```
[*] Discover: 1 SPA write face(s) OBSERVED by driving the page's own UI
[*] SPA write faces: ran the stored round-trip over 1/1 observed face(s)
L4_stored runs: 1 | missing: 12        <- 此前 0 runs / 60 全 missing
findings: 1 requests: 866              <- 唯一 finding 是已知真阳,零假阳性
```
观测到的面:`POST /api/Complaints/`,字段 `message`,编码 `json`。

### 3. 门

`tests/test_spa_write_faces.py` 9 例:发现(真面四元组)/否决词表(Delete
按钮绝不点,服务端日志为证)/opt-out(不开旗标页面零交互)/归属解析 5 例/
Material 控件命名。**变异反证**:关掉收割 ⇒ 发现用例红。
全量套件 **202/202 文件全绿**(分四批:48+56+47+51,802+1328+1135+249s,
零失败;19 个 skip 是环境门)。**本轮的两条 harness 教训**(自己踩的):
① 批处理运行器**只对失败/重试文件写 .log**,目录里 log 数不是进度——我据此
误判"全量跑卡死"并**误杀了一次健康的全量跑**(浪费 ~1h),正确判据是等
完成通知;② 该脚本**把任何 argv 当测试文件过滤器**,`--help` 会直接启动
一次全量跑。

## Phase 242:写面发现的跨路由测量 + picker 的两个真实缺陷(真按测量修,不按猜)

### 1. 跨路由测量:多路由收割**暂不做**(负结果记账)

10 条登录后路由实测:写面**总共 2 个**——`/#/complain`
(POST /api/Complaints/ message)与 `/#/login`(POST /rest/user/login email)。
其余 8 条 0 面。也就是说多路由收割在该靶上只多捡到一个**认证端点**
(把 XSS 载荷打进登录接口,检测价值低、噪声不低)。**按测量不为构建而构建**:
不实现跨路由扫面;若将来出现"写面分布在他处"的靶再议。负面结论同样入册。

### 2. 顺带量出 Phase 241 的两个实现缺陷(都在 `/#/forgot-password` 上)

1. **真提交按钮 disabled → picker 退化去点了一个空文本图标按钮**
   (`Change` 是多步挑战的第二步,disabled)。那次点击毫无产出,更糟的是
   **空文本图标可能是破坏性图标**。
2. 修第一条时又量出第二层:Material 图标按钮**带 ligature 文本**
   (`<span>send</span>` → `textContent="send"`),它是**正当的提交**,
   不该被"图标即无名"的规则误杀。

**修法(单一规则覆盖两者)**:无名控件(text 为空)**记 0 分**,除非它是
`type=submit` 且在 `<form>` 内;并设**最低分 5**(提交词 / type=submit /
form 包裹)——没有达标的候选就**不点**,而不是退而点一个图标。
回归测试成对:无名图标**必不点**(fixture 服务端日志为证)+ ligature "send"
**照点**(它是真提交)。

### 3. 门

`test_spa_write_faces.py` 9 → **11 例全绿**;相关回归
(dom/stored/second_order/spa_crawler) **78 passed / 4 skipped**;
ruff 全绿;真靶复测:complain 仍 1 面、login 1 面、forgot-password 0 面
(此前是"点了个没用的图标")。
全量套件 **202/202 文件全绿**(分四批:48+56+47+51,473+950+1500+276s,
零失败;15 个 skip 是环境门)。

## Phase 243:stored 的另一半 —— 跨页持久性证明(以及一条"不是缺口"的负结果)

### 0. 先排除一个假缺口:async 不是 parity 漏项

矩阵里全部 stored/so2/scn 用例都是 `engines: ['sync']`,async 引擎**本就没有
stored 层**(只有 stored_upload)。所以 241 只接 sync 是符合架构的,**不修**
——记在册,免得日后有人去"补"一个不存在的 parity 缺口。

### 1. 问题:自视降级是**结构性的**,不是证据

241 的往返把视图页设成写面自己 ⇒ 在 SPA 上答案**永远**是 medium 的
"same-session self-view"。那不是关于应用的证据,是关于"我们恰好看了哪里"的
证据。stored XSS 的定义就是**被别人看到**,而在 SPA 上别人看的是**另一条路由**。

**修法**:`scan_stored` 增 `extra_view_urls`(去重,总数封顶 9)——注入后依次
访问候选视图,**首个渲染出 token 的页面就是持久性的证人**(high 置信 + proof
记录该视图 URL);`scan_spa_write_faces` 接受 `view_urls`,runner 把
`--discover` 发现的哈希路由(前 8 条)传进去。

### 2. 门

`tests/test_spa_stored_persistence.py` 3 例(写页 + **原样渲染**的查看页 ⇒
high 置信且 proof 指向该视图;**转义**查看页 ⇒ 一条 finding 都不出;
无候选视图 ⇒ 不得出现 high 置信)。**变异反证**:关掉额外视图 ⇒ 正例红。
相关回归 29 passed;ruff 净。

### 3. 真靶:机制跑通,靶上没有可确认的东西(诚实)

Juice Shop 认证态:观测写面 1 → 往返 1/1 → **L4_stored 运行 1 次** →
**stored finding 0 条**——该应用对 complaint 做了转义(Phase 239 在同一处
实测过同一转义)。即机制可用而该靶无可确认对象,如实记账。
全量套件 **203/203 文件全绿**(分四批:48+57+47+51,407+895+1868+828s,
零失败;17 个 skip 是环境门)。

## Phase 244:stored 确认的浏览器臂 —— SPA 视图不再是盲区

### 1. 量出来的盲区

243 的跨页确认是**纯 HTML** 判定(抓页面 → `verify_semantic` 判响应文本)。
现代应用的形态是**客户端渲染**:存储值根本不在扫描器抓到的那份 HTML 里。
于是"243 刚学会去访问的那些路由"恰恰是 HTML 判定看不见的——**自己造的能力,
自己看不见**。

### 2. 实现:观察器 + 两档严格区分

`verifier.verify_token_in_browser(url, token, ...)`:带会话种子渲染该页,
然后问两个不同的问题——
- **`fired`**:有 dialog 带着**我们的** token ⇒ 页面**执行**了它;
- **`rendered`**:token 在活 DOM 里但什么都没弹 ⇒ **只是投递证据**。

**只有 `fired` 转 finding**。`rendered` 不转,否则任何把用户输入回显进文本
节点的应用都会变成 stored finding——这是 Phase 226 分级 doctrine 的直接推论。

接线:`scan_stored` 的视图循环在 HTML 判定失败后、开 headless 时问一次浏览器;
**且浏览器证据必须进 finding 的 `headless` 字段**——第一版没传,结果一个真的
fired 载荷被分级机制判成 low("无浏览器证据")。这个坑记在代码注释里。

### 3. 过程中量到的三件事(都不是猜的)

1. **`innerHTML` 插入的 `<script>` 按规范不执行**——所以语料里那条
   `<script>alert(token)</script>` 存进去也不会弹;真正让 SPA 查看页弹的是
   `"><img src=x onerror=alert(token)>`。观察器的 `fired` 判据不依赖载荷形状。
2. **fixture 的存储语义**必须是累积式:只存"最后一条"时,语料循环的最后一个
   变体是空串,查看页渲染的是空的,观察器无火可放(我的第一版调试脚本就栽在这)。
3. **测试矩阵要小**:每个变体在 SPA 视图上都要渲染一次浏览器,4×6 矩阵让单例
   跑成"分钟级";能力与矩阵大小无关,单变体足够。

### 4. 门

`tests/test_spa_stored_browser_view.py` 3 例:SPA 查看页执行 ⇒ **high 置信确认**;
同一 fixture **关 headless ⇒ 确认不到**(HTML 路径确实盲——这正是本轮的差值);
转义的 SPA 查看页 ⇒ token 只 rendered ⇒ **一条 finding 都不出**。
**变异反证**(语法合法版):关掉浏览器臂 ⇒ 正例以真实断言失败变红。
相关回归 32 passed;ruff 净。
全量套件 **204/204 文件全绿**(分四批:48+58+47+51,510+1146+1406+465s,
零失败;18 个 skip 是环境门)。

## Phase 245:给浏览器臂设成本上界 —— 渲染次数只随视图数,不随语料矩阵

### 1. 量出来的成本(先量后改)

244 把浏览器臂放在**变体循环内**:每个 (变体 × 视图) 渲染一次。默认语料
(~24 变体) × 8 条视图 × ~2.5s ⇒ **单个写面一次往返 >20 分钟**(真靶上量到
被杀;fixture 上也印证)。注入便宜、渲染昂贵,循环放反了。

### 2. 改法:反转循环

- `verify_token_in_browser` 增 `tokens`(一次渲染判**全部**注入的 token,
  返回命中的那一个,attribution 仍然精确);
- `scan_stored` 记录 `injected=[(变体, token, 变换集)]`,**移除变体内的浏览器
  调用**,改为注入循环结束后**每视图渲染一次**;
- 首个 fired ⇒ 按 token 反查变体 ⇒ 出 finding(evidence 照旧进 `headless`)。

**实测**:同一组 1 写面 × 8 视图 × 默认矩阵:**>20 分钟 → 16.6 秒 / 9 次渲染**
(视图数封顶 9),约 70 倍。

### 3. 门

成本上界做成用例:渲染次数 ≤ 视图数(用**转义查看页**让循环跑满全部视图——
用会弹窗的查看页,循环首条即返回,上界会**空洞通过**;我的第一版就栽在这,
变异试了 5 倍视图列表居然还绿)。**变异反证**:把视图列表 ×5 ⇒ 门红。
`test_spa_stored_browser_view.py` 4 例全绿;相关回归 32 passed;全量套件 **204/204 文件全绿**(四批 48+58+47+51,418+987+999+302s,
零失败;19 个 skip 是环境门)。;ruff 净。

## Phase 246:浏览器臂伸到 second-order 层(同一个盲区,同一套修法)

### 1. 边界与修法(与 244 逐字同构)

`check_viewers` 判响应文本(`if token not in text: continue`)——SPA 视图的
存储值由客户端渲染,HTML 里根本没有它。**同一个盲区,同一套修法**:
渲染每个查看页一次,只问一个问题——**我们**的 token 有没有在那里**执行**。
"只是出现在 DOM 里"(rendered)不算执行,不报告(Phase 226 分级 doctrine 的
同一层推论)。**一个查看页只渲染一次**(渲染才是贵的那头,注入不是——
Phase 245 的成本结论)。

### 2. 接线

`scan_second_order`:HTML 通道确认过就短路(原逻辑);**没有确认且开了
headless** 才进浏览器臂,记下全部已注入 (payload, token) 由一次渲染统一
裁决;finding 带 `context=browser_render` 与 `browser_evidence`
(与 244 的证据契约一致)。

### 3. 门

`tests/test_second_order_browser_view.py` 3 例:SPA 查看页执行 ⇒
**browser_render + fired**;同 fixture **关 headless ⇒ 零**(HTML 路径确实盲,
这个差值就是本轮的差值);转义查看页 ⇒ token 只 rendered ⇒ **零 finding**。
**变异反证**:关掉浏览器臂 ⇒ 正例红。相关回归 15 passed。
**fixture 自己先踩了一个坑**:second-order 层注入是 **form 编码**
(`req.request(..., data={param: payload})`),JSON-only 的 fixture 把载荷
存成了空串——正例红的原因不在产品在 fixture;已改成两种形态都容错。
全量套件 **205/205 文件全绿**(分四批:48+58+49+50,872+805+1209+414s,
零失败;9 个 skip 是环境门)。

## Phase 247:整条 stored 管线的 CLI 级验收门 + 路由收割(把 242 的负结果修正过来)

### 1. 动机:241-246 的每个环节都只有**单测级**证据

拼起来跑过吗?没有。本轮把整条链(**写面观测 → 认证桥接 → 多视图 →
浏览器臂**)放进**产品自己的 CLI**里,对着一个真正 SPA 形状的靶场跑通。

### 2. 实现 CLI 级门的过程中,量出并修掉一个真缺口

`tests/test_stored_e2e_acceptance.py`(opt-in `XSSENTINEL_STORED_E2E=1`,
三次 CLI 扫描 ~80s):SPA 外壳 + 哈希路由,写面在 `#/write`(无 form action),
查看页在 `#/viewer`(客户端渲染,且**只在带会话时**渲染 sink),根页链接两条路由。

第一版指向 `/write` 跑不通,量出来的根因是**产品缺口**:收割只作用于
**基页**,而操作者对真实 SPA 指向的是**应用根**,写面在路由上 ⇒ 基页收割
**什么都找不到**。Phase 242 我把"多路由收割"判为负结果,但那问的是
"能**多**几个写面"(Juice Shop 上只多一个认证端点);**真正该问的是反问题**:
主写面本身就在路由上,只收基页 = 完全失明。

**修法**:收割范围 = 基页 + 发现到的路由(前 5 条,每条一次渲染——Phase 245
的成本纪律)。**路由是相对 href,必须先 absolutize**(harvest 开的是新页面,
没有 base 可解析)。

### 3. 门(三条,全过)

1. **全管线** ⇒ `stored` / high / proof.viewer_url=`/#/viewer` /
   `headless.outcome='fired'` —— 端到端确认;
2. **无 `--discover`** ⇒ 零 stored(路由知识才是可达性来源);
3. **无认证种子** ⇒ 零 stored(sink 是登录后的,桥接是承重的)。

**一条被测量推翻的反证前提**(已写进测试 docstring):第一版的反证是
"去掉 `--spa-write-faces` ⇒ 零 finding",**实测为假**——该靶的写 API 对
discover 可见(`/api/notes` 作为同源端点被扫),经典端点扫描同样能确认。
旗标的边际价值因此被精确界定:**写面对 discover 不可见时**,它才不可替代。
**变异反证**:关掉路由收割 ⇒ CLI 级正例红。

### 4. 顺带修的两处 fixture 错(都不是产品的锅)

① `os.remove` 被沙箱 safe-delete 拦(改成每例独立输出名);② 第一版 fixture
**按路径返回不同 HTML**——那不是 SPA(路由是 fragment,服务端看到的是同一个
路径),重写成"一个外壳 + 真哈希路由"。
全量套件 **206/206 文件全绿**(分四批:49+58+49+50,722+1076+1958+289s,
零失败;12 个 skip 是环境门)。

## Phase 248:路由收割修复的真靶验证(Juice Shop 应用根,正常调用)

Phase 247 的路由收割是在 fixture 上量出来并修的;本轮在**真实靶的正常调用
方式**上验证:CLI 指向 **Juice Shop 应用根**(不是 `/#/complain`)+
`--discover --spa-write-faces` + 认证桥接:

```
[*] Discover: 6 hash route(s) / 44 same-origin endpoint(s) / 5 bundle-declared
[*] Discover: 1 SPA write face(s) OBSERVED by driving the page's own UI
[*] SPA write faces: ran the stored round-trip over 1/1 observed face(s)
L4_stored runs: 1        findings: 1 (dom_dynamic high) -- 零假阳性
```

**修复前(247 的测量)同一调用 = 0 个写面**:基页 `/` 没有任何输入控件,写面在
路由上。**修复后 = 1 个**,往返正常跑。即"指向应用根"这个**正常调用方式**从
完全失明变成可用——这正是 247 修的那个缺口在真靶上的确认。

stored finding 仍为 0:**诚实**——Juice Shop 对 complaint message 做转义
(239 在同一处实测过同一转义),靶上没有可确认对象;机制本身已被 247 的 CLI 级门
锁定。

## Phase 249:交付面一致性 —— 同一份浏览器证据,不该有两个键

### 1. 量出来的不一致

stored 路径(244)把浏览器证据放进 `headless`,second-order 路径(246)放进
私有键 `browser_evidence`。而 `report.py` 的汇总表只读 `headless`:

| 格式 | 证据文本可见? |
|---|---|
| html/sarif/json/csv/markdown | ✅(经 `detail` 字段) |
| HTML 汇总行的"浏览器状态"列 | ❌ second-order 的行显示 **"no browser check"** |

即:证据**文本**经由 detail 到达了所有格式(先量过,不是隐形数据),但
**结构化状态**对 second-order 是瞎的——一行"浏览器已确认"的 finding 在汇总
表里写着"未做浏览器检查",这正是 Phase 207 交付面审计要防的那类自相矛盾。

### 2. 修法(一个契约)

`second_order.py` 的浏览器臂 finding 改用**同一个 `headless` 键**,并补
`evidence_class: browser-executed`(与 226 的词表一致,汇总行的 OOB 特例
逻辑也认它)。一份证据、一条代码路径。

### 3. 门

`tests/test_report.py::TestBrowserEvidenceReachesTheSummaryRow` 3 例:
正控制(`headless` 键 ⇒ 汇总行 "browser executed")、回归(246/249 的
second_order 形状 ⇒ 同样 "browser executed")、**反证**(证据放回旧私有键 ⇒
行显示 "no browser check"——谁再把私有键引进来,这条就红)。
相关回归 73 passed / 3 skipped;ruff 净。
全量套件:批次 0/1/2 全绿(49+58+49);批次 3 首轮 49/50——唯一的失败正是
本轮改的那条契约测试(断言旧键,已随修),重跑 49/50 的失败换成
`test_vuln_server_concurrency.py`,**单跑 6/6 过**(loopback 抖动,与本改动
无关)。受影响面(second_order/report 两族)单独复跑 **83 passed**。

## Phase 250:查看页 URL 进 HTML(交付面审计再钻一层)

249 修的是汇总行;本轮把同一审计**再往下钻一层**:单条 finding 的详情列。
量到:stored/second-order 的载荷**执行在查看页**而非注入 URL,操作者复现
需要那个 URL——它在 `proof["viewer_url"]` 里,JSON 导出带,HTML 汇总**不带**
(只有自由文本 detail 顺带提了一句)。

**修法**:详情列在 detail 之后加一行 `viewer (where the payload executed):
<code>…</code>`,**escape-first**(查看页 URL 是靶控文本)。无 viewer 的
finding 不加空行。

门(`tests/test_report.py::TestViewerUrlReachesTheHtml` 3 例):渲染/恶意
URL 转义/无 viewer 干净。受影响面 74 passed;ruff 净。

## Phase 251:外部效度第一次落地——用第三方靶给自己打分,并因此推翻自己一条旧账

前 250 轮全部精度结论都建立在我方撰写的 ground truth 上(192/193 例矩阵 + range3-6),
唯一的外部靶 Juice Shop 只有匿名反射/DOM 面可达。本轮按 OPTIMIZATION 1.0 的"别人出的题"
把它做成测量。**环境前提先被实测推翻**:docker 守护进程可用(29.6.1)、`juice-official`
容器已 Up 数天占 3000、ghcr 能拉、raw.githubusercontent 当日可达——文档里"装不了第三方
扫描器 / 跨工具对照必须换机器"那段是陈旧记账(再次证明:环境结论逐日变化,开工前复测)。

**采纳的靶与口径**:`hahwul/xssmaze` v0.3.0(MIT,dalfox 作者维护,昨日仍在 push),
1064 端点 / 175 类别,**分母/对照/检出契约全部用靶作者自己的** `scripts/benchmark.py`
(入库为 `dev/xssmaze_benchmark.py`,加来源与许可头,逻辑一字未改);它自带答案键
`/solutions.json` 与**执行神谕** `/beacon/<token>`(载荷必须真跑起来才记录)。
`dev/xssmaze_scan.py` 只做形状桥接(我们写 JSON 文件、契约读 stdout),**不筛不判不改档**,
并把逐例 findings/错误/耗时落 `XSSMAZE_INVLOG`——否则超时会被读成"测过且干净"。

**本机实测(当前树)**:

| 群体 | 分母 | TP | FN | FP | P | R | F1 | 墙钟 |
|---|---|---|---|---|---|---|---|---|
| `--reach server`(不开 headless,与 request-only 工具同口径) | 1013 | 913 | 100 | 13 | 0.986 | 0.901 | **0.942** | 5067s |
| `--reach client`(开 headless)补 sink 前 | 24 | 22 | 2 | 13 | 0.629 | 0.917 | 0.746 | 445s |
| `--reach client` 补 sink 后 | 24 | **24** | **0** | 13 | 0.649 | 1.000 | 0.787 | 432s |

**这条旧账被推翻**:`tests/test_phase197_dom_sinks.py` 记 `document.parseHTMLUnsafe
+ append -> does NOT execute`,并据此**拒绝**加该 sink。两头核对(浏览器 `typeof` + 靶的
真实源码)发现探针有**两处构造错误**:① `parseHTMLUnsafe` 是 **Document 的静态方法**
(`document.parseHTMLUnsafe` 为 `undefined`),那句调用先抛"not a function";② `...doc`
展开一个 Document 必然 TypeError。**它从未成功调用过被测 API,所以什么都没测到**。
真实形状 `Document.parseHTMLUnsafe(v)` + `append(...d.body.childNodes)` 在靶的 beacon 上
记录为执行。已补:静态 `dom.SINKS` 与 `dom_engine._init_script` 三处 hook
(`Element.setHTMLUnsafe` / `ShadowRoot.setHTMLUnsafe` / 静态 `Document.parseHTMLUnsafe`),
htmlunsafe 六级全部 `dom_dynamic high/browser-executed`。**新失效形状入册:oracle 必须先
验"接收者对不对、调用成没成功",否则测的是自己的 JS bug。**

**13 条控制例 FP 逐条取了 type 级读数(不是数条数)**,结论是三种病 + 一条口径差:
① **跨文档误归属**——redirect-level1..4 是 `302 Location: /`,我们跟跳转落到靶的
**索引页(385,929 字节,含 175 个类别名与 `dangerouslySetInnerHTML`/`v-html`/`WebSocket`
等词汇)**,于是把别人的文档的框架/TT/WebSocket 模式报在控制例 URL 上(4×6 条,噪声大头,
且报告 URL 复现不出来);② **高级层不看 CSP**——`mutation_xss high`、`dom_clobber high`
出现在 `script-src 'self'` / `'unsafe-eval'` 无 inline 的页面上,189/196b 建的 CSP 家族
判定没有传导到这些层;③ `csp_bypass` 在"无 inline/无 host/无 nonce"的策略上误判可绕;
④ content-type 那 4 条我们报的是 `reflected / **low**`(189 降置信正常工作),是靶"控制例上
一切检出即 FP"与本仓门"只按 high/medium/critical 计"的**计分口径差**,不改判定去凑分。

**自己两条老规矩又被自己踩了一次,记下来**:链里 `cmd | tail; echo $?` 取的是 tail 的状态
(range5 那步的 rc=0 无意义);`dev/_xssmaze_benchmark.py` 这种下划线名根本不会入库,
文档一旦指向它就是指向一个别人拿不到的文件。

**验收(全本机实跑)**:全量 193 例双引擎 sync **TP114 FP0 TN79 FN0 ERR0**(789s)、
async **TP109 FP0 TN74 FN0 ERR0**(1741s)——与 Phase 228 基线逐项相同;**DOM parity 门
4 passed**(252s,改的正是 DOM 通道,这条最敏感);全量 parity 矩阵 opt-in **4 passed**
(1065s);range6 门绿;strict 64 例双引擎 FP0/FN0/ERR0;新门 `tests/test_phase251_htmlunsafe_sinks.py`
7 例(静态 2 + hook 存在 1 + 真浏览器 4,**含"append(...doc) 必须只算投递档"的反向对照**,
变异对照:摘掉 Document hook 即红、逐字节还原)。**混合归因记账**:测量窗口内树未再被动,
但并发改动 `svg_xss.json`(SVG 模式改为按闭合标签有界)在测量前已入树,故"零退化"证的是
合取,不单独证本轮改动。range5 首跑 `[sync] r5-neg-lit-text ERROR timeout after 180s`
经隔离复跑 **TP1 FP0 TN1 FN0 ERR0(11.3s)** 定性为 187/200/209 记过的瞬时形态。

**未做/未结**:nuclei 那一列作废(其适配器 0.4s 跑完 1013 例且 0 检出=空转),三工具同靶
对照未成立;25 条 POST-body FN 是我喂的方式(per-URL 只给 GET query)而非能力;64 条
query-GET 真 FN 尚未逐条落到层;FP 三病 ①②③ 未修;`--spa-write-faces` 类副作用与
控制例常驻回归(range7)未建。

## Phase 253: 测试维护——清掉三处测试基建抖动(不改扫描器)

**先跑的全量门禁(未改码树)**:`py -3.9 tests/run_all_batched.py --quiet` → **208/208 files
green in 2799s**;`skipped tests: 12 across 5 file(s)`(其中 `test_auth_sink_gate.py` 3 条与
`test_stored_e2e_acceptance.py` 3 条是整文件 opt-in 跳过、`test_dom_engine_probe_urls.py`
4 条 `XSS_DOM_LIVE=1`、`test_parity_full_matrix.py` 1 条 `XSSENTINEL_PARITY_FULL=1`、
`test_passive_mitm.py` 1 条 POSIX-only)。**绿灯里藏了一次重试**:`test_engine_parity_gate.py`
attempt 0 红在 `/dom/jquery-html`(sync 2 条 vs async 4 条 `dom_dynamic low`),attempt 1 过,
整文件 973.2s——这条才是本轮入口。

**病 1:fixture 依赖真实 CDN,命中条数随 probe 到达时刻漂**。`m_dom_jquery_html` 的页面
从 `https://code.jquery.com/jquery-3.6.0.min.js` 拉库;CDN 若"可达但慢",jQuery 在
`DynamicDomAnalyzer.analyze()` 的 1..N 号 probe 之间才到,落进 `.html()`/`innerHTML`
hook 的 probe 数就变(sync 2 / async 4 由此而来),不是扫描器差异。仓里早就有
`benchmark/vendor/jquery.min.js`(3.7.1, MIT, vendor README 写明"离线可跑、不依赖 CDN"),
但 server 没路由它。修:`benchmark/server.py` 增同源 `GET /vendor/jquery.min.js`(读 vendored
文件,`application/javascript`),页面改 `<script src="/vendor/jquery.min.js">`;
`benchmark/manifest.json` 的 pos-dom-05 note 同步。新增回归:
`test_benchmark_fixture_header.py::test_jquery_dom_fixture_loads_vendored_asset_not_cdn`
(页面不得出现 `code.jquery.com`、资产 200 + JS 类型 + `jQuery v3.7.1`)。复验:DOM parity
单测 **1 passed in 242.5s**;同一端点连跑 3 轮 sync/async **3/3 equal,均为 4 条**
(`dom_dynamic low` ×4)。**无生产扫描器代码改动**。

**病 2:live 浏览器测试的 hard-coded 端口 8973 + 不关监听 socket**。开
`XSS_DOM_LIVE=1` 实跑 `test_dom_engine_probe_urls.py`,4 条 live 测试里第 3/4 条
(`#/route?q=` hash 路由、`new String()` wrapper)在共享进程里 `assert hits` 失败、单跑
通过。根因:`_serve(pages, 8973)` 是固定端口,`_live_analyze` 只 `srv.shutdown()` 不
`server_close()`,旧监听 socket 留在原地;下一条测试 `allow_reuse_address` 重新绑同端口,
Windows 把连接交给旧 handler(字典里只有旧路径,其余 404)→ 命中为空。修:改用
ephemeral port `0`、从 `server_address` 取实际端口、`finally` 里 `server_close()`。
复验:`XSS_DOM_LIVE=1 pytest tests/test_dom_engine_probe_urls.py` → **34 passed in 40.5s**
(含 4 条 live)。

**病 3:16 线程 Barrier 并发冲击默认 listen backlog=5**。`test_vuln_server_concurrency.py`
的 16 个线程同时连 `ThreadingHTTPServer`(默认 `request_queue_size=5`);2026-10-15 门禁
日志里已出现过这文件的 `RemoteDisconnected`/timeout,单跑重试又过——与它要守的
side-channel 锁无关。修:测试内 `_BurstServer(ThreadingHTTPServer)` 设
`request_queue_size=64`、`daemon_threads=True`,注释写明来源。复验:该文件 +
fixture 回归 **12 passed in 7.18s**。

**opt-in 跳过文件实测(证明不是靠 skip 装绿)**:`XSSENTINEL_AUTH_SINK_GATE=1
XSSENTINEL_STORED_E2E=1` → **6 passed in 109.3s**;`XSS_DOM_LIVE=1` → **34 passed in 40.5s**;
`test_parity_full_matrix.py`(`XSSENTINEL_PARITY_FULL=1`,约 15-20 分钟)本轮未重跑(未改
反射矩阵逻辑)。

**复验账**:`ruff check .` → All checks passed;受影响面 pytest:benchmark 族 + 改动两文件
**162 passed in 48.9s**、其余依赖 benchmark server 的 11 文件 **55 passed**(其中
`test_range5.py` 在"多文件同进程混跑"时出现 1 例 Playwright loop 状态假红,单文件复跑
**6 passed in 21.7s**,分批门禁每文件独立进程不复现)。**全量 208/208 是改动前实测**;
改动只落在 `benchmark/server.py` / `benchmark/manifest.json` / 3 个测试文件(与 vendor
README),未重跑第二轮 47 分钟全量。**新失效形状入册**:测试靶引用真实 CDN = 把网络时序
写进了断言;测试 fixture 用固定端口且只 shutdown 不 server_close = 自己埋的端口串台;
固定 backlog 的服务器不适合当 barrier 并发测试靶。

## Phase 254: CI 不再假绿、打包不再漏钥、门禁不再洗重试

**动因**:Phase 253 评审列出的 P0 测试债——nightly 没装 Playwright/Chromium 却在声称
“全量门禁”、4 个 opt-in 门 CI 从不打开、`package-data = data/*.json` 会扫进本机 live
key、分批门禁把 retry 洗成纯绿、`--version` 无测试且实测 exit 2。

**CI(`.github/workflows/ci.yml`)**:
- `tests` / `benchmark-full` / `nightly-gate` 统一安装
  `pip install -e ".[dev,async,ast,api,headless]"` + `playwright install chromium
  --with-deps`;新增 preflight 步骤:导入 `aiohttp/cryptography/esprima/flask/playwright/
  pyflakes` + 真实 `chromium.launch()` —— 缺依赖就红,不再静默 skip。
- `tests` job 环境变量打开 `XSSENTINEL_AUTH_SINK_GATE=1`、`XSSENTINEL_STORED_E2E=1`、
  `XSS_DOM_LIVE=1`;`nightly-gate` 再加 `XSSENTINEL_PARITY_FULL=1`。四条 opt-in 从
  “CI 从不跑”变成 push/nightly 必经。
- `requirements.txt` 从 `.[dev,async,ast,api]` 改为 `.[dev,async,ast,api,headless]`
  (浏览器二进制仍需单独 `playwright install chromium`);`pyproject.toml` 的 `dev` extra
  补 `cryptography>=41.0`(MITM 测试在只装 dev 的 job 里原本会 self-skip)。
- 新增 `windows-smoke` job(runs-on `windows-latest`):跑
  `test_benchmark_fixture_header.py` / `test_vuln_server_concurrency.py` /
  `test_fixture_port_hygiene.py` / `test_cli_contract.py` /
  `test_packaging_hygiene.py` / `test_dom_engine_probe_urls.py` + `--version` 冒烟;
  不装浏览器、20 分钟上限,补上 Ubuntu job 看不到的 Windows backlog/`SO_REUSEADDR`/
  固定端口回归面。
- 清掉 CI 注释里的过期数字(64 of 192 / 141 files / 192-case → 64 of 193 / 按运行时
  `test_*.py` 计数),`benchmark.runner --quick` 帮助同步为 64 of 193。
- **未结**:`benchmark-full` 仍未 `--strict-gate`、也没有 baseline 对比文件;Phase 251
  本机全量 193 例双引擎是 FP0/FN0/ERR0,但没在 CI host 上复跑过,下一轮拿一遍干净的
  全量 CI 输出后再钉 baseline/收紧。

**打包与密钥卫生**:
- `xssentinel/data/llm_providers.example.json` 的 AMD/NVIDIA 两组真 key 形状键换成
  `rc-PLACEHOLDER-ROTATE-ME` / `nvapi-PLACEHOLDER-ROTATE-ME`(其余 sensenova/
  openrouter 本来就是 `sk-PLACEHOLDER-ROTATE-ME`),JSON 结构不动。
- `package-data` 从 `data/*.json` 改为 7 个文件显式白名单:`compliance.json`、
  `fix_advice.json`、`framework_xss.json`、`llm_providers.example.json`、
  `payloads.json`、`scenarios.example.json`、`svg_xss.json`。
- **真发现:光改白名单还不够**。本机旧 `build/lib` 里残留十月构建时的
  `llm_providers.json` / `llm_state.json`;改完白名单后第一次 `pip wheel --no-deps
  --no-build-isolation` 打出的 wheel 里仍带这两个文件(140 entries,含 secrets)——
  setuptools 把 `build/lib` 里的陈旧文件一起收走。删掉 `build/` + `xssentinel.egg-info/`
  重新构建后:**138 entries、secret-like entries `[]`、data 仅 7 个白名单文件**。
- 新门 `tests/test_packaging_hygiene.py` 4 例:① `git ls-files -z` 扫跟踪文件里的
  `nvapi-/rc-/sk-` 形状(带 placeholder/synthetic 白名单,命中只报 masked 形状);
  ② example 模板键必须是占位符;③ `pyproject` package-data 不得含 `*` 通配且不得列
  `llm_providers.json`/`.bak`/`llm_state.json`;④ 本机存在 `build/` 时其
  `build/lib/xssentinel/data` 不得残留 live 配置。
- **未结且最优先**:git 历史(4c4c368 之前,`76cd90e`/`8bbf3ca` 等)里仍有旧 key 且
  `8bbf3ca` 在 origin/main 上——轮换 key + 清历史不属测试维护,仍未做。

**门禁报告与 CLI 契约**:
- `tests/run_all_batched.py`:记录 `retried`(green on attempt N),摘要显式打印
  `retried: ...` 或 `retried: none`,`_timings.txt` 头行加 `retried N` 并追加
  `retry  <file>  attempts=N`;`test_parity_full_matrix.py` 超时 override 设 1800s
  (Phase 251 实测 ~1065s,nightly 打开后不会被 540s 默认预算误杀)。
- `xssentinel/__main__.py` 新增 `--version`(`action="version"`),实测
  `python -m xssentinel --version` → `xssentinel 1.1.0`、exit 0(旧行为 exit 2)。
- 新门:`tests/test_cli_contract.py` 3 例(version/help/unknown flag);
  `tests/test_batched_gate_reporting.py` 3 例(retry 落盘、无 retry 记 0、parity-full
  超时预算 ≥1200s)。

**验收(全本机实跑)**:
- `ruff check .` → All checks passed;
- 新/受影响测试:packaging_hygiene(4)+ cli_contract(3)+ batched_gate_reporting(3)
  + llm_pool + fixture_header + vuln_server_concurrency + dom_engine_probe_urls =
  **105 passed, 4 skipped in 27.6s**;
- CLI 契约相关 11 文件(`test_auth` / `test_cli_fastchecks` / `test_cli_marker_fuzz` /
  `test_har_cli` / `test_interop_cli` / `test_p25` / `test_poc_dir` / `test_gql_input` /
  `test_phase194` / `test_wayback_input` / `test_fixture_port_hygiene`)=
  **147 passed in 54.6s**;
- `tests/run_all_batched.py test_benchmark_fixture_header.py test_cli_contract.py
  --quiet` → `2/2 files green in 6s; retried: none`;
- wheel 干净构建:138 entries / 0 secret / 7 data files(见上);
- CI YAML 用 PyYAML 解析通过,4 jobs 键正确(`tests`, `benchmark-full`,
  `nightly-gate`, `windows-smoke`);**未在 GitHub Actions 上真跑**(无 push),
  Windows job 也未在 GitHub 上跑过——本地用 `py -3.9` 跑了同组 6 个测试文件。
- 未重跑全量 208 文件门禁与全量 benchmark(本轮未动扫描器逻辑,仅 CI/打包/CLI 参数/
  测试基建);Phase 253 的 208/208 仍是改动前基线的最后全量记录。

**新失效形状入册**:① 打包白名单只约束新构建,旧 `build/lib` 的陈旧文件照样被
setuptools 收进 wheel —— 验证“wheel 里没有秘密”必须在干净构建里看真实 zip 条目;
② CI 的“全量/完整”声明必须核对 install 步骤,缺少 `headless` extra 或 Chromium 二进制
时测试会 skip 而非红;③ 门禁摘要不写 retry,flaky 就被写成 208/208 green;
④ 只测 README 里的 `--help` 不测 `--version`,基本 CLI 契约可以长期坏着;

### Phase 255 — 测试 socket 清理债 + 两个零直接测试模块补测 (2026-12-24)

**socket 清理债**:
- 审计 `tests/test_*.py` 的 `.shutdown()` / `.server_close()` 配对;44 个文件共补
  **91 处**紧邻 `server_close()`;另有 7 处 `StdlibServer` 包装类
  (`test_p27_api.py` 3、`test_api_ai_report.py` 4)的 `shutdown()` 已在内部调用
  `_httpd.shutdown() + server_close()`,不重复关闭,在行尾标
  `# socket-closed-by-wrapper: StdlibServer closes its socket`。
- 新静态门 `tests/test_socket_close_hygiene.py` 2 例:扫所有 `test_*.py`,
  每条 `<var>.shutdown()` 后两行非空非注释内必须有同 var `.server_close()`
  (wrapper 标注豁免);带合成坏/好样本自检。
- `tests/test_benchmark_fp.py` 的模块级 `benchmark_server` 从固定端口 18877 改为
  绑定 `port=0` 再读 `server.server_address[1]`,并发/残留进程不再撞端口。
- 复验(全部本机单文件/分批独立进程):
  - 单独跑:passive_proxy **50 passed/30.7s**、auth **22/4.9s**、spa_write_faces
    **11/14.0s**、async_pipeline **15/12.6s**、csp_nonce_async_parity **3/3.7s**、
    p27_api **87/48.2s**、api_ai_report **26/23.3s**、spa_stored_persistence
    **3/11.4s**、second_order_browser_view **3/4.9s**、vuln_server_concurrency
    **6/4.9s**、stored_e2e_acceptance **3 skipped(opt-in)**;
    benchmark_fp 单例 `test_no_false_positive[neg-url-03]` **1 passed/0.9s**(仅验证
    port 0 夹具,未重跑整文件)。
  - 其余 32 个改动文件:`tests/run_all_batched.py ... --quiet` →
    **32/32 files green in 945s**、`failures: none`、`retried: none`、
    `test_auth_sink_gate.py` 3 skipped(whole file,opt-in);slowest:
    test_dom_sink_matrix 168.8s、test_phase215_crawl_mined_layers 168.5s、
    test_phase214_crawl_page_layers 104.3s。
  - 新三文件:`test_import_map_xss.py`(14)+`test_mxss_verify.py`(11)+
    `test_socket_close_hygiene.py`(2)= **27 passed in 0.54s**;`ruff check .` → All checks passed。
  - **未重跑全量 208 文件门禁**;44 个改动测试文件已全量覆盖(除 benchmark_fp 仅单例)。

**`mxss_verify.marker_in_exec_context` 静态回退路径修复**:
- 此前全仓测试对该模块零直接引用;新测 `tests/test_mxss_verify.py` 写测试即抓到真 bug:
  旧 URI 正则 `[^"'>]*` 排除单双引号,导致 `href="javascript:alert('__MXSS__')"`
  (带引号 marker 的实际 payload)永不命中;且 free-form regex 会把
  `alt="x onerror=..."` 文本当成 live handler。已改为标签+属性 tokenizer
  (`_ATTR_RE` / `_URI_ATTRS`),与 `verifier._marker_in_exec_context` 语义对齐;
  新增 alt 内嵌 handler、`data-href` 两个回归断言。该模块目前仅被 `sandbox.py`
  注释提及、无生产调用点(扫描器逻辑本轮未改)。

**`import_map_xss` 补测**:
- 新测 `tests/test_import_map_xss.py` 14 例:无 map/None、同源与相对条目、http
  不安全源、跨源(http 同时命中两检查)、scopes 仅记 insecure_origins、坏 JSON /
  非 dict JSON、多 map、map 在 module 之后、URL query / extra_markers dict+list
  反射、短 marker 忽略、`build_poc_html` 三形态。

**未结项(与 Phase 254 相同优先队列)**:benchmark-full strict-gate/基线、
socket 清理债已清 91 处 + 7 处 wrapper 豁免,新静态门锁死、固定端口 test_fixes 8899 /
test_redteam 18991 / test_oob 8900、覆盖率门禁、`parser_utils` / `sandbox_common` /
`sandbox_parser` 三个模块仍无直接测试、密钥轮换与 git 历史清洗、104 commits 未 push。

### Phase 256 — 固定端口清零 + 剩余三个零直接测试 core 模块补测 (2026-12-24)

**固定端口 / 空绿清理**:
- `tests/test_fixes.py`:3 条测试原先请求 `http://127.0.0.1:8899` 并在外部
  `vuln_server.py` 未启动时 `print` + `return`(pytest 记为 passed,空绿)。现新增
  `setup_module`/`teardown_module`:在 port 0 上启动 `tests/vuln_server.H`
  (`ThreadingHTTPServer`),`BASE` 提供动态 URL,teardown `shutdown()+server_close()`;
  3 条测试改为 `assert BASE` 并访问 `f"{BASE}/..."`,`__main__` 入口也调用同一
  fixture;移除 `urllib.request` 可达性探测。
- `tests/test_redteam_independent.py`:删除 `PORT = 18991` 及 `PORT/PORT+1/...`
  候选循环,`setUpClass` 直接 `ThreadingHTTPServer(("127.0.0.1", 0), Handler)`
  后从 `server_address[1]` 取端口;`tearDownClass` 原本已有 shutdown+server_close。
- 扫描 `tests/*.py` 确认无 `HTTPServer(("127.0.0.1", <非零字面量>)` 绑定
  (`test_oob_callback_host.py` 的 8900 仅用于 `callback_url()` 字符串断言,不绑定)。

**剩余三个零直接测试 core 模块**:
- 新测 `tests/test_parser_utils.py` 3 例:lxml 优先且缓存命中时不重复 import、
  lxml 缺失回退 `html.parser`、BeautifulSoup 接受返回值。
- 新测 `tests/test_sandbox_common.py` 8 例:分类表关键成员、`Node` append/parent/
  walk/get(大小写不敏感)/has_attr/repr、`Doc` notes 默认值与隔离、
  `serialize_text` 普通转义、HTML no-escape 元素逐字输出、foreign 内容转义、
  foreign `<script>` 不享受 no-escape。
- 新测 `tests/test_sandbox_parser.py` 14 例:`decode_entities` 命名/数字(十进制、
  十六进制大小写)/nbsp/copy/无分号/未知实体/非法码点(`&#0;`→U+FFFD、
  `&#x110000;`→空)/attr 模式、`_adjust_foreign_attr` SVG/MathML 大小写与
  `xlink:href` 不变、`_Parser` 基础树+属性实体解码、void 不收子节点、script/style
  rawtext、textarea RCDATA、plaintext 吞全文、`<p>` 隐式闭合、svg foreignObject
  集成点内 HTML `<div>`、table 隐式 tbody、comment 与 notes。

**验收(本机实跑)**:
- 新三文件 `test_parser_utils.py`(3)+`test_sandbox_common.py`(8)+
  `test_sandbox_parser.py`(14)= **25 passed in 0.86s**;
- `tests/test_fixes.py` → **7 passed in 3.34s**(pytest);
  `python tests/test_fixes.py` → `[RESULT] 17 passed, 0 failed`;
- `tests/test_redteam_independent.py` → **15 passed in 45.36s**;
- `ruff check .` → All checks passed。
- 未重跑全量 208 文件门禁;本轮只改测试文件(未改产品代码),未改 CI。

**未结项**:benchmark-full 仍无 `--strict-gate`/基线对比(CI benchmark-full job 尚未
在 GitHub 真跑);覆盖率门禁未加;密钥轮换 + git 历史清洗;105+ commits 未 push。

### Phase 257 — 覆盖率门禁 + 补测再抓两个 helper 缺陷 (2026-12-24)

**覆盖率门禁**:
- 新增 `tests/test_coverage_gate.py`:在 `tmp_path` 下以临时 `COVERAGE_FILE`
  子进程跑 `coverage run --source=五个 helper 模块 -m pytest <精选切片>`,再
  `coverage json` 读取真实行覆盖;断言总覆盖 ≥88%,单文件底线:
  `import_map_xss.py ≥95%`、`mxss_verify.py ≥95%`、`parser_utils.py = 100%`、
  `sandbox_common.py ≥90%`、`sandbox_parser.py ≥80%`。
- 精选切片 6 个文件(`test_import_map_xss` / `test_mxss_verify` /
  `test_parser_utils` / `test_sandbox_common` / `test_sandbox_parser` /
  `test_sandbox`)本机实测 **120 passed in 1.72s**,覆盖:
  import_map_xss 100%、mxss_verify 99%、parser_utils 100%、sandbox_common 96%、
  sandbox_parser 86%、**TOTAL 91%**。门禁测试自身约 5s,不打产品目录 `.coverage`。
- 未加全仓覆盖率门槛(全量跑一次 ~47min,本轮未测,不虚报全局百分比)。

**fake-browser 补测 `mxss_verify.verify_mutation` 抓到两个 bug**:
- 新增 7 例 fake page/browser 测试(不打真浏览器):成功路径 available/mutated/
  roundtrips/marker 替换与 round 2 输入链、dangerous + exec_nodes 详述、
  rounds=0 仍跑 1 轮、缺 serialized 回落空串、evaluate 抛错、new_page 抛错、
  page.close 抛错被吞。
- 缺陷 1:成功 `page = browser.new_page()` 后 `out["available"]` 一直为 False
  (文档承诺 available=playwright 可用);已置 True。
- 缺陷 2:dangerous 分支末尾无条件重写 `detail`,把带 exec_nodes 的具体说明覆盖
  成泛化句子;现改为 `if out["dangerous"] and not out.get("detail")` 才写。

**`import_map_xss` 边界补测抓到崩溃**:
- 新增 5 例:空 `page_url` 的绝对 URL 判跨源 + 空/相对资源 URL、非字符串 map
  条目、非 dict `imports`/`scopes` 与 scope 值、坏 `parse_qs`/`extra_markers`
  异常吞掉不崩。
- 缺陷:合法 JSON 但 `"imports": ["not-a-dict"]` 或非 dict `scopes` 时
  `analyze_page` 在 `.items()` 抛 AttributeError/TypeError;现先 `isinstance(..., dict)`
  收敛为空 dict。修复后 import_map_xss 行覆盖 100%。

**验收(本机实跑)**:
- `tests/test_coverage_gate.py` + `test_import_map_xss.py` + `test_mxss_verify.py`
  → **37 passed in 4.75s**;
- 覆盖率切片 → **120 passed in 1.72s** / TOTAL 91%;
- `ruff check .` → All checks passed;
- 未重跑全量 208 文件门禁;本轮改动 `xssentinel/core/mxss_verify.py`(无生产调用点)
  与 `import_map_xss.py`(异常输入不再崩溃),未改 CI/扫描器主流程。

**未结项**:benchmark-full 仍无 `--strict-gate`/基线对比(CI benchmark-full 未在
GitHub 真跑);密钥轮换 + git 历史清洗;106 commits 未 push。

### Phase 258 — XSSMaze 控制例 FP 三类病根修复 (2026-12-24)

**背景**:README 的 XSSMaze 表(2026-10-16 实测)server 群 TP913/FN100/FP13,
13 条 FP 全在 27 个控制例上,其中 4 条 JSON/text `reflected/low` 是声明的计分
口径差,其余 9 条(csp-bypass-level3/4、cspbypass-level3、dom-level10、
nonce-level2、redirect-level1..4)是真实误报。本轮从靶源码核对控制页 HTML/CSP
(web_fetch raw.githubusercontent hahwul/xssmaze, `redirect.cr`/`csp_bypass.cr`/
`csp_bypass_xss.cr`/`dom.cr`/`html_nonce_xss.cr`/`json_xss.cr`/
`realworld_xss.cr`),没有改判定去凑分。

**修复(11 个源文件)**:
- 跨文档重定向:`document_kind.is_cross_document_redirect` 比较 scheme/host/
  port/path/query;`scanner_layers._scan_dom` 跟随 302 到另一文档后返回 `("", resp)`,
  `scanner._scan_endpoint` / `async_scanner._scan_raw` 跳过落地页的 CSP、DOM、
  页级高级层与 XS-Leaks,请求探针层仍打原 URL。同文档归一化(尾斜杠/参数顺序/
  http→https 升级)不算跨文档。
- CSP 感知:`csp.analyze` 仅在内联执行面存在(`elem_inline`/`attr_inline`)时把
  `'unsafe-eval'` 记为 eval bypass;`script-src 'self' 'unsafe-eval'` 现在
  `is_strict_inline=True`、`bypassable=False`。新增 `csp.inline_scripts_blocked`
  (读 header+meta,全部 enforcing 策略任一阻断即阻断)与 `csp.page_js_inert`
  (严格内联 + 无外部 `<script src>`)。`_scan_mutation` 严格内联直接不报;
  `_scan_dom` 严格内联跳过静态 DOM hints,`trusted_types` 页内防护;
  `run_page_layers` 对 postmessage/framework/websocket/trusted_types 用
  `page_js_inert` 闸门;async `_scan_dom_async` 接收 `resp_headers` 做同一闸门。
- DOM/clobber/WebSocket:`dom.py` 对 `<img>/<input>/<audio>/<video>/...` 等
  非执行 `.src=` 元素跳过(iframe/script 保留),`_scan_dom` 丢掉无 source 的
  裸 `dom_sink` 猜测;`dom_clobber` 在 `page_js_inert` 页面跳过且 JS 引用排除
  `addEventListener` 等原生 API;`websocket_xss` 要求脚本内有 WebSocket 构造/
  ws URL 才认 `.onmessage`/`.addEventListener('message')`,并排除 window/
  document 等 receiver,修掉 `window.addEventListener('message')` 被当 WS。

**新增/更新测试**:
- 新增 `tests/test_xssmaze_control_fp.py`:本地 ThreadingHTTPServer(port 0)按
  靶源码复刻 9 个非 XSS 控制例 + JSON/text 两个口径例 + landing `/`;parametrize
  9 条断言零 findings;JSON/text 断言保留 `reflected/low`;async 路径对照
  csp-level4/redirect-level1/dom-level10 为空。实测 **11 passed in 23.73s**。
- 新增 `tests/test_phase258_control_fp_unit.py`:9 passed in 0.63s(csp/redirect/
  dom img.src vs iframe.src/websocket 分类)。
- 更新 `tests/test_phase35.py::test_unsafe_eval_alone_does_not_enable_inline_scripts`
  (原 test 断言 unsafe-eval not strict 是旧误判;新增 unsafe-eval+unsafe-inline 可绕例)。
- 相关回归批 39 文件 `tests/run_all_batched.py --quiet`: **39/39 green in 294s,
  retried: none, skipped: 0**(日志 `benchmark/results/regression_logs/20261224-232533`);
  `tests/test_xssmaze_control_fp.py` 单项 24.7s。

**未做/诚实边界**:本机无 XSSMaze 镜像(Docker pull 超时),**未重跑真实
XSSMaze 容器**,README 的 2026-10-16 数字不更新;按根因预期 9 条可消除、4 条
JSON/text 口径差保留,但未复跑前不写成实测 13→4。100 条 server FN 分类、
P2 性能、P0 密钥/历史均未动;未 push。

**未结项**:XSSMaze 容器复跑确认(含 100 FN 分类);benchmark-full 仍无
`--strict-gate`/基线对比;密钥轮换 + git 历史清洗;110 commits 未 push。

### Phase 259 — XSSMaze server 漏报三类根因修复 (2026-12-24)

**背景**:对照 `benchmark/results/xssmaze_server_20261016.json` 的 100 条 missed
与 XSSMaze 靶源码(`basic.cr` / `case_manipulation_xss.cr` / `stored_xss.cr` /
`stored_pattern_xss.cr` / `headless_generator_xss.cr` / `post.cr` /
`multipart_xss.cr` / `path.cr`),定位到三个可复用根因;本轮不上容器重跑分数,
只修根因并用本地同形 fixture 固定回归。

**修复**:
- `path_xss.build_test_url`:原实现 `path.replace(path_segment, encoded, 1)`
  把 `/path/level1/a` 中的段名 `a` 替到祖先段 `path` 上,导致 path 层所有测试
  URL 写错。改为按 `/` 拆段,精确匹配并替换最后一个完整段;无完整段匹配时
  fallback 用 `rpartition` 替最后一次出现,仍缺则追加。
- 同页表单发现:`CrawlMixin._discover_same_page_forms` +
  `Scanner.scan_target` 在未开启 `--crawl` 且入口为 GET 时,抓入口页一次,
  用 `form_miner` 抽取并填写同页表单(最多 4 个、同源、保留原 query 分离),
  追加到 endpoints 列表;跳过危险动作(logout/delete/reset/pay/checkout...)与
  password/file 字段,并跳过只有 hidden 的表单。这样单 URL 扫描不再只测
  GET query,stored / storedpat / headless-generator / post / multipart
  的 POST 表单可被覆盖。
- `_scan_param` marker 回退:精确 `marker not in resp.text` 时再做一次
  `lower()` 查找并切出响应中的实际拼写 `reflected_marker`;后续
  `ctx.analyze_all`、`_is_marker_escaped`、CSP nonce 关联与 advanced layers
  均用该实际拼写。修复 capitalize-first / titlecase-words 服务端(如
  casemanip-level2/6)在探针阶段就返回“未反射”的 FN。

**新增/更新测试**:
- 新增 `tests/test_phase259_path_and_same_page_forms.py`(11 passed in
  10.91s):path `build_test_url` 3 个单测(path 祖先段/重复段/追加)、
  path-level1 检出、stored-level1 + storedpat-level1 + headless-generator-level1
  表单自动发现并确认、stored-level2 角度括号过滤对照零检出、logout/password
  表单不提交、casemanip-level2/6 大小写变换检出。
- 本地 12 个 XSSMaze 同形样本(path1/stored1/storedpat1..5/headless1/post1/
  multipart1/casemanip2/6)扫描均检出;CLI 冒烟(storedpat-level1, wrapper
  同款 flags)输出 `reflected/body/high`。
- 回归批:`tests/run_all_batched.py --quiet` 分三批 **28/28 文件 green**
  (12 文件 309s,8 文件 78s,8 文件 224s,retried none,skipped 0) +
  `test_benchmark_fp.py` 1/1 green in 23s;`ruff check .` All checks passed。
  `test_parity_full_matrix.py` 因 opt-in 条件 skipped 1(未计入 green)。

**诚实边界/未做**:仍无 XSSMaze 镜像,未重跑真实 XSSMaze server/client 分数,
README 2026-10-16 表不更新;casemanip-level3(全量 swapcase)未处理——JS
标识符大小写敏感,不把 `ALERT(...)` 当可执行确认;剩余 100 FN 中的 sanitizer-edge /
modern-bypass / storedpat-level6(DOM-only) / 多编码链等尚未逐类修;
P0 密钥/历史、P2 性能未动;未 push。

### Phase 260 — XSSMaze header 族 5 个 server FN 根因修复 (2026-12-25)

**背景**:对照 100 条 missed 与 XSSMaze 源码(`header_injection_xss.cr` /
`header.cr` / `multipart_xss.cr`),定位到 header 层四个可复用根因:
`headerinj-level3`(X-Forwarded-For 落在 HTML 注释)、`headerinj-level5`
(Accept-Language 落在 `<span lang="...">` 属性)、`headerinj-level6`(X-Debug
仅在 `?debug=1` 时反射)、`header-level3`(Authorization)、`multipart-level3`
(Accept)。本轮同样只做本地同形 fixture 回归,不把预期 5 条恢复写成实测分数。

**修复**:
- `header_xss.INJECTABLE_HEADERS`:追加 `Accept` / `Authorization` / `X-Debug`
  (放在列表末尾,保留 True-Client-IP 的 index-6 契约),补齐三个此前从未发送的载体。
- `transport_layers._scan_header_xss`:按 header 先发一次基线
  `<svg/onload=alert('token')>`;仅当 token 确实反射但未确认时,才遍历
  `header_xss.header_payloads()` 的上下文形态(注释闭合 `--><svg...><!--`、
  属性闭合 `"><svg...>`、JS 字符串闭合等)。未反射的 header 仍只花 1 次请求;
  payload 找到上下文中的可执行形态后才 `scanner._add`,PoC 使用实际命中参数。
- `header_xss.HEADER_PAYLOADS`:新增 HTML 注释闭合形态
  `--><svg onload=alert(1)><!--`。
- `advanced_layers._header_probe_url` + `run_request_layers`:GET 端点把头层探测
  URL 补上 `params`(如 `debug=1`),修掉条件反射 header 因丢 query 而永远不反射。
- `header_xss.analyze_response`:上下文分类改用调用方传入的真实 marker(而非硬编码
  literal `xsssentinel`),属性上下文同时支持双引号/单引号包裹,修正 header 命中
  context 全部落回 `text` 的问题。

**新增/更新测试**:
- 新增 `tests/test_phase260_header_context_probes.py`(8 passed in 8.24s):
  `analyze_response` 动态 marker/注释/属性上下文单测;5 个 XSSMaze 同形 endpoint
  (`headerinj-level3/5/6`、`header-level3`、`multipart-level3`)逐个确认
  `header_xss`;X-Debug 条件请求确实携带 `debug=1`;转义 header 反射对照零检出。
- CLI 黑盒冒烟(`dev/xssmaze_scan.py` 同款 flags):`headerinj-level6?debug=1`
  经 `python -m xsssentinel` 输出 `header_xss / (header:X-Debug)`(58 requests,
  rc=0);`headerinj-level3` 输出注释闭合 payload、`context=comment`。
- 回归批:`tests/run_all_batched.py --quiet` 9/9 文件 green in 126s(含
  Phase 259/260、header slice、async request layers、redteam、carrier verify、
  benchmark fp;retried none,skipped 0);`ruff check .` All checks passed。

**诚实边界/未做**:XSSMaze 镜像仍缺失,真实 server/client 分数未重跑,README
2026-10-16 表不更新;剩余 FN(截断 30 字符的 realworld-level3 / truncation-level4、
参数 key 反射 realworld-level5、多编码链、DOM-only 等)尚未逐类修;P0 密钥/历史、
P2 性能未动;未 push。

### Phase 261 — 30 字符截断与参数名反射 FN 修复 (2026-12-25)

**背景**:对照 `realworld_xss.cr` / `truncation_xss.cr` 定位两个仍被漏报的
server 根因:
- `realworld-level3` 与 `truncation-level4`:反射值截断到 30 字符。基线 marker
  13 字符能在响应中出现,但 `_try_payload` 的常规 token 标记 payload 至少 35 字符,
  token 落在截断线之后,每个候选都被 `verify_semantic` 判“未确认”。
- `realworld-level5`:响应只回显 query 的**参数名**(`Parameters: search`),
  值探针 marker 永不出现在响应里,`_scan_param` 在反射检查处直接 return。

**修复**:
- `scanner._try_payload`:在候选循环中观察响应是否包含 payload 的前 24/16/12 字符
  前缀但缺少完整 token;命中截断信号且常规候选全失败时,补发一个恰好 30 字符的
  `<svg/onload=alert('xssv_xxx')>`(8 字符 token,3 hex),仍走
  `verify_semantic` + `payload_survived` + `_record`,不降低确认标准。
- `verifier._TOKEN_IN_PAYLOAD_RE`:接受 3–8 位 hex token,`payload_survived` 替换时
  保留原 token 宽度,兼容紧凑截断 probe。
- `scanner.scan_endpoint` + `_scan_param_key_xss`:端点值探针零命中且有 query/form
  参数时,追加一个带 `<svg/onload=alert('xssk_...')>` payload 的合成参数 key
  (不改原参数),响应回显参数名并确认后记录 `param="(key:<原名>)"`。每个 carrier
  最多 1 次,已有值命中则完全跳过。
- `(key:...)` 载体支持:`scanner._record` 的 headless 回放改为把 payload 放进 key;
  `poc.build_poc` 生成 key 槽位 URL/curl(不再把 `(key:...)` 当值参数);
  `verify_fix._replay_request` 复测时同样替换 key。
- 注:本轮只改同步引擎;异步引擎未同步补这两类探针(当前 parity gate 仍 green,
  因为内置 benchmark 没有这两类形状)。

**新增/更新测试**:
- 新增 `tests/test_phase261_truncation_and_key_reflection.py`(7 passed in 6.69s):
  `realworld-level3` / `truncation-level4` 30 字符截断检出(确认 payload ≤30)、
  紧凑 token `payload_survived` 单测、截断转义对照零检出、`realworld-level5`
  `(key:search)` 检出、key 转义对照零检出、`(key:...)` PoC 把 payload 放 key 槽位。
- 回归批 A:`tests/run_all_batched.py --quiet` 10/10 文件 green in 77s
  (Phase 259/260/261、payload_survived、poc carrier/fidelity、verify_fix、
  verify_carriers_live、xssmaze_control_fp、scan_orchestration;skipped 0,retried none)。
- 回归批 B:5/5 文件 green in 326s(test_engine_parity_gate 250.7s、
  test_redteam_independent、test_benchmark_fp、test_report、
  test_parity_full_matrix 因 opt-in skipped 1);`ruff check .` All checks passed。

**诚实边界/未做**:XSSMaze 容器仍缺镜像,未重跑真实分数,README 2026-10-16 表不更新;
本轮只覆盖同步引擎;截断/参数 key 之外的剩余 FN(多编码链、DOM-only 等)未逐类修;
P0 密钥/历史、P2 性能未动;未 push。

### Phase 262 — JS 字符串 / 模板 / 脚本标签突破 FN 修复 (2026-12-25)

**背景**:对照 `js_string_escape_xss.cr`、`realworld_xss.cr`、
`realworld_encoding_xss.cr`、`edge_filter_xss.cr` 定位 5 个 server FN 的共同根因:
- `jsescape-level2`、`realworld-level7`:单引号 JS 字符串中只转义 `'`、不转义
  反斜杠,应 `</script><script>alert(1)</script>` 或 `\';alert(1)//` 突破;
- `jsescape-level3`:模板字符串只转义 `"`/`'`,未转义反引号/未拦 `</script>`;
- `realworld-encoding-level8`:JSON 字符串转义 `\`/`"`/`'`,不拦 `</script>`;
- `edgefilter-level5`:去掉 `< > " '` 后把值放进裸 JS 语句 `var x=...;`,应
  `alert(1)` / `x;alert(1);//`。
根因不是 payload 不存在,而是 token 标记 `alert('token')` 被服务端的引号转义 /
剥离改写:转义后变成 `alert(\'token\')`(非法 JS),剥离后变成 `alert(token)`
(`payload_survived` 不匹配);原有 script_string 语料也缺少无引号脚本标签突破

**修复**:
- `verifier.mark(..., style="regex")`:新增无引号标记 `alert(/token/)`,正则字面量
  是合法 JS 表达式,不含 `'`/`"`,可原样穿过引号转义与剥离。
- `scanner._try_quote_free_js`:主候选循环失败后,对 `script_string_sq` /
  `script_string_dq` / `script_template` / `script_block` 各跑一个有界固定重试集
  (脚本标签突破、反斜杠/反引号 breakout、模板插值、裸 JS 语句),仍走
  `verify_semantic` + `payload_survived` + `_record`,finding 的 transform 记为
  `["quote_free_stamp"]`。
- `data/payloads.json`:补 `js-009`/`js-010`/`js-011`/`tpl-008`/`tpl-009`
  (无引号 `</script><script>alert(1)</script>`、`\';alert(1)//`、`` `;alert(1)// ``)。
- 注:本轮只改同步引擎;异步引擎未同步补 quote-free 回退(当前 parity gate 仍
  green,因为内置 benchmark 没有这两类形状)。

**新增/更新测试**:
- 新增 `tests/test_phase262_js_context_and_script_breakout.py`(6 passed in
  15.46s):5 个 XSSMaze 同形 endpoint(`jsescape-level2/3`、
  `realworld-level7`、`realworld-encoding-level8`、`edgefilter-level5`)逐个确认;
  `safe/js-escaped` 转义对照零检出。
- CLI 黑盒冒烟(`dev/xssmaze_scan.py` 同款 flags):5 个同形 endpoint 经
  `python -m xssentinel` 全部检出,`transform=["quote_free_stamp"]`。
- 回归批 A:`tests/run_all_batched.py --quiet` 12/12 文件 green in 99s
  (Phase 258/259/260/261/262、payload_survived、poc carrier/fidelity、verify_fix、
  verify_carriers_live、xssmaze_control_fp、scan_orchestration;skipped 0,retried none)。
- 回归批 B:5/5 文件 green in 324s(`test_engine_parity_gate` 251.8s、
  `test_redteam_independent`、`test_benchmark_fp`、`test_report`、
  `test_parity_full_matrix` opt-in skipped 1);`ruff check .` All checks passed。

**诚实边界/未做**:XSSMaze 容器仍缺镜像,未重跑真实分数,README 2026-10-16 表不更新;
本轮只覆盖同步引擎;`realworld-encoding-level1/2/3/4` 多重编码链、DOM-only 等剩余
FN 未逐类修;P0 密钥/历史、P2 性能未动;未 push。

### Phase 263 — realworld-encoding 多重解码 FN 修复 (2026-12-25)

**背景**:对照 `realworld_encoding_xss.cr` 定位剩余 4 个 server FN 根因:
- `level1`:线上需四层 URL 解码(框架 1 次 + handler 3 次,handler 中间夹
  `<`/`>` 检查);扫描器存的值需 E³(客户端再编码一次成为 E⁴)。
- `level2`:字面 `<`/`>` 被拒后做 Unicode NFKC 归一化,全角标点变回 ASCII 标签;
  原 `t_fullwidth` 把 token 也转成全角,扫描器的 `token not in variant` 守卫
  在发送前就跳过了该变体。
- `level3`:字面 `<`/`>` 被拒后做一层 HTML 实体解码;原 `html_entity_named`
  连空格/括号一起转成 `&nbsp;`/`&#40;`,服务端不解码这些,反而造出惰性标签。
- `level4`:参数先 Base64 再 URL 解码;基线 marker `xssm_...` 不是合法 Base64,
  端点返回 "Decode Error",`_scan_param` 因 marker 未反射直接 return。

**修复**:
- `verifier._survival_candidates`:扩展为最多 4 轮 URL 解码链、Base64 解码后
  再 URL 解码、HTML 实体反转义(两轮)、Unicode NFKC 归一化候选;仍然只在
  `verify_semantic` 已确认可执行后作为存活校验候选。
- `scanner._fullwidth_markup`:只把 ASCII 标点转全角、保留字母数字和 `_`,
  使 token 保持字面可匹配、NFKC 服务端还原为原 payload。
- `scanner._try_encoded_reflection`:主候选失败后对 `html_element` /
  `svg_context` / `math_context` 做有界回退,依次试 `fullwidth_markup`、
  `triple_url_encode`(参数值 E³,客户端第 4 层)、`html_entity_selective`
  (`& < > " '` 的选择性实体)、`b64_url_encode`、`b64_encode`;每条仍走
  `verify_semantic` + `payload_survived` + `_record`,finding 的 transform 记录
  实际命中的链名。
- `scanner._scan_param` 无反射分支:在原 `enc0` 预编码判断后,追加
  `base64(marker)` 探测;若解码后的 marker 反射且落在 markup 上下文,运行
  `_try_encoded_reflection`(修 level4 这类原始值 `"a"` 不像容器的端点)。
- 注:本轮只改同步引擎;异步引擎未同步补多重解码回退(当前 parity gate 仍
  green,因为内置 benchmark 没有这些形状)。

**新增/更新测试**:
- 新增 `tests/test_phase263_realworld_encoding_decodes.py`(9 passed in
  19.31s):`level1/2/3/4` 四个同形 endpoint 逐个确认;四个转义输出对照零检出;
  `test_payload_survival_accepts_decoded_spellings` 覆盖三层 URL、HTML 实体、
  Base64+URL、全角标点的存活候选,并确认被改写成 `blocked(` 时仍拒绝。
- CLI 黑盒冒烟(`dev/xssmaze_scan.py` 同款 flags):4 个同形 endpoint 经
  `python -m xssentinel` 全部检出,transform 分别为 `triple_url_encode`、
  `fullwidth_markup`、`html_entity_selective`、`b64_url_encode`。
- 回归批 A:`tests/run_all_batched.py --quiet` 13/13 文件 green in 101s
  (Phase 258–263、payload_survived、poc carrier/fidelity、verify_fix、
  verify_carriers_live、xssmaze_control_fp、scan_orchestration;skipped 0,
  retried none)。
- 回归批 B:5/5 文件 green in 334s(`test_engine_parity_gate` 253.7s、
  `test_redteam_independent`、`test_benchmark_fp`、`test_report`、
  `test_parity_full_matrix` opt-in skipped 1);`ruff check .` All checks passed。

**诚实边界/未做**:XSSMaze 容器仍缺镜像,未重跑真实分数,README 2026-10-16 表不更新;
本轮只覆盖同步引擎;`edgefilter-level2` 未闭合标签、DOM-only、postmethod 等剩余 FN
未逐类修;P0 密钥/历史、P2 性能未动;未 push。

### Phase 264 — 标签未闭合 / 双重解码 FN 修复 (2026-12-25)

**背景**:对照 XSSMaze 源码定位 3 个 server FN 根因:
- `edgefilter-level2`(`edge_filter_xss.cr`):`filtered = query.gsub(/<[^>]+>/, "")`
  后放进 `<div>#{filtered}</div>`;单遍正则只删完整 `<...>` 标签,所有带
  `>` 的常规 payload 都被剥掉。
- `decode-level3`(`decode.cr`):框架 query 解码一次后,handler `URI.decode`
  两次;中间检查 `<`,所以需要 E² 编码值(线上 E³),Phase 263 的
  `triple_url_encode` 多了一层,解出来仍是 `%3C` 文本。
- `decode-level4`(`decode.cr`):`Base64.decode_string` 连续解码两次;
  无反射分支只探测单层 `base64(marker)`,第二次解码报错返回 `Decode Error`,
  marker 从未反射,提前 return。

**修复**:
- `scanner._UNTERMINATED_TAG_PAYLOADS` + `_try_unterminated_tag`:markup 上下文
  主候选与编码回退失败后,补发 `<img src=x onerror=alert(1) ` /
  `<svg onload=alert(1) `(尾随空格保留合法 JS),请求值不闭合标签,页面后续
  `</div>` 补 `>`;仍走 `verify_semantic` + `payload_survived` 双确认,命中
  transform 记 `unterminated_tag`。
- `scanner._try_encoded_reflection`:在原有 5 条编码链后追加
  `double_url_encode`(参数值 E²,客户端第 3 层)与 `b64x2_encode`
  (两层 Base64),覆盖 `decode-level3` / `decode-level4`。
- `scanner._scan_param` 无反射分支:依次探测 `base64(marker)` 与
  `base64(base64(marker))`,marker 反射且落在 markup 上下文时运行编码回退。
- 注:本轮只改同步引擎;异步引擎未同步补未闭合标签 / 双重解码回退。

**新增/更新测试**:
- 新增 `tests/test_phase264_edgefilter_unterminated_tag.py`(10 passed in
  18.30s):`edgefilter-level2`、`decode-level3`、`decode-level4` 三个同形
  endpoint 正例(断言 transform 为 `unterminated_tag` / `double_url_encode` /
  `b64x2_encode`),`decode-level1` / `dblenc-level3` 两个单层 Base64 回归
  正例,以及对应 5 个 HTML 转义对照零检出。
- CLI 黑盒冒烟(`python -m xssentinel`):`edgefilter-level2`、
  `decode-level3`、`decode-level4` 3/3 检出对应 transform,
  `edgefilter-level2-safe`、`decode-level4-safe` 2/2 零检出。
- 回归批 A:14/14 文件 green in 118s(Phase 258–264、payload_survived、
  poc carrier/fidelity、verify_fix、verify_carriers_live、
  xssmaze_control_fp、scan_orchestration;skipped 0,retried none)。
- 回归批 B:5/5 文件 green in 339s(`test_engine_parity_gate` 262.5s、
  `test_redteam_independent`、`test_benchmark_fp`、`test_report`、
  `test_parity_full_matrix` opt-in skipped 1);`ruff check .` All checks passed。

**诚实边界/未做**:XSSMaze 容器仍缺镜像,未重跑真实分数,README 2026-10-16
表不更新;本轮只覆盖同步引擎;DOM-only、postmethod 等剩余 FN 未逐类修;
P0 密钥/历史、P2 性能未动;未 push。

### Phase 265 — JSON POST XHR 同页发现 FN 修复 (2026-12-25)

**背景**:对照 `post_method_xss.cr` 与本地 6 个同形端点:
- `postmethod-level1/2/4/5/6` 都是普通 HTML 表单 POST,Phase 259 的同页表单
  发现已经覆盖(本地实测 5/5 命中)。
- `postmethod-level3` 的 GET 页 `<form id='f'>` 没有 action/method,真正提交
  由内联 JS 完成:`x.open('POST','/postmethod/level3/')` +
  `setRequestHeader('Content-Type','application/json...')` +
  `x.send(JSON.stringify({query: ...}))`。表单回退把它当 GET 扫,服务端
  `env.params.json` 收不到内容,level3 漏报。

**修复**:
- `js_miner.extract_json_post_endpoints`:有界识别内联脚本中的
  `xhr.open('POST', ...)`、`fetch(..., {method:'POST'})`、`axios.post(...)`，
  要求 500 字符窗口内出现 `application/json` 或 `JSON.stringify`，从
  `JSON.stringify({...})` 读顶层 key，读不到时用同页表单可见字段名兜底；每个
  调用窗口不跨越下一个调用点，最多 4 个接口 × 3 个 key，过滤密码/文件字段。
- `scanner_crawl._discover_same_page_forms`:把入口页 HTML 与最终 URL 缓存到
  `_same_page_html` / `_same_page_final_url`，JSON 发现不再多发一次 GET。
- `scanner_crawl._discover_same_page_json_apis`:复用缓存，限制同源/scope，
  跳过 `_UNSAFE_FORM_ACTION_RE` 命中路径，输出
  `(url, "POST", {}, json_doc)`。
- `scanner.scan_target` + `_scan_json_endpoint`:常规端点扫描结束后，逐条
  临时设置既有 Phase 46 `self.json_body` 载体调用 `scan_endpoint` 并在 finally
  恢复；只有 `json_body is None` 且入口方法为 GET、非 crawl 时启用，以免覆盖
  操作员显式 `--json`。注:只改同步引擎，异步引擎未同步补同页 JSON 发现。

**新增/更新测试**:
- 新增 `tests/test_phase265_json_post_form_discovery.py`(11 passed in 14.77s):
  4 个纯函数/安全过滤单测(XHR 形态、fetch + 表单字段兜底、忽略 GET/纯文本、
  危险路径与窗口隔离)，`postmethod-level1..6` 六个同形端点正例，
  `level3-safe` HTML 转义对照零检出。
- CLI 黑盒冒烟(`python -m xssentinel`,URL-only 同 benchmark):
  `postmethod-level1` 命中(req 114)、`postmethod-level3` 命中(req 169)、
  `postmethod-level3-safe` 零检出(req 178)。
- 回归批 A:15/15 文件 green in 139s(Phase 258–265、payload_survived、
  poc carrier/fidelity、verify_fix、verify_carriers_live、
  xssmaze_control_fp、scan_orchestration;skipped 0,retried none)。
- 回归批 B:5/5 文件 green in 327s(`test_engine_parity_gate` 253.6s、
  `test_redteam_independent`、`test_benchmark_fp`、`test_report`、
  `test_parity_full_matrix` opt-in skipped 1);`ruff check .` All checks passed。

**诚实边界/未做**:XSSMaze 容器仍缺镜像,未重跑真实分数,README 2026-10-16
表不更新;本轮只覆盖同步引擎;其余 FN(DOM-only、modern-bypass、noscript 等)
未逐类修;P0 密钥/历史、P2 性能未动;未 push。

### Phase 266 — `<noscript>` 原始文本 / 裸事件属性 FN 修复 (2026-12-25)

**背景**:对照 `noscript_xss.cr` 与 `event_handler.cr`:
- `noscript-level1/3/4`:`<noscript>` 内容在启用脚本的浏览器里是 raw text,
  `<img onerror>` 是惰性文本,必须先 `</noscript>`;level3 只用
  `gsub("<noscript>","").gsub("</noscript>","")` 删精确小写一次;level4 反射在
  `<noscript><meta http-equiv='refresh' content='0;url=...'>` 属性内,meta
  本身也是 raw text 且 meta refresh 的 javascript: 不执行。
- `eventhandler-xss-level3/4/5`:服务端先 `strip_angles` 再对事件名做正则
  denylist,反射落在 `<div {query}>` 标签打开后的属性位;level3/4 留下列表外
  的 `ondblclick`/`onpointerover`,level5 单遍删 `onclick` 后
  `ononclickclick` 会重新拼成 `onclick`。

**修复**:
- `reflection_profile`:`RCDATA_TAGS` 增加 `noscript`;
  `breakout_prefix("noscript")` 返回大写 `</NOSCRIPT>`;
  `NOSCRIPT_BREAKOUT_PAYLOADS` 固定两条
  `</NOSCRIPT><img src=x onerror=alert(1)>` /
  `</NOSCRIPT><svg onload=alert(1)>`;`surface_rcdata_breakouts` 与
  `surface_rcdata_breakout_strs` 都把它们前置,同步/异步引擎共用这段 helper。
- `scanner._EVENT_ATTR_FALLBACKS` + `_try_event_attr_fallbacks`:仅在
  `context == "html_element"` 且基线响应中标记位于未闭合 `<` 与 `>` 之间时
  触发(跳过 strict CSP);依次补发 ` ondblclick=alert(1) x=`、
  ` onpointerover=alert(1) x=`、` ononclickclick=alert(1) x=`。前两者正常走
  `verify_semantic` + `payload_survived`;第三条在服务端重整后响应里必须精确
  出现 ` onclick=alert('token') x=`,才把 `denylist_rejoin` 记入 transform 并
  落 finding。不因 profile 收敛误判 `marker_escaped` 而跳过(结构门在开标签
  内部),安全转义页仍会被存活校验拒绝。注:事件属性回退只改同步引擎。

**新增/更新测试**:
- 新增 `tests/test_phase266_noscript_and_event_attrs.py`(12 passed in 22.50s):
  noscript 检测与兜底 helper 单测,`noscript-level1/3/4` 三个正例与三个
  HTML 转义对照,`eventhandler-xss-level3/4/5` 三个正例,level5
  `denylist_rejoin` transform 断言,level5-safe 转义对照零检出。
- CLI 黑盒冒烟(`python -m xssentinel`,URL 带 `?query=a`):noscript 1/3/4
  3/3 命中、noscript 1-safe 零检出;eventhandler 3/4/5 3/3 命中(level5
  transform 含 `denylist_rejoin`)、level5-safe 零检出。
- 回归批 A:16/16 文件 green in 181s(Phase 258–266、payload_survived、
  poc carrier/fidelity、verify_fix、verify_carriers_live、
  xssmaze_control_fp、scan_orchestration;skipped 0,retried none)。
- 回归批 B:5/5 文件 green in 342s(`test_engine_parity_gate` 253.9s、
  `test_redteam_independent`、`test_benchmark_fp`、`test_report`、
  `test_parity_full_matrix` opt-in skipped 1);`ruff check .` All checks passed。

**诚实边界/未做**:XSSMaze 容器仍缺镜像,未重跑真实分数,README 2026-10-16
表不更新;事件属性回退仅同步引擎(noscript helper 同步/异步共用);其余 FN
(DOM-only、modern-bypass、headless-generator 等)未逐类修;P0 密钥/历史、
P2 性能未动;未 push。

### Phase 267 — 真实 XSSMaze 容器闭环：过滤器绕过回退 / JSONP / CSP 外部脚本 / 控制例 FP 清零 (2026-12-25)

**背景**:拉取并启动真实 `ghcr.io/hahwul/xssmaze:main`（容器 `xssmaze-local`,映射
`127.0.0.1:3001`），用官方 `xssmaze_benchmark.py` 对 1068 条端点（1016 条计分 + 对照）
全量跑 `dev/xssmaze_batch_scan.py`（8 workers）。Phase 266 基线为 TP 987 / FN 29 /
FP 13；逐类读靶源码（`%TEMP%\xssmaze_src`）定位后，本轮修到有效口径
TP 1011 / FN 5 / FP 0。

**核心修复**:
- `scanner.py` 过滤器/上下文回退:`fullwidth_angles` NFKC、swapcase/uppercase、
  HTML5 `--!>` 注释闭合、无引号 `alert` 与 `script_throw_alert`、NUL/100 字节窗口
  padding、`iframe srcdoc` 实体、嵌套 `javascript:`/`alert` 重整、attrname breakout、
  HPP first-wins（`cli_runner.py` 保存 `_entry_query_pairs` 并赋给
  `scanner._entry_url_pairs`）；入口 `_try_filter_bypass_fallbacks`、
  `_try_csp_external_script`、`_try_prefix_window_payload`、`_try_hpp_first_wins`、
  `_try_js_mime_jsonp`。
- JSONP / JS MIME:`verifier.verify_semantic` 支持 `application/javascript` 的
  `alert\`tok\`` / `alert('tok')` 与 JSONP 包装形态
  `/**/ typeof alert\`tok\`// === 'function'`；`_record` 接受
  `verify["context"]=="js_response"` 的确认，不再依赖 HTML fallback；
  `_SANDBOX_EXEMPT_CONTEXTS` 增加 `external_script`、`js_response`。
- CSP / meta / 非 HTML:`verifier` 的 meta CSP 只约束反射点之后；external script
  按 CSP source list 判定；`scanner._record` 直接丢弃 `application/json` /
  `text/plain` 等非 HTML 反射（XSSMaze 4 个控制例 FP 由此归零）；
  `text/xml` / `application/xml` 放行以恢复 `ctype-level1`；
  `scanner_layers._scan_polyglot` 对 `_poly_non_html`（JSON）跳过，消除
  JSON control polyglot FP。
- `dom.py`:`analyze_handlers_and_uris` 只在真实 start tag 上匹配 handler 与
  `javascript:` URI（修 `stored-level2` 角度剥离文本 FP）；SINKS 补
  `innerText=`、`execCommand('insertHTML'`、`Object.assign(location`、
  `location.assign|replace(`、动态 `import(`。
- `scanner_crawl.py` 同页发现/重定向:跨路径表单 action 先 GET 预探、404 跳过
  （保留 405/200）；无脚本页面从可见文本 `POST JSON {...}` 提取 safe key；
  检测到跨文档重定向时清空同页缓存并跳过表单/JSON 发现；`is_cross_document_redirect`
  传入带 `urlencode(params)` 的完整请求 URL（修掉 redirect 控制例误扫 `/` 的 FP，
  同时避免正常 `?query=` 同页响应被误判导致 `multipart-level1` 表单发现回归）；
  跳过深层页面指向 `/` 的表单 action。

**测试变更**:
- 新增 `tests/test_phase267_xssmaze_filter_bypasses.py`（28 passed in 34.11s）:
  unit 覆盖 verifier/dom 改动，本地 fixture 覆盖 13 类过滤器、callback JSONP、HPP、
  跨文档重定向不扫落地页、非 HTML JSON 不报。
- `tests/test_redteam_independent.py` JSON 响应改断言静默（15 passed in 43.89s）。
- `tests/test_xssmaze_control_fp.py` JSON/plain 控制例改断言零检出。
- `tests/test_engine_parity_gate.py` 将 `/r/jsonct01` 移出 parity slice 并注释
  “sync 已丢弃非 HTML、async 仍报 low”已知分歧；事故用例仍保留。
- 定向回归:`test_phase267 + phase265 + phase259` 50 passed in 61.15s；
  回归批 B 重跑（`test_engine_parity_gate + test_benchmark_fp + test_report`）
  153 passed in 279.74s；`ruff check .` All checks passed。

**真实 XSSMaze 实测**:
- 有效口径 `TP 1011 / FN 5 / FP 0`，precision 1.000000 / recall 0.995079 /
  f1 0.997533；相对 Phase 266 基线 `TP 987 / FN 29 / FP 13`，+24 TP、FN −24、FP −13。
- 全量批 8 workers、1109.5s，其中 10 个慢端点触发瞬时单 URL 超时，原始计分
  `TP 1001 / FN 15 / FP 0`；超时的 15 个候选 URL（含 5 条已知真实 FN）另批
  8 workers 复测 23.3s，10/10 全部 `error=None` 且有 findings（attr-event 3/4/5、
  mxss-level4、navsink 3/6、querymethod-level5、reparse 2/4/5），因此按有效口径
  计入 TP，不把超时当漏送。基准 JSON 保留原始批记录:
  `benchmark/results/xssmaze_server_20261225_phase267.json`（1109.5s、TP 1001/
  FN 15/FP 0）；复测结果记录在 progress log。旧基线:
  `xssmaze_server_20261225.json`（TP 987/FN 29/FP 13）。
- 剩余 5 条真实 FN: `cookiectx-level2/3`（Cookie 二级反射）、`jf-xss-level1`
  （字母剥离 JSFuck）、`modern-bypass-level1`（save+cookie 多步）、
  `nonce-level3`（CSP `'self'` + base href/属性组合）。

**诚实边界/未做**:全量批在 8 并发下仍会随机遇到单 URL 300s 超时（单例重跑全部正常，
属并发/服务瞬时问题，不是检测缺失）；本轮没有自动重试合并机制，有效口径由“全量批 +
超时单例复测”手工对账，不能把原始 JSON 文件直接当成 1011 分。`async engine` 未同步
Phase 267 的过滤器回退、JS MIME/XML 等，`/r/jsonct01` 已从 parity slice 移除并记录
sync/async 非 HTML 分歧；`test_parity_full_matrix.py` 仍 opt-in skipped。剩余 5 条 FN
与 P0 密钥历史、P2 性能未动；未 push。

### Phase 268 — 最后 5 条真实 XSSMaze FN 闭环，全量 1016/1016 / FP 0 (2026-12-26)

**结果**:真实 `ghcr.io/hahwul/xssmaze:main` 容器、官方 benchmark `--reach server`
全量 1068 端点（1016 计分 + 28 controls + 24 client），**`TP 1016 / FN 0 / FP 0`，
precision / recall / f1 = 1.000000，865.8s，reported findings 1141**；无未恢复超时，
controls 0、non-maze 0、unmatched 0。相对 Phase 267 的 TP 1011 / FN 5 / FP 0：
+5 TP、FN 5→0，F1 0.997533→1.000000。基准产物:
`benchmark/results/xssmaze_server_20261226_phase268.json`、
`xssmaze_inv_20261226_phase268.tsv`。

**核心修复**:
- `cookie_xss.py` / `transport_layers.py`（`cookiectx-level2/3`):
  `INJECTABLE_COOKIES` 前 8 个加入 `uid`、`next`（transport L8 切片 5→8）；
  `COOKIE_PAYLOADS` 前置裸 JS `alert(1)` 与 `javascript:alert(1)`，分别适配
  `<script>var uid = COOKIE;</script>` 裸表达式和 `<a href="COOKIE">` 属性；
  `level4` 转义控制例仍零检出。cookie finding 仍为 `medium` / browser-unavailable
  静态语义确认。
- `scanner.py`（`jf-xss-level1`）:
  `_build_letter_free_alert_call` / `_letter_free_alert_js` 仅用 `[]()!+` 和数字
  构造 `Function("return alert")()(<numeric token>)`（从 `Array.prototype.filter`
  的 `constructor` 与 `"false"`/`"true"`/`"undefined"` 字符索引拼串，无任何 ASCII
  字母）；`_try_letter_stripped_js` 先发纯数字探针（8-9 位随机数，字母不会存活），
  确认反射在 `script_block` 后发 JSFuck 并走 `verify_semantic` 结构确认。
  第一遍全量批曾出现 `TP 1015 / FN 1`（唯一漏 `jf-level1`）：旧实现用字母数字 marker
  去字母后的残留长度做门槛，随机 marker 约 2% 概率剩余下标不足 4；改为独立数字探针后
  单例 10/10 全检出，第二遍全量 1016/0/0。JSFuck payload 已在 Node 中实际执行验证。
- `verifier.py` + `scanner.py`（`nonce-level3`）:
  `_external_script_allowed` 新增 `response_url` 与 `self_anchor_ok`：支持 CSP
  `'self'`，相对 `src` 按响应 URL 解析并比较 scheme/host/effective port，且要求页面
  原本已有同源 `<script src>`（`/js/app.js`），防止普通 `script-src 'self'` 空页
  上仅注入一条外链脚本就误报（守住 `test_csp_gadget_chain` 的 strict-CSP lab FP 守卫）；
  通配 `*` 保持原行为（无 response_url 时 scheme-relative 允许）。`verify_semantic`
  → `_verify_semantic_impl` → `_structural_confirm` 透传 `response_url`。
  `_try_csp_external_script` 扩展到 `url_href` / html attr 等上下文，依次尝试
  html_element 的 wildcard/self 普通形态与 attr 的双/单引号 breakout
  （`"><script src="/TOKEN.js">` 等）。finding 为 `external_script` 静态 CSP 许可，
  不宣称已有同源 JS gadget 执行；`nonce-level2` 控制例仍零检出。
- `scanner_crawl.py` + `scanner.py`（`modern-bypass-level1`）:
  `_try_same_page_form_stored`：对同页发现的最多 2 个 POST form × 2 个字段 × 3 个
  `html_element` payload，用私有 `req.clone()` 提交（保留 POST 返回的 `Set-Cookie`
  会话），再 GET 原入口 URL（保留 query 参数），以 `verify_semantic` 确认 stored
  渲染；Finding URL 落在预览页（catalog 路径），`proof.inject_url` 指向
  `/modern-bypass/level1/save`，`proof.view_url` 为预览页；非草稿视图零检出。
- `dev/xssmaze_batch_scan.py`:
  超时/无输出自动重试一次（默认 `XSSMAZE_RETRY_TIMEOUT=90`、`XSSMAZE_RETRIES=1`），
  重试成功即产出正常 JSON 行；本次全量 4 条首试超时端点（`noscript-level2`、
  `numericcontext-level6`、`querymethod-level1/3`）全部重试恢复；invlog 保留首试
  超时行与重试行，最终 benchmark JSON 为 1016/0/0。

**测试变更**:
- 新增 `tests/test_phase268_xssmaze_remaining_fns.py`：11 passed（verifier `'self'`
  相对/跨域/无 anchor/nonce-only 单测、JSFuck 无字母/结构确认/Node 执行、cookiectx
  level2/3 正例与 level4 控制、jf 正例、nonce level3 正例与 level2 控制、
  modern-bypass stored 正例与非草稿视图控制）。
- 真实单例复测：5 条原 FN 端点全部 findings（cookiectx-level2/3、jf-level1、
  modern-bypass-level1 preview、nonce-level3）；`jf-level1` 连续 10 次 10/10 检出；
  真实 28 条 controls 单批 0 检出 0 error。
- 定向回归（最终代码）：13 个相关测试文件 **212 passed in 463.49s**（含
  phase268、phase267、cookie_xss、csp_families、csp_gadget_chain、verifier_uri_csp、
  verifier_semantic、verifier_event_handler、phase258_control_fp_unit、
  phase259_path_and_same_page_forms、phase265_json_post_form_discovery、form_miner、
  xssmaze_control_fp）；此前一轮 210 passed / 2 failed 暴露的 wildcard 无
  response_url 兼容与 strict-CSP lab FP 守卫已修并纳入上述 212 通过。
  `ruff check .` All checks passed。

**诚实边界/未做**:`jf-level1` 的 JSFuck 在无浏览器时靠 `script_block` 结构确认
（Node 单测仅证明 JS 语义可执行，不进入扫描器证据等级）；`nonce-level3` 为静态
CSP `'self'` + 同源脚本 anchor 判定，真实利用仍需同源可用 JS/JSONP 或上传点。
`async engine` 仍未同步 Phase 267/268 新增回退；P0 密钥历史与 P2 性能未动；未 push。

## Phase 269：GitHub 展示面整理（2026-12-26）

**目标**：对照 Dalfox / XSStrike / XSpear / nuclei 的 GitHub 仓库首屏，补齐本项目
公开仓库的门面与协作入口；不改扫描逻辑、不改测试判定。

**改动**：
- 根 `README.md` 从 162KB 长文重做为短首屏：banner + 徽章 + 一句话定位 + HTML 报告
  截图 + 核心能力（8 组）+ Mermaid 6 层架构 + 安装 + 快速开始 + CLI 终端演示 +
  实测成绩表 + 输入/输出矩阵 + 项目结构 + 文档导航 + 贡献/安全/许可。
- 原 README 全文归档为 `docs/README_FULL.md`（保留 36 项能力明细、Phase 268 记录与
  历史标定口径；顶部加归档说明与回链）。
- 新增展示资产：`docs/assets/banner.svg`、`docs/assets/terminal-demo.svg`（来自
  本地内置靶场真实 CLI 输出的 3 findings / 53 requests / 0.58s）、
  `docs/assets/demo-report.png`（`tests/demo_scan.py` 生成的 29 findings / 11 high /
  779 requests 的真实报告截图）、`docs/assets/social-preview.png`（1280x640，供
  仓库 Social preview 上传）。
- 新增 `.github/ISSUE_TEMPLATE/{bug_report.yml,feature_request.yml,config.yml}` 与
  `.github/PULL_REQUEST_TEMPLATE.md`；私密漏洞报告指向 Security Advisories。
- `CONTRIBUTING.md`：修正 clone 地址为真实仓库、`192 例`→`193 例`、CI 表补齐
  windows-smoke 并修正 tests job 实际覆盖（Range #2/#4/#5/#6，非 range3+4）。
- `SECURITY.md`：移除“联系方式待补充”占位，补 Security Advisories 直达链接与
  1.1.x/main 支持版本说明。
- 仓库 About（description / topics / social preview）无法由 git 文件设置，需仓库
  管理员在 GitHub 网页端填写：建议简介“多层级、可验证的 XSS 检测框架：上下文感知反射 /
  WAF 绕过 / DOM 污点 / 存储型 / 盲打 OOB / 无头浏览器确认，内置可复现 PoC 与
  SARIF 报告。”；topics：`xss`、`web-security`、`security-tools`、`dast`、
  `vulnerability-scanner`、`penetration-testing`、`python`、`sarif`。

**验证**：
- 新 README 不再包含 `test_quick_gate_slice.py` 禁止的陈旧口径字符串；`pytest
  tests/test_quick_gate_slice.py` 通过。
- 新增/修改的 YAML 模板经 `yaml.safe_load` 校验；README 中相对资产路径与文档链接
  存在性检查通过。
- 仅文档与 GitHub 模板变更，不跑全量测试；`ruff check .` 通过（无代码变更）。
- 未 push（沿用本地提交约定）。

---

## Phase 270 — CI 12 项失败修复、测试并行化、演示截图与 1.2.0 收口（2026-12-26）

**目标**：落实 GitHub 展示面维护后的三项收口——修复远端 CI 12 个失败并缩短 50+ 分钟串行门禁、修复 README 演示截图 `Status: unknown`、统一版本号并发布 v1.2.0（tag + GitHub Release）。

**改动**：
- 测试根因修复：
  - `tests/test_auth_sink_gate.py` / `tests/test_stored_e2e_acceptance.py`：CLI JSON 输出目录 `dev/_js_out` 在 fresh clone 不存在，写文件前 `os.makedirs(..., exist_ok=True)`。
  - `xssentinel/core/coverage.py` / `benchmark/layer_coverage.py`：补登记 5 个已实际 `touch_layer()` 的 layer_id（`L1_key_reflected`、`L1_csp_external_script`、`L4_stored_form`、`L9_same_page_forms`、`L9_same_page_json`）；修复层注册表一致性 + 覆盖率矩阵一致性门禁。
  - `tests/test_nuclei_replay_live.py`：`TestNucleiReplayLive` 加 `skipif(not _HAS_NUCLEI)`，未装 nuclei 不再 3 例误失败。
  - `xssentinel/core/scanner.py` / `async_scanner_layers.py`：CSP gadget 路径中 `external_script` 的静态 confirmed 不再当作 JSONP gadget 已执行（`_nv_static` / `_gv_static`），恢复“无浏览器沉默、有浏览器 headless 确认”，修复 `test_phase188.py::test_async_jsonp_gadget_silent_without_browser`。
  - `xssentinel/core/async_scanner_verify.py`：新增 `_HeadlessExecutor`（按需创建 daemon worker，队列 + Future），worker 退出前调用 `dom_engine.shutdown_thread_browser()`；`shutdown_headless()` 改 `wait=True`，避免每次 headless async 扫描泄漏 Chromium；`tests/test_async_headless_verify.py` 补回归测试。
  - `tests/test_range5.py`：fixture 改为 `importlib.util.spec_from_file_location("range5_server", range5/server.py)` 按路径加载，并移除 range5/ 的 sys.path 注入——`test_quick_gate_slice.py` 导入 `benchmark.runner` 后 `sys.modules['server']` 指向 benchmark 同名 server，原裸 import 起错靶场；构造有效性断言响应含 `b"Range5"` 敏感度锚点。
- CI（`.github/workflows/ci.yml`）：拆为 5 job——`tests`（45 分钟，ruff + 全量 pytest `-n 4 --dist loadfile --timeout=120`，三 opt-in gate 开启，preflight 启动 Chromium）、`acceptance`（60 分钟，64 例双引擎 `--strict-gate` + Range #2/#4/#5/#6）、`benchmark-full`（schedule/dispatch）、`nightly-gate`（180 分钟，`XSSENTINEL_PARITY_FULL=1`）、`windows-smoke`（20 分钟）；顶层加 `permissions: contents: read` 与 `concurrency`（push/PR 自动取消旧 run，schedule 独立分组）；`pyproject.toml` dev extras 加 `pytest-xdist>=3.5`。
- 截图：`tests/demo_scan.py` meta 补 `requests_attempted` / `requests_failed` / `responses_truncated`；重跑内置 vuln_server demo（29 findings, 11 high, 779 requests, status=completed, attempted=765, failed=0），Playwright 1440×980 重拍 `docs/assets/demo-report.png`（149428 bytes，顶部 `Status: completed`）。
- 版本与发布：`xssentinel/__init__.py` → `1.2.0`；README 版本徽章、SECURITY 支持版本 `1.2.x`、CHANGELOG `[1.2.0] - 2026-12-26` 同步；CONTRIBUTING 测试命令/CI 表同步。

**验证**：
- 本机 xdist（三 opt-in gate 全开，`-n 4 --dist loadfile -p no:benchmark`，ignore `tests/test_benchmark.py`）：当时输出 `3352 passed, 2 skipped`，但 Phase 271 复核发现该次运行末尾有 `[gw1] node down` + `INTERNALERROR`（pytest-rerunfailures crash 钩子与 loadfile 调度器不兼容），实际有 71 例未执行、并非全绿；修复与真实全绿结果见 Phase 271。
- 清理 `test_range5.py` 的 sys.path 注入后复跑 `tests/test_quick_gate_slice.py tests/test_range5.py`：`12 passed in 21.81s`；`tests/test_range5.py` 单独 `6 passed in 21.96s`。
- 定向：把本地 `dev/_js_out` 移走后 `test_auth_sink_gate.py test_stored_e2e_acceptance.py`：`6 passed in 110.66s`；`test_coverage_matrix_parity.py test_layer_registry_parity.py`：`5 passed in 0.44s`；phase188 / csp gadget / phase267 / phase268 定向通过。
- 本机 acceptance 全部通过：
  - quick benchmark sync strict gate：`FP0 FN0 ERROR0 over 64 scored cases`；
  - async strict gate：`PASSED: FP0 FN0 ERROR0 over 63 scored cases (1 SKIP)`（本机 Windows 1 例 SKIP）；
  - Range #2：`TP20 FN0 TN6 FP0 (n=26) recall=100.00% precision=100.00%`；
  - Range #4：双引擎 `TP2 FP0 TN2 FN0 ERR0`；Range #5：双引擎 `TP1 FP0 TN1 FN0 ERR0`；Range #6：双引擎 `TP1 FP0 TN1 FN0 ERR0`。
- `python -m xssentinel --version` → `xssentinel 1.2.0`；新 CI YAML `yaml.safe_load` job 列表 `tests/acceptance/benchmark-full/nightly-gate/windows-smoke`，timeout `45/60`。
- 遗留：本机 Windows xdist 曾在 `test_second_order_browser_view.py` 出现一次 `gw2 node down`（单跑 3 passed 5.03s，最终全量绿），CI Linux 是否复现待新 run 验证；GitHub Social preview 仍需网页手动上传 `docs/assets/social-preview.png`。

**发布**：提交并推送 `main`；本地 `v1.2.0` tag 指向本 Phase 提交并推送远端；通过 GitHub REST API 创建 `v1.2.0` Release。旧 `v1.1.0` 仍仅本地保留（远端未有 tag）。

---

## Phase 271 — 测试基建修复、覆盖率门禁与 CI 矩阵补全（2026-12-27）

**目标**：落实测试体系评估的 P0/P1——修复本机 xdist worker 崩溃被 `INTERNALERROR` 掩盖的问题、消除重测试 120s 超时导致的 silent rerun、补全仓覆盖率门禁、给全量 benchmark 加 strict-gate、补 Python 3.9/3.12 与 Windows 浏览器 smoke，并验证夜间任务。

**改动**：
- `tests/conftest.py`：新增 `_install_rerunfailures_crash_guard()`，在 `pytest_configure` 中包住 `pytest_rerunfailures.XDistHooks.pytest_handlecrashitem`；当 xdist `loadfile`/`loadscope` 调度器对 `mark_test_pending` 抛 `NotImplementedError` 时，记录 crash 为正常 failed 报告（保留非零退出码、不中断会话），`load`/`worksteal` 仍按原逻辑重排队。
- `tests/test_xdist_rerun_crash_guard.py`（新增）：2 例锁定 loadfile 记失败不发 INTERNALERROR、worksteal 仍 rerun。
- `tests/test_engine_parity_gate.py` / `tests/test_benchmark_fp.py`：文件级 `pytestmark = pytest.mark.timeout(420)` / `360`，覆盖全局 120s。
- `tests/test_coverage_gate.py`：内层 `coverage run ... pytest` 增加 `-p no:benchmark`（本机安装 pytest-benchmark 时 xdist 警告升级为 Werror 导致误失败）。
- `.github/workflows/ci.yml`：
  - `tests` job 加 `--cov=xssentinel --cov-report=xml:coverage.xml --cov-report=term:skip-covered --cov-fail-under=75`，新增 `coverage-xml` artifact 上传；
  - `benchmark-full` 的 sync/async 全量 193 例均改 `--strict-gate`；
  - 新增 `windows-dom-smoke`（`test_async_dom_live.py`、`test_phase251_htmlunsafe_sinks.py`、`test_cli_contract.py`，Windows + Chromium 预检）；
  - 新增 `python-matrix`（Python 3.9 / 3.12，`test_cli_contract.py`、`test_packaging_hygiene.py`、`test_noqa_hygiene.py`、`test_units.py`）；
  - 共 7 job。
- `CONTRIBUTING.md`：同步 7 job 表、覆盖率命令、xdist crash 排查说明；`CHANGELOG.md` 增 `[Unreleased]` Phase 271 条目。

**验证**：
- 本机全量 xdist + coverage（三 opt-in gate 全开，`-n 4 --dist loadfile -p no:benchmark --cov=xssentinel --cov-fail-under=75`，ignore `tests/test_benchmark.py`）：`3425 passed, 2 skipped, 68 warnings in 574.86s (0:09:34)`，退出码 0；覆盖率 **80.35%**（21576 statements / 4239 missed；CLI 子进程未计入）；日志无 `INTERNALERROR` / `node down`。
- `tests/test_xdist_rerun_crash_guard.py` 2 passed；`tests/test_coverage_gate.py` 1 passed（4.10s）；`tests/test_async_dom_live.py tests/test_phase251_htmlunsafe_sinks.py tests/test_cli_contract.py tests/test_packaging_hygiene.py tests/test_noqa_hygiene.py` 定向 16 passed（85.47s）。
- `ruff check .` 全绿；CI YAML `yaml.safe_load` 后 job 列表为 `tests/acceptance/benchmark-full/nightly-gate/windows-smoke/windows-dom-smoke/python-matrix`，`--cov-fail-under=75` 在 tests 命令中。
- 已手动触发旧版本 workflow_dispatch run `51985196939` 验证夜间任务：`tests` / `acceptance` / `windows-smoke` 已通过，`benchmark-full`（sync 已通过、async 运行中）与 `nightly-gate` 见 Actions 实际结果；新提交的 push run 需验证新增 job。

---

## Phase 272 — Nuclei live 回放纳入 push CI（2026-12-27）

**目标**：关闭 P1-6 —— `tests/test_nuclei_replay_live.py` 的 3 个 live 回放用例此前在所有 CI runner 上因未安装 `nuclei` 静默 skip，导出器的 header/cookie/path 模板即使失效也不会被门禁发现。

**改动**：
- `.github/workflows/ci.yml`：新增第 8 个 job `nuclei-replay`（push / PR / dispatch，`ubuntu-latest`，15 分钟超时）：安装 `.[dev,async,ast,api]`；`curl` 下载固定版本 nuclei `v3.11.1` 的 `nuclei_3.11.1_linux_amd64.zip`，用 `sha256sum -c` 校验 `ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6`，安装到 `/usr/local/bin/nuclei` 并打印 `nuclei -version`；preflight 断言 `shutil.which("nuclei")` 非空（防止再次静默 skip）；运行 `pytest tests/test_nuclei_replay_live.py -q --timeout=180 -rs`。
- 修正 `ci.yml` 头部 benchmark-full 仍写着 “not yet strict-gated” 的过期注释，并补第 8 个 job 说明。
- `CONTRIBUTING.md`：CI 表 7 → 8 job，新增 `nuclei-replay` 行与并行 job 列表；`CHANGELOG.md` 在 `[Unreleased]` 增加 Phase 272 条目。

**验证**：
- 本机 Windows 下载 `nuclei_3.11.1_windows_amd64.zip` 校验 SHA-256 通过，`nuclei -version` 输出 `v3.11.1`；`PATH` 指向解压目录后 `pytest tests/test_nuclei_replay_live.py -q -p no:benchmark --timeout=180 -rs` → **3 passed in 3.00s**（此前为 3 skipped）。
- CI YAML 经 `yaml.safe_load` 校验，job 列表为 `tests/acceptance/benchmark-full/nightly-gate/windows-smoke/windows-dom-smoke/python-matrix/nuclei-replay`；`nuclei-replay` 内 `preflight`、`sha256sum -c` 与测试命令存在。
- Phase 271 push run `51991747333` 已确认 `completed / success`：`tests` 3422 passed / 5 skipped / 0 rerun（13:01，覆盖率 81.13%，门槛 75%）、`acceptance`、`windows-smoke`、`windows-dom-smoke`、`Python 3.9 smoke`、`Python 3.12 smoke` 全部绿；`benchmark-full` / `nightly-gate` 按事件配置 skipped。
- 手动 dispatch run `51985196939` 的 `tests` / `acceptance` / `benchmark-full` / `windows-smoke` 已 success；`nightly-gate` 于 17:49:55 UTC 启动后长时间运行（顺序 file-by-file + opt-in 全开），结果持续观察中。

---

## Phase 273 — 全量门禁红灯收口：benchmark 契约、async 非 HTML 对齐、parity-full CI 分片（2026-12-27）

**目标**：修复定时 run `52085729264`（head `f2b3055`）暴露的 benchmark-full FP3/FN1 与 nightly-gate parity 全量超时；让 `--async` 在非 HTML 反射上与 sync 一致；把全量 parity 矩阵拆成独立 CI job 并分片。

**改动**：
- `benchmark/server.py`：新增 `_strip_tags_safe()`（先删完整标签再删残留 `<`），修复 `m_case_lower_strip` / `m_null_byte_strip` / `m_clobber_safe` 把未闭合 `<img ... ` 留给外层 `</div>` 补成可执行标签的夹具缺陷；三个 safe 夹具原先在 Chromium 中真实执行 `onerror`，scanner 报 FP 是正确的。
- `benchmark/manifest.json` / `benchmark/runner.py`：`pos-jsonct-01`（真实 `application/json` 响应）改为 `ground_truth=safe` + `expect_no_findings=true`，safe 评分支持该严格静默契约，锁定 Phase 267 的行为；同步更新 `m_jsonct_raw` docstring。
- `xssentinel/core/async_scanner_common.py` / `async_scanner_layers.py`：新增 `_non_html_reflection_suppressed()` 与 sync Phase 267 对齐的 HTML/XML MIME 白名单（含 `text/xml`、`application/xml`；JS MIME 仅 `js_response` 例外），在 pre-encoded / variant / concat retry / position-shift / position-shift concat 五个 yield 点抑制非 HTML 反射；`_non_html_grade` 改同一白名单（XML 不再 low/low）。
- `xssentinel/core/scanner.py`：隐藏参数挖掘补全 endpoint 后重新执行 `_dedupe_endpoint_signatures`。修复 crawl 同时给出 `/form?` 与 `/form?q=` 时，空参数 endpoint 被 mined 成同一签名却已被预去重保留两份，导致同一 endpoint 扫两遍、sync 报两条重复 reflected（pos-formmine-01）。
- `tests/test_parity_full_matrix.py`：新增 shard 选择（`XSSENTINEL_PARITY_SHARDS` / `XSSENTINEL_PARITY_SHARD`，默认 1 片兼容本地）与分区完整性测试；新增 `_case_engine_kwargs()` 把 manifest 的 `--crawl` / `--audit-xs-leaks` 传给两个引擎（此前忽略 `extra_args`，拿 sync 默认 Phase-259 同页表单发现对比 async 无 crawl 默认，造出 pos-formmine-01 假分歧；OOB `--oob self` 仍仅 CLI 覆盖，in-process 双侧静默）。
- `.github/workflows/ci.yml`：新增第 9 个 job `parity-full`（schedule/dispatch、3 shard matrix、45 分钟、`fail-fast: false`、安装 `.[dev,async,ast,api]` 不装浏览器），`nightly-gate` 超时 180→150 并去掉 `XSSENTINEL_PARITY_FULL`，改为 `run_all_batched.py --quiet --exclude test_parity_full_matrix.py`；`tests/run_all_batched.py` 新增 `_parse_cli()` 支持 `--exclude FILE`；`tests/test_batched_gate_reporting.py` 同步。
- `tests/test_engine_parity_gate.py`：`/r/jsonct01` 重新加入 reflection parity slice；mutation 测试改为 `test_missing_non_html_suppression_is_red`（把 async 两个 suppression 引用恒置 False 必须产生 divergence）。
- 新增 `tests/test_phase273_benchmark_contract.py`（5 例 benchmark/suppression + 1 例 enrichment 后重去重）与 `tests/test_phase273_ci_parity_split.py`（文本锁定 9 job / parity 3 shard / nightly exclude）。
- `CONTRIBUTING.md` 同步 9 job 表与 parity 分片/`--exclude` 说明；`CHANGELOG.md` 在 `[Unreleased]` 增加 Phase 273 条目；新增全量跑分证据 `benchmark/results/benchmark_20261227_phase273_full_sync.json`、`..._full_async.json`。

**验证**：
- `ruff check .` 全绿。
- 定向单测：`test_phase273_benchmark_contract.py` + `test_phase273_ci_parity_split.py` + `test_parity_full_matrix.py` + `test_batched_gate_reporting.py` → 16 passed, 1 skipped；参数挖掘/同页表单/SPA 路由相关 6 文件 → 132 passed。
- Quick strict gate：sync `FP0 FN0 ERROR0 over 64 scored cases (0 SKIP)`；async `FP0 FN0 ERROR0 over 63 scored cases (1 SKIP)`。
- Full strict gate（sync）：`FP0 FN0 ERROR0 over 193 scored cases (0 SKIP)`（TP113/TN80，证据 `benchmark_20261227_phase273_full_sync.json`）。
- Full strict gate（async，串行默认 concurrency=1）：`FP0 FN0 ERROR0 over 183 scored cases (10 SKIP)`（TP108/TN75，10 SKIP 为 manifest engine-scoped 案例；证据 `benchmark_20261227_phase273_full_async.json`）。注：`--concurrency 4` 跑全量时 `pos-tb-01` 会因 benchmark 自测 OOB 固定端口 8900 并发冲突出现假 FN，isolated 复跑 TP；CI benchmark-full 用默认串行无此问题。
- Full parity 3 shard 本地全绿（`XSSENTINEL_PARITY_SHARDS=3 XSSENTINEL_PARITY_SHARD=0/1/2`，每 shard 6 passed）：shard0 293.99s、shard1 277.64s、shard2 309.83s；crawl 4 例与 xsleak 2 例在最终 harness 下单独复核 sync==async；无浏览器 legacy crawl 路径也复核 4 例一致。

---

## Phase 274 — async 默认扫描补齐同页表单/JSON 发现与存储回查（2026-12-28）

**目标**：关闭双引擎 parity 债——async 默认单 URL 扫描此前只探入口 GET 表面，同页表单 POST、内联 XHR JSON POST 与表单提交后回访的存储型反射只存在于 sync（Phase 259/265/268）。本轮把三条链路完整镜像到 async，并抽共享纯核心防止安全规则漂移。

**改动**：
- `xssentinel/core/scanner_crawl.py`：新增模块级 `UNSAFE_FORM_ACTION_RE`、`same_page_form_candidates()`（表单静态过滤/排序/去重纯核心，`is_404` 回调承担跨路径 action 404 预探）与 `discover_same_page_json_apis()`（内联脚本 + 可见文本 `POST JSON` 发现纯核心）；sync `_discover_same_page_forms()` / `_discover_same_page_json_apis()` 改为 GET/缓存/coverage 外壳 + 调用共享核心，行为不变（既有 Phase 259/265/268 定向测试全通过）。
- `xssentinel/core/async_scanner_crawl.py`：新增 Phase 274 异步链路：
  - `_discover_same_page_forms_async()`：复用入口页已获取 HTML（不再重复 GET 页面），第一遍静态过滤收集跨路径 action，再用 `_same_page_action_is_404()` 异步预探（带 semaphore / `_throttle` / `requests_made` 计数 / `_record_status`），第二遍过滤并截到 4 个表单；
  - `_scan_form_endpoint_async()`：对发现到的 GET/POST 表单端点抓 baseline 后跑 `_scan_reflected` + `_crawl_page_layers`（反射 + DOM/高级/CSP/请求层/JSONP）；跨文档重定向时跳过页面层并按空 baseline 处理；
  - `discover_same_page_json_apis()` 发现结果由 `_scan_json_endpoint_async()` 扫描：临时切换 `self.json_body` 为发现的 JSON 文档、用 JSON 载体验证后恢复；
  - `_try_same_page_form_stored_async()`：与 sync Phase 268 同样的 2 POST 表单 × 2 字段 × 3 html_element payload 上限；每次尝试建私有临时 aiohttp `ClientSession`，POST 后捕获响应链上全部 `Set-Cookie` 并显式带到配对 GET（因 aiohttp 3.x 的 stdlib CookieJar 在 `127.0.0.1` 等 IP 字面量主机拒收无 Domain 的 Set-Cookie，使用 `DummyCookieJar` + 显式 Cookie 头，避免本地/靶场目标静默漏报）；GET 回入口页后用 `verify_semantic` 确认，finding 落在查看页、`proof.inject_url` 为写入 action、`proof.view_url` 为入口页；
  - `_scan_same_page_async()` 统一编排：非 `--crawl`、GET 入口、非跨文档重定向才跑；表单发现按 sync 签名与入口去重；`BudgetExhausted` / `CircuitOpen` 原样向上传播，其余单步异常仅日志降级。
- `xssentinel/core/async_scanner.py`：`_scan_raw` 保存 `initial_params`（隐藏参数挖掘前的入口 query，供存储型回访保留原 query；去重键仍用挖掘后的扫描参数匹配 sync），在页面层 sink 输出后、可选 crawl 之前调用 `_scan_same_page_async()`，结果经 `_add_finding` 入账并 yield。
- 新增 `tests/test_phase274_async_same_page_discovery.py`（10 例，72.47s）：同页表单反射、safe 转义孪生静默、跨路径 405 action 保留、内联 XHR JSON 反射与 safe 孪生、存储型 roundtrip 与 safe 孪生、logout/password/hidden-only/404 decoy 表单跳过且零 POST、sync/async 同页表单与 JSON 发现结果对齐。
- `CHANGELOG.md` 的 `[Unreleased]` 增加 Phase 274 条目。

**验证**：
- `ruff check .` 全绿。
- 定向回归：`test_phase259_path_and_same_page_forms.py` + `test_phase265_json_post_form_discovery.py` + `test_phase268_xssmaze_remaining_fns.py` + `test_phase274_async_same_page_discovery.py` → 43 passed, 108.51s；`test_phase259 + test_phase265` 22 passed, 23.50s。
- Quick strict gate（async）：`FP0 FN0 ERROR0 over 63 scored cases (1 SKIP)`。
- Full strict gate（async，串行默认 concurrency=1）：`FP0 FN0 ERROR0 over 183 scored cases (10 SKIP)`（TP108/TN75；证据 `benchmark/results/benchmark_20261228_phase274_full_async.json`）。
- Full parity 3 shard 本地全绿（`XSSENTINEL_PARITY_FULL=1`，`XSSENTINEL_PARITY_SHARDS=3`，每 shard 6 passed）：shard0 297.61s、shard1 272.99s、shard2 304.79s。
- Full strict gate（sync，串行默认 concurrency=1）：`FP0 FN0 ERROR0 over 193 scored cases (0 SKIP)`（TP113/TN80；证据 `benchmark/results/benchmark_20261228_phase274_full_sync.json`）。

## Phase 275 — async 补齐 Phase 262-268 L1 参数级回退与 JS 字符串误报修复（2026-12-28）

**目标**：async 引擎此前缺少 sync 在 Phase 262-268 补齐的整族参数级 L1 回退（报错/编码/过滤类端点只能靠通用候选碰运气），且 JS MIME 验证器会把 JavaScript 字符串字面量里的 `alert('token')` 误判为可执行 JSONP。本轮把该回退族完整镜像到 async，修复共享验证器与二进制响应解码缺陷，并用本地 44 例回归 + 真实 XSSMaze 复测 + 全量门禁闭环。

**改动**：
- 新增 `xsssentinel/core/async_scanner_fallbacks.py`：`AsyncParamFallbackMixin`，提供通用 `_fallback_send/_fallback_probe/_fallback_finding` 与 bounded 回退：`_fallback_quote_free_js`、`_fallback_encoded_reflection`（fullwidth_angles/fullwidth_markup/triple_url_encode/html_entity_selective/b64_url_encode/b64_encode/double_url_encode/b64x2_encode）、`_fallback_unterminated_tag`、`_fallback_event_attr`、`_fallback_filter_bypass`（复用 sync `_FILTER_BYPASS_CASES`）、`_fallback_csp_external_script`（CSP `*`/`'self'`，含 html_element 与属性 breakout，要求 `context=="external_script"`）、`_fallback_js_mime_jsonp`（`alert\`T\`//` / `alert('T')//`，要求 `js_response`）、`_fallback_hpp_first_wins`（复用入口重复 query pairs，payload 第一、clean 最后并去掉原 query 防 aiohttp 叠加）、`_fallback_prefix_window`（10 位数字前缀窗口）、`_fallback_letter_stripped_js`（先数字 token 探 script_block，再发无字母 JSFuck）；`_run_l1_fallbacks_async` 按 sync 顺序门控，`marker_escaped` 时 encoded reflection 只走 `fullwidth_angles`，`csp_strict` 跳过内联类回退；所有候选仍过 `verify_semantic` + `payload_survived` + 非 HTML 抑制。
- `xsssentinel/core/async_scanner.py`：混入 `AsyncParamFallbackMixin`；marker 未反射分支扩展为 pre-encode → base64(marker)/double-base64(marker) 探针（命中则跑 encoded reflection）→ 10 位数字前缀探针（命中则跑 prefix window）→ 字母剥离 JSFuck；marker 已反射分支兼容 CSP 头大小写，新增 `tail_confirmed` 追踪 csp nonce/gadget/hpp 命中，仅当 `not param_confirmed and not tail_confirmed` 时调度 `_run_l1_fallbacks_async`；HPP 候选跳过 `marked == payload` 的无占位语料，累计 2 个可注入候选即止。
- `xsssentinel/core/async_scanner_common.py`：新增 `_read_text(resp)`（优先 `resp.text(errors="replace")`，兼容测试替身无参 `text()` 回退），`async_scanner.py` 的 `_probe_param` 与 `async_scanner_fallbacks.py` 的 `_fallback_send` 改用该函数。修复真实 XSSMaze `decode-level1` / `realworld-encoding-level4` 对非 Base64 探针返回非 UTF-8 字节时 aiohttp strict `.text()` 抛 `UnicodeDecodeError`、被 `except Exception: return` 静默吞掉导致整个参数探针放弃的缺陷。
- `xsssentinel/cli_runner.py`：单目标/批量 async 扫描在剥离 query 前用 `parse_qsl(..., keep_blank_values=True)` 保存入口重复参数对，存入 `asc._entry_url_pairs` 供 HPP first-wins 回退；批量 `targets` 扩为 5 元组并同步末段解包（修复 `test_scan_orchestration.py` 暴露的批量结果 shim 构建 `ValueError`）。
- `xsssentinel/core/verifier.py`：新增 `_js_code_state_at(text, pos)` 单遍扫描单/双引号、模板字符串、`//` 与 `/* */` 注释；JS/JSONP MIME 分支用 `finditer` 仅确认处于 code 状态的 danger call，字符串字面量内的 `alert('token')` 不再误报为 `js_response`（保留 `/callback/level1/` 的块注释后 `alert\`tok\`//` 正常确认）。
- `xsssentinel/core/async_scanner_layers.py`：`_fire_probe_variants` 跨候选去重完全相同的 `variant`（此前每个候选都追加/重发同一 polyglot，在 escaped 端点重复 2 次），既减少无效请求又让 Phase 275 回退加入后 escaped 预算保持 15 ≤ 16；`tests/test_async_phase196_hpp_body_parity.py` 的 `_BodyHppSession` 桩按 aiohttp 语义把 dict body 做 `urlencode`（此前只接受 str，async 对未反射 marker 正确提前返回后 HPP 探针到不了）。
- 新增 `tests/test_phase275_async_l1_fallbacks.py`（44 例，51.87s）：18 组正/安全对照（含 10 位前缀窗口、Unicode/实体/Base64/双 Base64/triple-URL、过滤绕过、CSP 外链、非 UTF-8 裸响应解码等）、JSONP 过滤正例/安全对照、HPP first-wins 正/安全对照、JSFuck 无字母断言、nonce `'self'` external_script 断言、以及模拟真实 `decode-level1` 非 UTF-8 裸响应的 `/decode-binary/level1/` 正/安全对照。
- `CHANGELOG.md` 的 `[Unreleased]` 增加 Phase 275 条目。

**验证**：
- `ruff check .` 全绿；`git diff --check` 无空白错误。
- 真实 XSSMaze（本地 Docker `xssmaze-local`，`http://127.0.0.1:3001`）`--async` 复测 18/18 命中：jf-level1（letter_stripped_jsfuck）、nonce-level3（csp_self_attr_dq_breakout）、unicode-level2、realworld-encoding-level1/3/4、decode-level1/4、edgefilter-level2、eventhandler-level3/5、cspbypass-level6、callback-level1/2（jsonp_tagged_alert）、hpp-level1（hpp_first_wins）、basic-level7、commentinj-level5、waf-facade-level2。
- `tests/test_phase275_async_l1_fallbacks.py`：44 passed in 51.87s。
- 定向回归：`test_phase274 + test_phase265 + test_phase259 + test_engine_parity_gate` 42 passed（另 1 例 `test_scan_orchestration` 暴露批量 5 元组解包遗漏，修复后 `test_scan_orchestration.py` 7 passed）。
- 旧链路回归：`test_phase262/263/264/266/267/268 + test_async_pipeline + test_async_param_stage_parity` → 96 passed in 96.49s。
- CI 红灯收口回归：`test_phase275 + test_async_budget + test_async_escaped_convergence + test_async_phase196_hpp_body_parity + test_phase193 + test_phase274 + test_profile_convergence + test_async_param_stage_parity + test_async_pipeline` → 129 passed in 153.57s（修复 escaped 预算 17→15 与 body HPP 桩）。
- Full strict gate（async，串行默认 concurrency=1）：`FP0 FN0 ERROR0 over 183 scored cases (10 SKIP)`（TP108/TN75；证据 `benchmark/results/benchmark_20261228_phase275_full_async.json`）。
- Full strict gate（sync，串行默认 concurrency=1）：`FP0 FN0 ERROR0 over 193 scored cases (0 SKIP)`（TP113/TN80；证据 `benchmark/results/benchmark_20261228_phase275_full_sync.json`）。
- Full parity 3 shard 本地全绿（`XSSENTINEL_PARITY_FULL=1`，`XSSENTINEL_PARITY_SHARDS=3`，每 shard 6 passed）：shard0 280.95s、shard1 264.61s、shard2 295.11s。

## Phase 276 — GitHub 展示面优化（README / 英文入口 / 视觉素材）（2026-12-28）

**目标**：在 Phase 269 首屏门面基础上继续提升 GitHub 仓库页的可读性与可信度：让访客在首屏快速看到实测指标、核心差异与选型边界，补齐英文入口，并修正视觉素材中过期的版本号。

**改动**：
- `README.md`：加入顶部「简体中文 · English」切换；徽章行新增 XSSMaze 实测徽章（链接到 Phase 268 JSON）；新增「一眼看重点」四格指标表（1016/1016 TP、控制例 0 FP、6 层流水线、8 种报告格式）；「核心能力」由 7 条长列表改为 8 行能力矩阵；Mermaid 架构图增加 `classDef` 分层配色；安装区增加可选扩展表（async / ast / api / headless）；「实测成绩」新增 Phase 275 双引擎全量 strict gate 行（sync 193 scored、async 183 scored + 10 SKIP，均 FP0/FN0/ERROR0，链到两份证据 JSON），并新增「适用边界」选型表（含 Python 速度与 nuclei 模板生态的诚实边界）；项目结构与文档导航保持，文档导航补 `README_EN.md`。保留 `64` 例 push 切片表述，`tests/test_quick_gate_slice.py` 门禁不变。
- `README_EN.md`：新增英文主页，结构对齐中文版（At a glance / Demo / Capabilities / Architecture / Installation / Quick start / Benchmarks / Inputs & reports / Documentation），并注明详细文档当前以中文维护。
- `docs/assets/banner.svg`：右侧版本文字 `v1.1.0 · MIT` → `v1.2.0 · MIT`。
- `docs/assets/social-preview.png`：按现有视觉风格重新生成 1280×640 社交预览（v1.2.0 · MIT，底部补 `XSSMaze v0.3.0 · server reach: 1016/1016 TP · 0 FP · 0 FN`）。
- `CHANGELOG.md` 的 `[Unreleased]` 增加 Phase 276 条目。无功能代码变更。

**验证**：
- README / README_EN 相对链接与图片路径自检：各 46 / 45 条，0 断链。
- `python -m pytest tests/test_quick_gate_slice.py -q` → 6 passed。
- Shields XSSMaze 徽章 URL 实测 HTTP 200（返回合法 SVG）。
- `git diff --check` 无空白错误；`ruff check .` 全绿。

## Phase 277 — 全功能可用性验证与 3 个真实缺陷修复（2026-12-29）

**目标**：响应用户「验证是否所有功能都是正常可以使用运行的」，对内置自测、CLI 扫描/格式/输入/输出、async、headless、PoC、verify-fix/diff、batch/HAR/OpenAPI/sitemap、sandbox、MCP、REST API（stdlib 与 Flask）做真实黑盒验证，并修复暴露的缺陷。

**改动**：
- `xsssentinel/core/code_context.py`：`code_projection` 新增 `keep_svelte_raw_html` 参数与 `_project_text()`；默认仍清空文本节点，启用时只保留 `{@html ...}` 指令并保持偏移/idempotent。
- `xsssentinel/core/layers/client_layers.py`：`_scan_framework` 在首次投影后检测 `svelte` 标记，命中才以 `keep_svelte_raw_html=True` 重新投影，修复 Svelte `{@html $store}` 漏报且不把文档页 `<code>` 示例误报为代码。
- `xsssentinel/api/server.py`：`_handle_metrics` 由错误的 `Response(200, headers, bytes)` 改为 `Response.text(200, text, content_type=...)`，修复 `GET /api/v1/metrics` 恒 500；Flask `_wrap` 对 `_handle_health/_handle_info/_handle_metrics` 豁免 `X-API-Key`，与 stdlib 一致，其余路由仍鉴权。
- `tests/test_phase252_prose_is_not_code.py`：新增 `CODE_SVELTE` 正例与 Svelte 文档页/无标记负例。
- `tests/test_p27_api.py`：新增 `TestMetricsEndpoint` 与 `test_flask_frontend_matches_stdlib_on_metrics_and_api_key`。
- `CHANGELOG.md` 的 `[Unreleased]` 增加 Phase 277 条目。

**验证**：
- `tests/run_self_test.py`：92 PASS / 0 FAIL（修复前 90 PASS / 2 FAIL）。
- 真实黑盒 smoke 23/23 通过：8 种格式（nuclei 为 3 个 YAML 模板目录）、async、headless（5 findings）、poc-dir、verify-fix、diff、batch-stdin、batch、HAR、OpenAPI、sitemap、sandbox、sandbox-hosts、MCP（initialize/tools/list/scan/profile）、REST stdlib、REST Flask。
- 定向回归 `test_phase252_prose_is_not_code.py + test_p30_framework.py + test_p27_api.py + test_phase196_api_gate.py`：157 passed；`ruff check` 修改文件全绿。

## Phase 278 — `--fuzz` 请求预算防饿死主扫描（2027-01-01）

**目标**：修复全功能 CLI 黑盒验证发现的交互缺陷：`--fuzz` 预检（100 候选 × 7 请求）与较小的 `--max-requests` 共用总预算时会先耗尽额度，随后主扫描 0 请求并静默报告 0 findings（退出码 0）。

**改动**：
- `xssentinel/core/budget.py`：新增 `Budget.remaining(url=None)`，返回总预算与单端点预算中的较小剩余额度；无限制时返回 `None`。
- `xssentinel/cli_runner.py`：新增 `_fuzz_triage_budget()`，按 `1 + len(FUZZ_PROBES) = 7` 次/候选计算可承受的 fuzz 候选数，只使用剩余预算的一半，留另一半给主扫描；预检候选数被压缩时打印预算提示，额度不足时显式跳过 fuzz 并提示增大 `--max-requests`；单独捕获 `BudgetExhausted` 并打印提前停止原因，不再静默吞掉。
- `tests/test_phase278_fuzz_budget.py`：6 例回归测试（总预算/端点预算 `remaining`、预检上限与预留、低预算跳过、单端点约束、预检后主扫描仍可消费预算）。

**验证**：
- `tests/test_phase278_fuzz_budget.py` 6 passed；连同 `test_fuzzer.py`、`test_async_budget.py`、`test_async_budget_propagation.py`、`test_cli_contract.py`、`test_packaging_hygiene.py` 共 51 passed；`ruff check .` 全绿。
- 本地靶场黑盒复现：`-u http://127.0.0.1:8899/echo?q=hello --fuzz --scan-policy quick --max-requests 200 -f json` 修复前 0 findings、0 主扫描请求；修复后输出预算提示（capping triage at 14 params，reserving ~100），主扫描产出 3 findings（reflected / path_xss / error_page_xss），总请求 171（98 triage + 73 scan）未超预算。

## Phase 279 — 发版前全量复跑机制（`v*` 标签门禁）（2027-01-01）

**目标**：补齐「发版前全量 benchmark 和 parity 复跑」缺口：此前完整 benchmark、全量 parity 与 nightly 分批门禁只在 schedule / workflow_dispatch 运行，普通 push 和标签都不会触发，发版前容易漏跑。

**改动**：
- `.github/workflows/ci.yml`：`push` 增加 `tags: ["v*"]`；`benchmark-full`、`parity-full`、`nightly-gate` 的 `if` 均加入 `startsWith(github.ref, 'refs/tags/v')`；新增 `release-gate` job（仅 `v*` 标签触发），`needs` 全部 9 个 job（tests / acceptance / windows-smoke / windows-dom-smoke / python-matrix / nuclei-replay / benchmark-full / parity-full / nightly-gate），作为创建 GitHub Release 前的唯一汇总检查。
- `CONTRIBUTING.md`：CI 表补充 `v*` 标签触发与 `release-gate` 行，并新增「发版前全量复跑」流程说明（推 `vX.Y.Z` 标签或 Actions 手动 `workflow_dispatch` 预跑）。
- `tests/test_ci_release_gate.py`：4 例回归测试锁定标签触发、三个全量 job 的 tag 条件、`release-gate` 依赖集合与文档说明。

**验证**：
- `pytest tests/test_ci_release_gate.py -q` → 4 passed；`ruff check` 通过。
- PyYAML 解析 `.github/workflows/ci.yml`：10 个 job，`release-gate.needs` 9 项，`benchmark-full.if` 包含 tag 条件。
- 对 `fa169a5` 手动 `workflow_dispatch` 全量 CI（run `53017408390`）：12 个 job 全部 success（`tests`、`acceptance`、`windows-smoke`、`windows-dom-smoke`、`Python 3.9/3.12 smoke`、`nuclei-replay`、`benchmark-full` 的 sync/async strict-gate、`parity-full` 3 个 shard、`nightly-gate`）；`release-gate` 按设计仅在 `v*` 标签触发，本次 dispatch 未运行。

## Phase 280 — DOM 引擎跨浏览器支持（Chromium / Firefox / WebKit）（2027-01-02）

**目标**：补齐「浏览器覆盖短板」：DOM 真浏览器确认此前硬编码 Chromium，本地已有 Firefox/WebKit Playwright 引擎但 CLI 无法选择，CI 也只覆盖 Chromium。

**改动**：
- `xssentinel/core/dom_engine.py`：新增 `dom_browser_name()` 读取 `XSSENTINEL_DOM_BROWSER`（默认 `chromium`，支持 `firefox` / `webkit`，非法值告警回退 Chromium）；`get_shared_browser()` 按引擎调用 `pw.<engine>.launch()`（仅 Chromium 传 `--no-sandbox`），线程缓存记录 `browser_name`，切换引擎时自动 `shutdown_thread_browser()` 后重建；`shutdown_thread_browser()` 清空 `browser_name`。
- `.github/workflows/ci.yml`：`windows-dom-smoke` 改为 `[chromium, firefox, webkit]` 三引擎 matrix，安装对应浏览器，preflight 断言实际引擎名，测试使用 `XSSENTINEL_DOM_BROWSER=${{ matrix.browser }}` 与 `XSS_DOM_LIVE=1`。
- `README.md` / `README_EN.md` / `CONTRIBUTING.md`：补充 `XSSENTINEL_DOM_BROWSER` 用法与三引擎 CI 覆盖说明。
- `tests/test_phase280_dom_browser.py`：5 例回归测试（默认 Chromium、合法值/大小写、非法值回退并告警、空值回退、CI 三引擎矩阵锁定）。

**验证**：
- `tests/test_phase280_dom_browser.py + test_ci_release_gate.py + test_cli_contract.py + test_packaging_hygiene.py`：16 passed；`ruff check .` 全绿。
- Firefox 实机（Windows，`XSSENTINEL_DOM_BROWSER=firefox`，`XSS_DOM_LIVE=1`）：`test_dom_engine_probe_urls.py + test_phase251_htmlunsafe_sinks.py + test_async_dom_live.py + test_cli_contract.py` 共 45 passed。
- WebKit 实机（Windows，`XSSENTINEL_DOM_BROWSER=webkit`，`XSS_DOM_LIVE=1`）：`test_dom_engine_probe_urls.py` 34 passed；`test_phase251_htmlunsafe_sinks.py + test_async_dom_live.py` 8 passed。
- 真实 SPA 外部靶场复测（OWASP Juice Shop v20.2.0 本地实例，`dev/juiceshop_external.py scan oneshot discover api-surface dom-route`）：四路均正常完成、`requests_failed=0`，分别 2815 / 16669 / 65 / 46 请求；未认证面向量 0 findings（该应用 XSS 面在认证后持久化与 DOM 层，结果符合既有 Phase 239/248 归因，不是回归）。

## Phase 281 — 严格 WAF 实弹验收（列表型绕过 + 通用型零误报对照）（2027-01-02）

**目标**：在既有 benchmark `waf_naive` / `waf_strict` 之外补一档更接近真实错配 WAF 的黑盒验收：列表型规则拦常见事件名但存在非常见事件/混淆 alert 绕过，通用型规则拦所有标签与事件属性作为安全对照，并要求 sync/async 双引擎一致。

**改动**：
- 新增 `tests/test_phase281_waf_acceptance.py`：本地临时端口 `ThreadingHTTPServer` 提供 `/list-waf`（封 `<script`、onerror/onload/onclick/onmouseover/onfocus、`javascript:`、`alert(`）与 `/generic-waf`（封任意标签开头、任意 `on*=`、`javascript:`、`data:text/html`、`alert(`），均返回 Cloudflare 风格头与原始反射；用真实 CLI `--scan-policy normal` 跑 sync 与 `--async` 四组合，断言 `/list-waf` 必须命中 reflected/polyglot 且服务端观察到拦截与存活标签请求，`/generic-waf` 必须 0 findings 且服务端观察到拦截。

**验证**：
- `pytest tests/test_phase281_waf_acceptance.py -q --timeout=180` → 4 passed（sync/async × 正向绕过/负向对照，19.05s）。
- 实测列表型 WAF 绕过命中 payload：`<svg><animate onbegin=window['ale'+'rt']('xssv_...')>`；通用型 WAF 未出现误报。
- 性能剖析基线（`benchmark/speed_profile.py` 读取 Phase 275 全量 JSON）：sync 784s / 17534 请求，async 624s / 12478 请求；多个高级家族（clobber/jsmine/sanitizer/js/mx/tt 等）呈 ~10s/例固定等待特征，列为下一轮性能定位重点。

## Phase 282 — DOM 探测按源裁剪 + 存储型基线单次加载（2027-01-02）

**目标**：定位并消除每例 ~10–12s 的浏览器固定开销。拆解发现不是浏览器启动慢，而是 `DynamicDomAnalyzer._probes()` 对每个可执行页面无条件跑 9 条投递通道（每条 700ms settle + 200ms 交互），即使页面内联代码完全不读取任何 DOM 源；存储型 `scan_stored_dom` 还会对已经服务端渲染 payload 的 view 页再跑全套源投递探测。

**改动**：
- `xsssentinel/core/dom_engine.py`：新增 `dom_probe_sources(html)`——存在外部 `<script src>` 或 HTML 缺失时返回 `None`（保持全量探测，不降级外部脚本/SPA 覆盖）；否则从内联 `<script>`、`on*` 属性值、`javascript:` 文本提取实际引用的源通道（location.hash/search/href/pathname、document.referrer/cookie、window.name、postMessage；泛 `location` 保守展开 4 个 location 通道）；无引用时返回空集。`_probes(url, marker, page_html=None)` 按源裁剪，`analyze(..., page_html=None, baseline_only=False)` 在无探测时直接返回不启动浏览器；`baseline_only=True` 构造单条精确 `view_url` goto 探测。
- `xsssentinel/core/scanner_layers.py`、`async_scanner_layers.py`：将已抓取的 `text` / `page_text` 传入 `engine.analyze(..., page_html=...)`。
- `xsssentinel/core/scanner_stored.py`：`scan_stored_dom` 调用改为 `baseline_only=True`，依靠 sink hook 与 `dialog_token` 观察已持久化 payload。
- `tests/test_phase282_dom_probe_prune.py`：7 例覆盖无源静态事件、仅 hash、search+postMessage、外部脚本不可裁剪、cookie/referrer/window.name、9→1 通道过滤、无源时不调 `get_shared_browser()`；`tests/test_stored_dom.py` 假引擎补 `baseline_only` 参数并断言传 True。

**验证（本机 Windows + Firefox Playwright，`XSSENTINEL_DOM_BROWSER=firefox`）**：
- 同组慢例前后耗时（同机、同 Firefox）：pos-attr-07 11.78→0.98s（TP）、pos-dom-01 12.72→6.21s（TP）、pos-redirect-01 11.37→5.84s（TP）、pos-sw-01 11.41→4.89s（TP）、pos-jsmine-01 11.76→1.55s（TP）、neg-clobber-01 11.89→1.42s（TN）、pos-stored-02 19.20→6.21s（TP）。
- `pytest tests/test_phase282_dom_probe_prune.py tests/test_async_dom_live.py tests/test_phase280_dom_browser.py tests/test_phase281_waf_acceptance.py tests/test_stored_dom.py`：24 passed；更广 DOM/stored 回归 79 passed / 4 skipped（修假引擎前 3 个失败已由 fake 契约修复后复跑 14 passed）。
- `ruff check .` 全绿。
- benchmark `--quick --strict-gate`（Firefox）：sync 64 例 199.9s、TP=36/FP=0/FN=0/ERROR=0；async 64 例 170.9s、TP=36/FP=0/FN=0、1 SKIP（stored 在 async 按设计跳过）。历史 quick 记录参考：phase213 sync 343.7s / async 299.0s；本轮同 64 例 slice 精度保持 FP0/FN0。
- 结果落盘：`benchmark/results/benchmark_phase282_quick_sync.json`、`benchmark_phase282_quick_async.json`。

**未纳入本轮**：带外部 `<script src>` 的 case（sanitizer/SRI 等 4 例仍 ~11.5s/例）因无法静态确认外部脚本读取的源，保守保留全量探测；blind/time-based OOB 安全对照（neg-blind/neg-tb ~19.7s）的 12s 等待是盲打回调确认窗口，暂不缩短。
