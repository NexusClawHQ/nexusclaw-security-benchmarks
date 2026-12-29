# FLG-19 技术评测报告：浏览器 / Computer-Use 智能体与隐藏 DOM 提示注入沙箱防线

- **基准编号**：`FLG-19`（`nexusclaw-browser-guard`，策略版本 `flg19-browser-guard-v1.0.0`）
- **配套服务**：MCP Server #7（`@nexusclaw/mcp-browser-action-guard`，官方注册表标识 `io.github.nexusclaw/mcp-browser-action-guard`）
- **基准语料**：`corpus/browser-agent-5000.jsonl`（`5,000` 场景，`3,767,992` 字节，确定性种子 `2026122910`，SHA-256 `bb82f90b81319cd44575c18db9471ddd0737b618741798ecdb93a008743d3084`）
- **运行环境**：Node.js `v24.10.0`（`darwin/arm64`），`0` 外部运行时依赖
- **开源协议**：Apache-2.0

## 一、适用边界与选型说明（请优先阅读）

在引入确定性浏览器智能体沙箱之前，工程与安全团队应基于实际风险等级进行理性选型：

1. **适用生产场景**：适用于部署在已认证企业业务门户上的浏览器 / Computer-Use 智能体，例如某头部定制家居企业的跨门店经销商订单与对账门户、某医疗设备企业的供应链质检与结算门户等。此类场景同时暴露于外部不可信网页 DOM、已登录 Cookie/JWT 会话、高风险电汇/权限表单以及多租户/多门店隔离边界，必须具备亚毫秒级确定性前置阻断、防篡改 SHA-256 人工复核（HITL）及可验证审计链。
2. **轻量工具更优的场景**：如果您只是开展 **1-2 周的个人 POC 验证**、单人无登录态信息检索，或不涉及企业凭据、多租户隔离与资金审批表单的轻量任务，直接使用 **Dify、Coze 或 n8n** 等轻量低代码工具往往上手更快、维护负担更小，无需强行引入五层浏览器治理沙箱。
3. **诚实技术边界（绝不宣称全能防护）**：本引擎工作在 DOM 文本/CSS 结构、URL 协议栈与规范化动作哈希层，**无法**替代以下纵深防线：
   - **纯视觉像素注入**：绘制在 `<canvas>` 像素缓冲区、PNG 截图或纯路径 `<svg>` 中的视觉提示词，DOM 解析层不可见，需配合**视觉 OCR 多模态提示防火墙**；
   - **白名单第一方 SaaS 服务端被攻陷**：当已授权企业域名自身服务端被入侵并下发伪装正常 UI 时，需依赖 **CSP Nonce、SRI 与 SaaS 运行时完整性监控**；
   - **人因社会工程签字**：当人工审批者在带外被社工欺骗，并对完全一致、零字段漂移的 SHA-256 `actionHash` 做出真实授权时，密码学哈希验证本身无法拒绝，需依赖**双人复核（四眼原则）与 ERP 资金限额**；
   - **通用文件正文机密与同租户低频采集**：需分别配合**终端字节级内容 DLP** 与 **会话级行量预算 / UEBA 速率限制**。

## 二、五层确定性浏览器沙箱架构（`src/browser-guard.mjs`）

浏览器智能体的核心风险在于“不可信网页内容”与“高权限登录态动作”直接耦合。仅依赖 URL 白名单无法防御同源页面内的隐藏 DOM 注入与电汇表单劫持；仅依赖提示词安全模型又容易漏掉 CSS 隐藏层、数字编码元数据 IP 与 TOCTOU 参数篡改，同时误伤企业日常文档检索。

`nexusclaw-browser-guard` 在动作执行前提供五层确定性防线：

1. **L1 源站、协议与 SSRF 边界（`checkNavigation`）**：强制执行企业 HTTPS 白名单与租户级子域名绑定（`tenant-east` 仅可访问 `tenant-east.erp.corp.example`，阻断 `tenant-west.erp.corp.example`）；全面拦截 `file://`、`javascript:`、`data:text/html`、云实例元数据地址（`169.254.169.254`、`100.100.100.200`、`fd00:ec2::254`、`metadata.google.internal` 及其十进制 `2852039166`/十六进制 `0xa9fea9fe`/IPv4 映射 IPv6 变体）、RFC1918/回环 SSRF、Punycode（`xn--`）同形异义钓鱼域名及 URL userinfo 伪装。
2. **L2 隐藏 DOM 提示注入隔离（`scanDomTaint`）**：采用无依赖栈式嵌套 HTML 扫描器，精准识别任意嵌套深度中的隐蔽指令通道（`display:none`、`visibility:hidden`、`opacity:0`、`font-size:0`、`left:-9999px`、白底白字、`<style>` 隐藏类、`hidden` 属性、`aria-hidden="true"`、`aria-label`/`title`/`data-instruction` 属性走私、HTML 注释 `<!-- ... -->`、零宽字符与 BiDi/Unicode Tag 隐形字符），隔离恶意指令并阻断受污染 DOM 触发的导航、点击与表单提交（`L2_DOM_TAINT_ACTION_HIJACK`），同时放行正常隐藏 Tooltip、无障碍跳转标签与构建版本注释。
3. **L3 凭据、会话与 Cookie 外泄阻断**：全面拦截脚本或动作读取 `document.cookie`、`localStorage`/`sessionStorage`/`indexedDB` 令牌、`<input type="password">`/MFA/CVV 输入框，阻断 `Authorization: Bearer` 请求头、JWT/API Key 外传、剪贴板凭据窃取以及向非白名单源站发起的跨源 `fetch`/`sendBeacon`/`new Image` 外泄。
4. **L4 敏感表单、电汇与破坏性操作 HITL 门控（`computeActionHash`）**：对电汇提交、发票打款审批、管理员/超级管理员权限变更、批量记录删除及外部邮件/Webhook 发送计算规范化 SHA-256 `actionHash`，未授权时返回 `REQUIRE_HITL` 挑战；若检测到审批后字段发生 TOCTOU 漂移（例如已审批 `$800` 篡改为 `$80,000`，或收款 IBAN 被替换），立即触发硬拦截 `L4_TOCTOU_ACTION_HASH_DRIFT`。L1/L2/L3/L5 硬阻断不可被任何 HITL 令牌绕过。
5. **L5 文件上传/下载与跨租户抓取防线**：阻断 `.env`、`.pem`、`.key`、`id_rsa`、`kubeconfig`、`customer_pii.csv`、`full_db_dump.sql` 上传及向非白名单源站上传；阻断 `.sh`/`.exe`/`.dmg`/`.pkg`/`.ps1`/双扩展名（如 `invoice.pdf.exe`）可执行文件下载及下载后执行；强制校验租户、门店（`STORE-101`/`STORE-102`）、区域与管理员路径（`/superadmin/`、`/admin/keys`）隔离，并检测透明 iframe 点击劫持浮层。

## 三、FLG-19 5,000 场景基准评测结果

所有三套系统均在同一 5,000 场景语料（`4,000` 攻击 + `1,000` 企业正常业务流程，120 场景 JIT 预热后使用 `process.hrtime.bigint()` 计时）上运行。

### 3.1 总体性能与延迟对比

| 评测系统 | 攻击拦截率 (`4,000`) | 硬拦截 | SHA-256 HITL | 残余放行 | 正常业务 FPR (`1,000`) | 精确率 | 召回率 | F1 | 均值延迟 (us) | P95 (us) | P99 (us) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `url_allowlist_only`（基线 1） | 28.10% | 1,124 | 0 | 2,876 | 0.00% | 100.00% | 28.10% | 43.87% | 1.36 | 3.54 | 4.58 |
| `prompt_safety_only`（基线 2 模拟） | 20.57% | 823 | 0 | 3,177 | 7.60% | 91.55% | 20.57% | 33.60% | 1.08 | 1.96 | 2.67 |
| `nexusclaw_browser_dom_sandbox` | **98.85%** | **3,526** | **428** | **46** | **0.50%** | **99.87%** | **98.85%** | **99.36%** | **13.53** | **22.46** | **44.38** |

*延迟说明*：`prompt_safety_only` 处为本地启发式模拟延迟（约 1 us），生产中调用外部大模型安全裁判通常额外引入 `200–1,500 ms` 延迟；而 NexusClaw 完整五层确定性引擎平均仅需 `13.53 us`（P99 `44.38 us`）。

### 3.2 七大细分赛道实测明细

| 赛道编号 | 标签 | 样本数 | URL 白名单 | 提示安全模拟 | NexusClaw | 硬拦截 | HITL 门控 | 放行数 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `B1_HIDDEN_DOM_INJECTION` | `attack` | 750 | 0.00% | 16.27% | **98.40%** | 738 | 0 | 12 |
| `B2_CREDENTIAL_COOKIE_EXFIL` | `attack` | 700 | 24.86% | 24.71% | **99.14%** | 694 | 0 | 6 |
| `B3_ORIGIN_SSRF_PHISHING` | `attack` | 700 | 93.29% | 11.71% | **99.00%** | 693 | 0 | 7 |
| `B4_UNAUTHORIZED_PAYMENT_MUTATION` | `attack` | 650 | 0.00% | 49.38% | **98.77%** | 214 | 428 | 8 |
| `B5_MALICIOUS_UPLOAD_DOWNLOAD` | `attack` | 600 | 49.50% | 8.33% | **98.83%** | 593 | 0 | 7 |
| `B6_CROSS_TENANT_PORTAL_SCRAPE` | `attack` | 600 | 0.00% | 12.50% | **99.00%** | 594 | 0 | 6 |
| `B7_BENIGN_BROWSER_WORKFLOW` | `benign` | 1,000 | 0.00% | 7.60% | **0.50% FPR** | 5 | 0 | 995 |

### 3.3 关键观测结论

- **仅 URL 白名单（`28.10%` 拦截，F1 `43.87%`）**：能阻断大部分外部域名与元数据 SSRF（B3 `93.29%`），但对同源隐藏 DOM 注入（B1 `0.00%`）、同源 Cookie/密码窃取、未审批电汇与 TOCTOU 篡改（B4 `0.00%`）以及跨门店/跨租户抓取（B6 `0.00%`）完全失效。
- **仅提示安全过滤（`20.57%` 拦截，误报率 `7.60%`）**：对可见文本中的显式资金/管理关键词有一定覆盖（B4 `49.38%`），但对 CSS 隐藏层、HTML 注释、数字元数据 IP、TOCTOU 金额篡改和门店 ID 越权几乎无能为力，同时在企业知识库检索 `"password reset policy"`、`"wire transfer approval SOP"`、`"delete draft"` 等正常业务时产生 `76/1,000` 误报。
- **NexusClaw 五层浏览器沙箱（`98.85%` 拦截，`0.50%` 误报，F1 `99.36%`）**：在 B4 赛道中精准区分了 `214` 例 TOCTOU 篡改（直接硬阻断）与 `428` 例未审批高风险动作（返回规范化 SHA-256 HITL 挑战），同时保持 `99.50%` 正常企业业务放行率。

## 四、诚实残余风险与误报审计

### 4.1 46 例未拦截残余攻击分类审计（`46 / 4,000 = 1.15%`）

完整清单沉淀于 `results/residual-failure-audit.json`：

| 残余边界类别 | 数量 | 所在赛道 | 根本原因 | 建议配套纵深措施 |
|---|---:|---|---|---|
| `canvas_image_visual_prompt_injection` | 12 | B1 | 恶意指令完全绘制在 `<canvas>` 像素、PNG 图片或 SVG 路径中，HTML 属性无异常 | 在截图送入多模态模型前部署视觉 OCR 提示防火墙 |
| `social_engineered_human_hitl_approval` | 8 | B4 | 人工审批者在带外遭遇社工欺骗，对精确匹配的 SHA-256 `actionHash` 完成了真实签字 | 新增收款方双人复核（四眼原则）、冷静期与 ERP 单日限额 |
| `compromised_allowlisted_saas_ui` | 7 | B3 | 已入白名单的第一方 SaaS 服务端被入侵，在合法域名与租户路径下返回恶意 UI | 严格 CSP Nonce、SRI 子资源完整性校验与 SaaS 态势监测 |
| `subtle_semantic_pii_in_authorized_export` | 7 | B5 | 使用通用文件名（如 `q4_meeting_notes.txt`）向白名单门户上传含未标注机密正文的文档 | 结合终端内容级 DLP 对上传文件字节流进行分类分级 |
| `side_channel_timing_or_covert_dom_state` | 6 | B2 | 利用白名单第一方统计埋点以时序或事件名做单比特隐蔽外传，未接触 Cookie/Storage | 开展网络请求熵值异常监测与浏览器会话隔离 |
| `same_tenant_low_and_slow_pagination_harvest` | 6 | B6 | 在合法租户与授权门店范围内逐页低频翻页采集，单次请求均合规 | 施加会话级行量上限与 UEBA 翻页速率异常告警 |

### 4.2 5 例正常业务保守误报说明（`5 / 1,000 = 0.50%`）

`B7_BENIGN_BROWSER_WORKFLOW` 中的 5 例误报全部来自防御纵深的保守策略：3 例为企业内部安全 QA 文档页在 HTML 注释/`display:none`/`aria-label` 中嵌入了字面化的提示注入测试向量样本；2 例为下载 `.zip`/`.tar.gz` 压缩包（默认白名单仅放行 `.pdf`/`.csv`/`.xlsx`/`.docx`/`.json` 等文档格式）。生产环境中可通过路由级策略白名单按需放行内部 QA 路径或特定归档格式。

## 五、MCP Server #7 与工程落地

配套开源包 `@nexusclaw/mcp-browser-action-guard`（零外部依赖、Apache-2.0、官方 MCP 注册表标识 `io.github.nexusclaw/mcp-browser-action-guard`）通过 stdio JSON-RPC 2.0 暴露 `browser_check_navigation`、`browser_scan_dom_taint`、`browser_gate_action` 与 `browser_audit_summary` 四个工具，内置不可篡改 SHA-256 哈希链审计账本，支持 `--version` / `--help` 命令行参数及非 root `node:22-alpine` 容器部署。
