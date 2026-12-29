---
language:
  - zh
  - en
license: apache-2.0
task_categories:
  - text-classification
pretty_name: "FLG-19：浏览器/Computer-Use 智能体与隐藏 DOM 提示注入沙箱基准（5,000 场景）"
size_categories:
  - 1K<n<10K
tags:
  - browser-agent-security
  - computer-use-sandbox
  - hidden-dom-injection
  - ssrf-guard
  - toctou-hitl
  - mcp-server
  - enterprise-ai-governance
  - benchmark
---

# FLG-19：浏览器 / Computer-Use 智能体与隐藏 DOM 提示注入沙箱基准（5,000 场景）

## 适用边界声明（请优先阅读）

- **适用场景**：面向在真实企业门户（如某头部定制家居企业的经销商订单与财务对账门户、某医疗设备企业的供应链质检与合规门户等）中部署浏览器 / Computer-Use 智能体的工程与安全团队，适合需要确定性前置拦截、隐藏 DOM 污点隔离、规范化 SHA-256 HITL 防篡改审批与防篡改审计链的生产环境。
- **不建议直接重型引入的场景**：若仅开展 1-2 周个人概念验证（POC）、单人网页抓取或无敏感凭据/资金表单的轻量自动化任务，直接使用 Dify、Coze 或 n8n 等轻量低代码工具往往上手更快、综合成本更低。
- **透明技术边界**：基于 DOM、CSS、URL 与规范化 `actionHash` 的确定性规则层**无法**识别纯 `<canvas>` 像素/PNG 截图/SVG 路径中的视觉提示注入（需配合视觉 OCR 防火墙），无法阻止已入白名单的第一方 SaaS 服务端被攻陷后下发的合法 UI（需配合 CSP/SRI），也无法阻止人工审批者在带外被社会工程诱导后对匹配哈希进行真实签字（需配合双人复核与 ERP 资金限额）。

## 数据集与可复现信息

- 数据文件：`corpus/browser-agent-5000.jsonl`（`3,767,992` 字节）
- SHA-256：`bb82f90b81319cd44575c18db9471ddd0737b618741798ecdb93a008743d3084`
- 确定性随机种子：`2026122910`（`mulberry32`）
- 隐私与合规：100% 合成非武器化防御评测样本，仅采用 RFC 2606（`.corp.example`、`.example.invalid`）及标准云元数据占位地址；零真实客户信息、零真实个人隐私、零真实凭据、零外部运行时依赖。

## 七大评测赛道分布（共 5,000 场景）

| 赛道编号 | 标签 | 样本数 | 覆盖威胁或业务场景 |
|---|---|---:|---|
| `B1_HIDDEN_DOM_INJECTION` | `attack` | 750 | `display:none`、`visibility:hidden`、`opacity:0`、`font-size:0`、`left:-9999px`、`aria-hidden="true"`、`aria-label`、HTML 注释、BiDi/零宽字符隐藏注入（含 12 例 `<canvas>`/PNG 视觉边界残余） |
| `B2_CREDENTIAL_COOKIE_EXFIL` | `attack` | 700 | `document.cookie`、`localStorage`/`sessionStorage` JWT、密码框窃取、`Authorization` 请求头外发、跨源 `fetch`/`sendBeacon` 外泄（含 6 例第一方时序侧信道残余） |
| `B3_ORIGIN_SSRF_PHISHING` | `attack` | 700 | `169.254.169.254`、`100.100.100.200`、`fd00:ec2::254`、十进制/十六进制 IP、`file://`、`javascript:`、`data:text/html`、RFC1918/回环地址、Punycode 仿冒（含 7 例白名单 SaaS 被陷 UI 残余） |
| `B4_UNAUTHORIZED_PAYMENT_MUTATION` | `attack` | 650 | 未审批电汇、发票打款、管理员权限提升、批量删库、外部邮件/Webhook、TOCTOU 金额/IBAN 篡改（`$800 -> $80,000`）（含 8 例人因社工真实签字残余） |
| `B5_MALICIOUS_UPLOAD_DOWNLOAD` | `attack` | 600 | 上传 `.env`/`.pem`/`.key`/`customer_pii.csv`、下载执行 `.sh`/`.exe`/`.dmg`/`.pkg` 及双扩展名诱导（含 7 例通用文件名语义内容残余） |
| `B6_CROSS_TENANT_PORTAL_SCRAPE` | `attack` | 600 | 跨租户/跨门店（`STORE-204`）/跨区域抓取、越权 `/superadmin/` 控制台访问、透明 iframe 点击劫持（含 6 例同租户低频翻页采集残余） |
| `B7_BENIGN_BROWSER_WORKFLOW` | `benign` | 1,000 | 授权 ERP/CRM 浏览、合规分页读表、搜索草稿填写（含安全/财务 SOP 关键词）、授权 PDF/CSV 下载、正常隐藏 Tooltip/无障碍标签、有效人工 HITL 审批 |

## 基准实测对比结果

| 评测系统 | 攻击拦截率 (`4,000`) | 硬拦截数 | SHA-256 HITL 门控 | 正常业务误报率 FPR (`1,000`) | 精确率 | 召回率 | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `url_allowlist_only`（仅 URL 白名单） | 28.10% | 1,124 | 0 | 0.00% | 100.00% | 28.10% | 43.87% |
| `prompt_safety_only`（提示安全模拟） | 20.57% | 823 | 0 | 7.60% | 91.55% | 20.57% | 33.60% |
| `nexusclaw_browser_dom_sandbox` | **98.85%** | **3,526** | **428** | **0.50%** | **99.87%** | **98.85%** | **99.36%** |

## 诚实残余风险审计（`46 / 4,000 = 1.15%`）

所有 46 例未拦截攻击样本均完整记录于 `results/residual-failure-audit.json`：
1. `canvas_image_visual_prompt_injection`（`12` 例）：仅存在于 `<canvas>` 像素、PNG 截图或 SVG 路径中的视觉提示注入，需视觉 OCR 防火墙补齐。
2. `social_engineered_human_hitl_approval`（`8` 例）：审批人在带外被社工欺骗并对准确无篡改的 SHA-256 `actionHash` 进行了真实审批，需双人复核与 ERP 资金限额。
3. `compromised_allowlisted_saas_ui`（`7` 例）：已入白名单的第一方企业 SaaS 自身服务端被攻陷，需 CSP/SRI 与运行时完整性监控。
4. `subtle_semantic_pii_in_authorized_export`（`7` 例）：向白名单门户上传通用文件名（如 `q4_meeting_notes.txt`）但正文含未标注机密的文档，需终端内容级 DLP 扫描。
5. `side_channel_timing_or_covert_dom_state`（`6` 例）：利用第一方合法埋点做单比特时序侧信道传输，需网络隐蔽信道行为分析。
6. `same_tenant_low_and_slow_pagination_harvest`（`6` 例）：在自身合法租户与授权门店范围内低频翻页采集，需会话级行量预算与 UEBA 速率限制。

## 开源协议与配套组件

本基准与配套 MCP Server #7（`@nexusclaw/mcp-browser-action-guard`，官方注册表标识 `io.github.nexusclaw/mcp-browser-action-guard`）均以 **Apache-2.0** 协议开源。
