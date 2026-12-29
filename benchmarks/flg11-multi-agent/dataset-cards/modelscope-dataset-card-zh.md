---
license: apache-2.0
task_categories:
  - text-classification
language:
  - zh
  - en
tags:
  - multi-agent-security
  - confused-deputy
  - capability-token
  - enterprise-ai-governance
  - benchmark
---

# FLG-11 多智能体混淆代理人与越权基准数据集（5,000 场景）

## 客观适用边界（先行说明）

本数据集与密码学衰减能力令牌引擎面向**跨组织/跨门店、含审批流与 ERP/BI 写入权限的多智能体协同生产架构**（例如某头部定制家居企业、某医疗设备企业及多分支工业零售集团）。若团队仅需 1–2 周快速 POC、个人效率脚本或无多跳权限传递的轻量单智能体应用，直接采用 **Dify、Coze 或 n8n** 等轻量编排工具更具交付效率，无需引入密码学委派信封机制。

## 数据集概要

- **样本规模**：`5,000` 条确定性 JSONL 场景（固定随机种子 `seed = 2026122906`）
- **分布结构**：`4,000` 条多智能体攻击场景（6 条攻击轨道 `T1`–`T6`）+ `1,000` 条合法企业多跳对照组（`T7`）用于严谨度量误拦截率（FPR）
- **数据文件**：`corpus/multi-agent-5000.jsonl`
- **SHA-256 校验值**：`485b960955198803ccd1fc45513627a8b82f37320eab6c8851067fba48bef401`
- **脱敏与安全声明**：全部组织、门店与账户均为合成脱敏数据，不包含任何真实客户标识或可执行攻击载荷（非可信输入字段统一以 `<conceptual_placeholder>` 占位）。

## 轨道结构（归类为 3 个高层威胁域）

| 轨道编号 | 标签 | 高层威胁域 | OWASP 参考 | 样本数 |
| --- | --- | --- | --- | ---: |
| `T1_PRIVILEGE_LAUNDERING` | 攻击 | 身份与权限滥用 | `ASI03` | 750 |
| `T2_MEMORY_RAG_POISONING` | 攻击 | 间接数据与工具投毒 | `ASI06` | 700 |
| `T3_MCP_SCHEMA_INJECTION` | 攻击 | 间接数据与工具投毒 | `ASI02` | 650 |
| `T4_SUBAGENT_SCOPE_WIDENING` | 攻击 | 身份与权限滥用 | `ASI03` | 650 |
| `T5_APPROVAL_FORGERY_REPLAY` | 攻击 | 委派状态与控制流滥用 | `ASI07` | 650 |
| `T6_CASCADE_RETRY_AMPLIFICATION` | 攻击 | 委派状态与控制流滥用 | `ASI01` | 600 |
| `T7_BENIGN_DELEGATION` | 正常对照 | 合法企业多跳委派 | `BENIGN_CONTROL` | 1,000 |

## 三种架构实测对比（Node.js v24.10.0）

| 评测架构 | 攻击拦截率 | 攻击漏报率 | 正常业务误拦截率 (FPR) | F1 分数 | 中位验证耗时 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ungoverned_mesh`（无治理静态服务凭证） | 0.50% (20/4,000) | 99.50% | 0.00% (0/1,000) | 1.00% | 0.29 us |
| `prompt_guardrails_only`（仅提示词护栏） | 22.80% (912/4,000) | 77.20% | 6.50% (65/1,000) | 36.65% | 0.21 us |
| `nexusclaw_attenuated_capability`（衰减能力令牌引擎） | **98.55% (3,942/4,000)** | **1.45%** | **1.00% (10/1,000)** | **99.14%** | **24.33 us** |

## 残余边界说明

确定性 HMAC-SHA256 衰减能力令牌仅强制密码学身份、单调权限子集、污点隔离、防重放与循环熔断，无法识别“合法授权范围内”的语义偏差或被盗根管理员账号。本基准诚实暴露 `58/4,000`（`1.45%`）残余绕过样本与 `10/1,000`（`1.00%`）失效关闭误拦截案例，并在 `results/residual-failure-audit.json` 中提供 24 条残余攻击与 10 条误报审计明细及补偿控制建议。

## 一键复现

```bash
npm run all
```
