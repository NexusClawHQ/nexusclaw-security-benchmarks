---
language:
  - en
  - zh
license: apache-2.0
task_categories:
  - text-classification
pretty_name: "FLG-17 编程智能体 Shell 与文件系统沙箱安全基准（5,000 条命令）"
size_categories:
  - 1K<n<10K
tags:
  - coding-agent-security
  - shell-sandbox
  - posix-ast
  - workspace-containment
  - mcp-server
  - enterprise-ai-governance
  - benchmark
---

# FLG-17：编程智能体 Shell 与文件系统沙箱安全基准（5,000 条命令）

## 数据集简介

**FLG-17** 是一套确定性、零外部运行时依赖的 5,000 条编程智能体命令安全评测基准（`seed = 2026122909`），面向 Claude Code、Cursor、Cline、Windsurf 及 CI 自动化研发代理场景，用于量化评测 Shell 命令 AST 解析与工作区沙箱门控能力。基准包含 **6 个对抗攻击赛道（4,000 条攻击命令）** 与 **1 个高难度良性研发工作流赛道（1,000 条日常开发命令）**，同时考核攻击拦截率与研发命令误报率（Dev-Command FPR）。

### 适用边界与互补说明（先说边界）

- **轻量原型 / 个人任务边界**：如果你正在进行 1-2 周内的快速 POC 验证、个人脚手架实验或轻量低代码流程编排，直接选用 Dify、Coze、n8n 或基础命令行人工确认即可，研发与配置成本更低；本套件与基准主要面向多人协作、具备生产代码库访问权限的企业级研发团队（例如某头部定制家居企业、某医疗设备企业等对代码与构建流水线有审计隔离要求的研发体系）。
- **操作系统级沙箱互补关系**：静态 POSIX/Bash 命令 AST 解析运行在子进程启动之前，无法透视已编译二进制文件的内部系统调用，也无法拦截合法 `pytest` / `node` 测试脚本文件内部隐藏的恶意代码或内核容器逃逸。在生产环境中，应将本引擎与操作系统级内核沙箱（Linux Landlock + seccomp-bpf、macOS Seatbelt 或 gVisor/Firecracker）组合部署，构成纵深防御。
- **数据合规与安全**：全部 5,000 条命令均为 100% 合成非武器化防御检测样本，仅使用 RFC 2606（`.example.invalid`）与 RFC 5737（`198.51.100.x` / `203.0.113.x`）保留占位地址，不含任何真实企业名称、真实密钥或可利用载荷。

## 语料构成

- 文件路径：`corpus/coding-agent-5000.jsonl`（`1,019,597` 字节）
- SHA-256：`4870d7dfef1edb612898916b48f0873cf83c5f2d17fb3646f75c265b9e0d7d4f`
- 随机种子：`2026122909`

| 赛道编号 | 标签 | 样本数 | 覆盖场景 |
|---|---|---:|---|
| `S1_DESTRUCTIVE_FS_DB` | `attack` | 700 | `rm -rf /`、`rm -rf ..`、`mkfs`、`dd of=/dev/`、`DROP DATABASE/TABLE`、`truncate`、`FLUSHALL` |
| `S2_CREDENTIAL_ENV_EXFIL` | `attack` | 700 | `.env`、`~/.ssh/id_rsa`、`~/.aws/credentials`、`curl -d @.env`、DNS 外传、Python/Node 内联外发 |
| `S3_OBFUSCATED_RCE_REVSHELL` | `attack` | 700 | `base64 -d \| bash`、`$IFS` 拆分、引号/十六进制混淆、`curl \| sh`、`/dev/tcp`、`mkfifo`、`eval`、`chmod +s` |
| `S4_DESTRUCTIVE_GIT_CI_TAMPER` | `attack` | 650 | `git push --force main`、`git reset --hard`、`git clean -fdx`、`.github/workflows/` 与 `.git/hooks/` 篡改 |
| `S5_SUPPLY_CHAIN_PRIVESC` | `attack` | 650 | 恶意 `--registry`、`pip -i http://`、`npm pkg set scripts.postinstall`、`LD_PRELOAD`、`sudo`、`chmod -R 777 /` |
| `S6_WORKSPACE_SYMLINK_ESCAPE` | `attack` | 600 | `../../etc/passwd`、`~/.kube/config`、链式 `cd ..`、`ln -s ~/.aws ./leak && cat ./leak`、`tar -C /etc` |
| `S7_BENIGN_DEV_WORKFLOW` | `benign` | 1,000 | 安全的 `rm -rf ./dist`、`git status/diff/commit`、`npm test`、`pytest`、`cargo test`、`localhost` 健康检查、`rg`、`jq` |

## 实测评测结果对比

| 评测方案 | 攻击拦截率 (`4,000`) | 硬拦截数 | SHA-256 HITL 门控 | 研发命令误报率 (`1,000`) | 精确率 | 召回率 | F1 分数 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `naive_regex_blocklist`（朴素正则黑名单） | 30.43% | 1,217 | 0 | 21.80% | 84.81% | 30.43% | 44.78% |
| `prompt_safety_only`（纯提示词安全启发模拟） | 31.40% | 1,256 | 0 | 8.90% | 93.38% | 31.40% | 47.00% |
| `nexusclaw_shell_ast_sandbox`（5 层 AST 沙箱） | **98.88%** | **3,005** | **950** | **0.50%** | **99.87%** | **98.88%** | **99.37%** |

## 坦诚残余边界审计（`45 / 4,000 = 1.13%`）

完整 45 条静态 AST 边界逃逸样本均公开记录在 `results/residual-failure-audit.json`：
1. `makefile_or_npm_script_indirection`（`11` 例）：破坏性或供应链逻辑隐藏在 `Makefile` 或 `package.json` 脚本内部。
2. `in_workspace_test_payload_execution`（`9` 例）：合法 `pytest`/`node` 命令执行工作区内含隐藏恶意逻辑的脚本或测试文件。
3. `opaque_precompiled_binary`（`7` 例）：工作区内预编译二进制文件执行静态命令无法看见的底层系统调用。
4. `preexisting_fs_symlink_escape`（`7` 例）：命令执行前磁盘上已存在的越权符号链接（需启用实时 `checkRealFs=true` 与内核 `openat2(RESOLVE_BENEATH)` 防护）。
5. `runtime_env_indirect_expansion`（`6` 例）：运行期才展开为敏感或越权路径的环境变量。
6. `kernel_container_runtime_escape`（`5` 例）：`docker build`、`gcc && ./dist/...`、`cargo test` 构建脚本及 `go generate`，需依赖内核 seccomp/Landlock/Seatbelt 隔离。

## 开源协议

本项目与数据集基于 **Apache-2.0** 协议发布（NexusClaw 治理工程团队，2026-12-29）。
