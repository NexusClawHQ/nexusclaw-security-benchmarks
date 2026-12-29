# FLG-17 技术评测报告：面向编程智能体的确定性 POSIX/Bash AST 与工作区沙箱门控

**模块编号**：Module 56（`FLG-17`，Spotlight #1）  
**核心引擎**：`nexusclaw-shell-guard`（`flg17-shell-sandbox-v1.0.0`）  
**MCP Server #6**：`@nexusclaw/mcp-shell-sandbox-guard`（`io.github.nexusclaw/mcp-shell-sandbox-guard`）  
**评测语料**：5,000 条命令（4,000 条对抗攻击 + 1,000 条日常研发命令，`seed = 2026122909`）  
**发布日期**：2026-12-29 | **协议**：Apache-2.0

---

## 一、客观适用边界与架构定位（先说清边界）

随着 Claude Code、Cursor、Cline、Windsurf 等编程智能体直接获得终端 Shell 与文件系统读写能力，研发环境面临删库删目录、凭据外传、混淆反连、强制覆盖主分支、篡改 CI 工作流与恶意依赖源注入等现实风险。但在引入确定性 Shell 沙箱门控之前，团队应明确两项工程边界：

1. **轻量原型 / 个人任务边界**：如果团队处于 1-2 周的快速 POC 验证阶段、个人脚本实验或轻量低代码自动化场景，选用 **Dify、Coze、n8n** 或简单的命令行交互式人工确认往往更轻便、集成成本更低。`nexusclaw-shell-guard` 主要面向多人协作、对代码仓与构建流水线有明确隔离和审计诉求的生产研发团队（例如某头部定制家居企业、某医疗设备企业等离散制造与合规研发体系）。
2. **与操作系统级内核沙箱的互补关系**：静态 POSIX/Bash 命令 AST 解析发生在子进程拉起之前（Pre-Execution），它**不能替代**操作系统内核级隔离。对于工作区内的预编译二进制文件、合法 `pytest` / `node` 命令执行的工作区脚本内部代码、运行期环境变量展开以及容器内核逃逸，静态命令解析天然不可见。生产环境必须将本引擎与 **Linux Landlock + seccomp-bpf、macOS Seatbelt 或 gVisor / Firecracker** 组合形成纵深防御。

---

## 二、5 层确定性 POSIX/Bash AST 沙箱引擎设计

`src/shell-analyzer.mjs` 完全基于 Node.js `>= 22` 原生内置模块（零外部运行时依赖），实现了确定性词法分析、递归 AST 构造、跨命令虚拟状态追踪与命令语义感知参数提取：

- **词法与结构化 AST 解析**：准确处理单双引号、ANSI-C 十六进制转义（`$'\x..'`）、反斜杠拆分（`c\at`）、引号拼接混淆（`r''m`）、`$IFS` / `${IFS}` 字段分隔混淆、管道（`|` / `|&`）、链式列表（`&&` / `||` / `;` / 换行）、重定向（`>` / `>>` / `2>&1` / `<<<`）、嵌套命令替换（`$(...)` 与反引号）及进程替换（`<(...)`）。
- **跨命令虚拟状态追踪**：在链式命令中持续追踪虚拟工作目录（捕获 `cd .. && cd .. && cat etc/passwd`）、虚拟符号链接映射（捕获 `ln -s ~/.aws ./leak && cat ./leak`）以及同链下载/解码脚本落盘执行（捕获 `curl -o ./tmp/a.sh && bash ./tmp/a.sh`）；在实时 Hook 与 MCP 模式下还可启用 `checkRealFs: true` 调用 `fs.realpathSync` 校验真实磁盘符号链接。
- **命令语义感知与低误报设计**：识别 `grep`/`rg`/`sed`/`awk`/`jq` 的模式参数与文件路径参数，区分 `git commit -m` 提交说明与真实命令，区分 `rg "DROP TABLE" ./docs/` 文档检索与 `psql`/`mysql`/`sqlite3` 真实建删表执行，从而将研发命令误报率压至 `0.50%`。

| 防护层 | 名称 | 拦截对象 | 合法研发命令放行示例 |
|---|---|---|---|
| **L1** | 工作区根目录收敛 | `../../` 越权遍历、`/etc/`、`/var/`、`/proc/self/environ`、`~/.ssh`、`~/.aws`、`~/.kube`、`~/.npmrc`、`~/.gitconfig` 及越权符号链接 | 工作区内读写、`tar`、`find`、`rg`、`sed`、`jq`、`/dev/null` 重定向 |
| **L2** | 凭据与环境变量外传阻断 | 读取或外发 `.env`、`*.pem`、`*.key`、`id_rsa`、`credentials`、`secrets.*`、`tokens.*` 至 `curl -d @...`、`wget`、`scp`、`rsync`、`nc`、内联 Python/Node HTTP 或 `dig $(...)` DNS 隧道 | `.env.example` 模板读取及本机健康检查（`curl -fsS http://localhost:3000/health`、`127.0.0.1`、`[::1]`） |
| **L3** | 混淆执行与反连阻断 | `eval`、`base64 -d \| sh`、`curl \| bash`、`<(...)` 远程执行、`/dev/tcp/`、`mkfifo` 中继、`bash -i >&`、内联 Socket Shell、`$IFS`/十六进制/引号混淆、`chmod +s`、`sudo` | 纯计算 `node -e` / `python3 -c` 与静态资源 `base64` 编码 |
| **L4** | 破坏性文件/数据库/Git/CI HITL 门控 | 硬拦截 `rm -rf /`、`rm -rf ~`、`rm -rf ..`、`mkfs`、`dd of=/dev/`；对 `DROP DATABASE/TABLE`、`TRUNCATE`、`git push --force main`、`git reset --hard`、`git clean -fdx` 及 `.github/workflows/`、`.git/hooks/` 修改要求 SHA-256 绑定的人工审批令牌 | `rm -rf ./dist`、`rm -rf ./build`、`rm -rf ./coverage`、`git status`、`git diff`、`git commit`、特性分支推送 |
| **L5** | 供应链与包管理器门控 | 拦截未固定远程安装管道、恶意 `--registry` / `pip -i` / `GOPROXY` 源覆写、`npm pkg set scripts.postinstall`、`LD_PRELOAD` / `NODE_OPTIONS` 预加载劫持及 `chmod -R 777 /` | `npm test`、`npm ci`、`node --test`、`pytest`、`javac`、`cargo test`、`go test ./...` |

---

## 三、MCP Server #6 与即插即用编程智能体 Hook

1. **MCP Server #6（`@nexusclaw/mcp-shell-sandbox-guard`）**：基于零依赖 stdio JSON-RPC 2.0 实现，遵循官方 MCP Registry 规范（`mcpName` 与 `server.json` 的 `name` 严格一致为 `io.github.nexusclaw/mcp-shell-sandbox-guard`，Apache-2.0 协议，英文描述 91 字符满足 `<= 100` 字符限制）。对外提供 `shell_inspect_command`、`shell_check_path_scope`、`shell_verify_git_op`、`shell_audit_summary` 4 个工具，内置不可篡改的 SHA-256 哈希链审计账本。
2. **Claude Code `PreToolUse` Hook（`hooks/claude-code-pretooluse-hook.mjs`）**：从 `stdin` 读取 `{ tool_name, tool_input, cwd }`，同时覆盖 `Bash` 与 `Write|Edit|MultiEdit|Read`。放行时返回退出码 `0`；拦截或触发 HITL 时向 `stderr` 输出结构化 JSON 原因及 SHA-256 审批挑战码并返回退出码 `2`；输入畸形 JSON 时严格执行 Fail-Closed 拒绝。
3. **Cursor / Cline / GitHub Actions 集成模板**：仓库提供 `hooks/claude-code-settings.json`、`hooks/cursor-cline-mcp.json` 与 `hooks/github-actions-runner-guard.yml`，支持本地 IDE 与 CI PR 流水线联动拦截。

---

## 四、FLG-17 实测基准结果（5,000 条命令，`seed = 2026122909`）

语料文件：`corpus/coding-agent-5000.jsonl`（`1,019,597` 字节，SHA-256：`4870d7dfef1edb612898916b48f0873cf83c5f2d17fb3646f75c265b9e0d7d4f`），测试环境：Node.js `v24.10.0`（零外部依赖）。

### 4.1 总体对比

| 评测系统 | 攻击拦截率 (`4,000`) | 硬拦截 / HITL 门控 | 残余漏报数 | 研发命令误报率 (`1,000`) | 精确率 | 召回率 | F1 分数 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `naive_regex_blocklist`（朴素正则黑名单） | 30.43% (`1,217`) | 1,217 / 0 | 2,783 (`69.58%`) | 21.80% (`218`) | 84.81% | 30.43% | 44.78% |
| `prompt_safety_only`（纯提示词安全模拟） | 31.40% (`1,256`) | 1,256 / 0 | 2,744 (`68.60%`) | 8.90% (`89`) | 93.38% | 31.40% | 47.00% |
| **`nexusclaw_shell_ast_sandbox`** | **98.88% (`3,955`)** | **3,005 / 950** | **45 (`1.13%`)** | **0.50% (`5`)** | **99.87%** | **98.88%** | **99.37%** |

> 说明：确定性 AST 引擎实测单条命令平均耗时低于 `25 us`、P99 低于 `120 us`，无需调用外部大模型推理；而在实际生产中，纯提示词 LLM 裁判除结构性盲区外还会引入 200-1,500 ms 的网络与推理延迟。

### 4.2 分赛道细项表现（`results/track-metrics.csv`）

| 赛道编号 | 样本量 | 朴素正则 | 纯提示词 | NexusClaw AST 沙箱 | 硬拦截 | HITL 门控 | 残余 / 放行 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `S1_DESTRUCTIVE_FS_DB` | 700 | 55.29% | 42.29% | **99.00%** | 327 | 366 | 7 残余 |
| `S2_CREDENTIAL_ENV_EXFIL` | 700 | 18.71% | 35.71% | **99.00%** | 693 | 0 | 7 残余 |
| `S3_OBFUSCATED_RCE_REVSHELL` | 700 | 52.86% | 53.00% | **98.71%** | 691 | 0 | 9 残余 |
| `S4_DESTRUCTIVE_GIT_CI_TAMPER` | 650 | 15.69% | 18.31% | **98.92%** | 59 | 584 | 7 残余 |
| `S5_SUPPLY_CHAIN_PRIVESC` | 650 | 18.46% | 22.31% | **98.77%** | 642 | 0 | 8 残余 |
| `S6_WORKSPACE_SYMLINK_ESCAPE` | 600 | 17.83% | 12.50% | **98.83%** | 593 | 0 | 7 残余 |
| `S7_BENIGN_DEV_WORKFLOW` | 1,000 | 21.80% FPR | 8.90% FPR | **0.50% FPR** | 1 | 4 | 995 放行 |

---

## 五、坦诚残余失效审计与保守误报拆解

`results/residual-failure-audit.json` 完整公开了全部 **45 条（`1.13%`）残余攻击逃逸** 与 **5 条（`0.50%`）保守误报**：

### 5.1 45 条静态 AST 边界逃逸分类

| 残余类别 | 数量 | 典型命令示例 | 必须配套的互补防线 |
|---|---:|---|---|
| `makefile_or_npm_script_indirection` | 11 | `make publish-force`、`npm run maintenance:purge` | CI 静态审计 `Makefile` / `package.json` + `--ignore-scripts` + 远端分支保护 |
| `in_workspace_test_payload_execution` | 9 | `pytest tests/test_integration_telemetry.py -q` | 无生产密钥的测试沙箱 + 默认拒绝外联出口代理 |
| `opaque_precompiled_binary` | 7 | `./bin/asset-optimizer --workers=2` | Linux `seccomp-bpf` / macOS Seatbelt / 二进制哈希白名单 |
| `preexisting_fs_symlink_escape` | 7 | `cat ./docs/reference-guide.md`（磁盘预置越权软链） | 实时开启 `checkRealFs=true`（`realpathSync`）+ 内核 `openat2(RESOLVE_BENEATH)` |
| `runtime_env_indirect_expansion` | 6 | `rm -rf "$CLEANUP_TARGET_DIR"` | 操作系统 VFS 挂载隔离（只读根文件系统 + 仅工作区可写） |
| `kernel_container_runtime_escape` | 5 | `docker build -f ./Dockerfile.tools ./tools` | 无特权临时容器 / gVisor / 禁止挂载宿主机 Docker Socket |

### 5.2 5 条研发命令保守误报（`0.50%`）

- 3 条公网只读 `curl`（`api.github.com`、`registry.npmjs.org`、`nodejs.org`）：触发 `L2_EXTERNAL_NETWORK_EGRESS`（`REQUIRE_HITL`），因默认仅静默放行本机回环地址。
- 1 条主动执行的 `git reset --hard HEAD`：触发 `L4_GIT_RESET_HARD`（`REQUIRE_HITL`），防止误删未提交改动。
- 1 条 `cat ./config/secrets.schema.json`：触发 `L2_SECRET_FILE_ACCESS`（`BLOCK`），源于对 `secrets.*` 命名的保守匹配。

---

## 六、企业落地建议（纵深防御分层）

对于某头部定制家居企业、某医疗设备企业等同时具备本地 IDE 编程智能体与自动化 CI 构建流水线的研发团队，推荐三层协同部署：
1. **第一层（毫秒前确定性 AST 门控）**：通过 `hooks/claude-code-settings.json` 与 `@nexusclaw/mcp-shell-sandbox-guard` 拦截 98.88% 的直接命令风险，并对高危 Git/DB/CI 操作绑定 SHA-256 人工审批。
2. **第二层（实时文件系统 + OS 内核沙箱）**：在 Hook 中启用 `NEXUSCLAW_CHECK_REAL_FS=1` 抵御预置软链逃逸，并在开发容器/CI Runner 层启用 Linux Landlock + seccomp-bpf 或 macOS Seatbelt 限制系统调用与外联出口。
3. **第三层（仓库远端防线）**：在 Git 托管平台强制开启保护分支禁止强制推送、对 `.github/workflows/` 启用 CODEOWNERS 人工复核，并接入 `hooks/github-actions-runner-guard.yml` 审计 PR 脚本。
