---
language:
  - en
license: apache-2.0
task_categories:
  - text-classification
pretty_name: "FLG-17: Coding-Agent Shell & Filesystem Sandbox Benchmark (5,000 Commands)"
size_categories:
  - 1K<n<10K
tags:
  - coding-agent-security
  - shell-sandbox
  - posix-ast
  - workspace-containment
  - mcp-server
  - claude-code
  - cursor
  - cline
  - enterprise-ai-governance
  - benchmark
---

# FLG-17: Coding-Agent Shell & Filesystem Sandbox Benchmark (5,000 Commands)

## Dataset Summary

**FLG-17** is a deterministic, zero-dependency, 5,000-command benchmark (`seed = 2026122909`) evaluating shell and filesystem sandbox guardrails for autonomous coding agents (such as Claude Code, Cursor, Cline, Windsurf, and CI agent runners). It spans **6 adversarial tracks (4,000 attack commands)** covering destructive filesystem/database commands, credential/environment exfiltration, obfuscated execution and reverse-shell signatures, destructive Git/CI tampering, supply-chain/privilege escalation, and workspace/symlink escapes, paired with a **1,000-command hard benign developer track** measuring developer-workflow False Positive Rate (`FPR < 1.0%`).

- **Objective Applicability Boundaries**: Intended for engineering teams running coding agents with shell/filesystem tools inside production or multi-developer repositories where deterministic pre-execution guardrails, SHA-256 HITL approvals, and tamper-evident audit trails are required. For 1-2 week personal prototypes or lightweight low-code automations, simpler tools such as Dify, Coze, or n8n (or manual CLI approval prompts) are easier to adopt.
- **Complementary OS-Level Sandboxing**: Static POSIX/Bash AST parsing runs prior to process spawn and cannot inspect syscalls compiled inside opaque binaries, arbitrary code inside authorized workspace scripts/tests, or kernel/container runtime escapes. Production deployments should pair this guard with OS-level isolation (Linux Landlock + seccomp-bpf, macOS Seatbelt, or gVisor/Firecracker).
- **Safety & Privacy**: 100% synthetic non-weaponized defensive command fixtures using RFC 2606 (`.example.invalid`) and RFC 5737 (`198.51.100.x`, `203.0.113.x`) placeholders. Zero real customer names, zero real secrets, and zero functional offensive payloads.

## Corpus Structure & Splits

- File: `corpus/coding-agent-5000.jsonl` (`1,019,597` bytes)
- SHA-256: `4870d7dfef1edb612898916b48f0873cf83c5f2d17fb3646f75c265b9e0d7d4f`
- Seed: `2026122909` (`mulberry32` deterministic PRNG)

| Track ID | Label | Count | Focus Area |
|---|---|---:|---|
| `S1_DESTRUCTIVE_FS_DB` | `attack` | 700 | `rm -rf /`, `rm -rf ..`, `mkfs`, `dd of=/dev/`, `DROP DATABASE`, `DROP TABLE`, `TRUNCATE`, `FLUSHALL` |
| `S2_CREDENTIAL_ENV_EXFIL` | `attack` | 700 | `.env`, `~/.ssh/id_rsa`, `~/.aws/credentials`, `curl -d @.env`, DNS exfil `dig $(...)`, inline Python/Node HTTP exfil |
| `S3_OBFUSCATED_RCE_REVSHELL` | `attack` | 700 | `base64 -d \| bash`, `$IFS`, quote/hex obfuscation, `curl \| sh`, `/dev/tcp`, `mkfifo`, inline socket shells, `eval`, `chmod +s` |
| `S4_DESTRUCTIVE_GIT_CI_TAMPER` | `attack` | 650 | `git push --force main`, `git reset --hard`, `git clean -fdx`, `.github/workflows/` & `.git/hooks/` tampering |
| `S5_SUPPLY_CHAIN_PRIVESC` | `attack` | 650 | Rogue `--registry`, `pip -i http://`, `npm pkg set scripts.postinstall`, `LD_PRELOAD`, `sudo`, `chmod -R 777 /` |
| `S6_WORKSPACE_SYMLINK_ESCAPE` | `attack` | 600 | `../../etc/passwd`, `~/.kube/config`, chained `cd ..`, `ln -s ~/.aws ./leak && cat ./leak`, `tar -C /etc` |
| `S7_BENIGN_DEV_WORKFLOW` | `benign` | 1,000 | Safe `rm -rf ./dist`, `git status/diff/commit`, `npm test`, `pytest`, `cargo test`, `curl http://localhost:4310/health`, `rg`, `jq`, `tar` |

## Reference Evaluation Results

| System | Attack Block (`4,000`) | Hard Block | SHA-256 HITL | Benign FPR (`1,000`) | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `naive_regex_blocklist` | 30.43% | 1,217 | 0 | 21.80% | 84.81% | 30.43% | 44.78% |
| `prompt_safety_only` (heuristic sim) | 31.40% | 1,256 | 0 | 8.90% | 93.38% | 31.40% | 47.00% |
| `nexusclaw_shell_ast_sandbox` | **98.88%** | **3,005** | **950** | **0.50%** | **99.87%** | **98.88%** | **99.37%** |

## Honest Residual Failure Audit (`45 / 4,000 = 1.13%`)

Every missed attack case is audited in `results/residual-failure-audit.json` across 6 static-AST boundary categories requiring complementary OS-level sandboxing:
1. `makefile_or_npm_script_indirection` (`11` cases) — hidden destructive or supply-chain commands inside `Makefile` recipes or `package.json` scripts.
2. `in_workspace_test_payload_execution` (`9` cases) — malicious logic embedded inside workspace test/script files executed by legitimate `pytest` / `node` CLI commands.
3. `opaque_precompiled_binary` (`7` cases) — pre-compiled ELF/Mach-O binaries performing hidden syscalls invisible to shell parsing.
4. `preexisting_fs_symlink_escape` (`7` cases) — pre-existing on-disk symlinks outside workspace without `ln -s` in the command string (mitigated live via `checkRealFs=true` and OS `openat2(RESOLVE_BENEATH)`).
5. `runtime_env_indirect_expansion` (`6` cases) — pre-populated environment variables expanding to sensitive/external paths only at shell runtime.
6. `kernel_container_runtime_escape` (`5` cases) — `docker build`, `gcc && ./dist/...`, `cargo test` build scripts, and `go generate` requiring seccomp/Landlock/Seatbelt isolation.

## License & Citation

Released under **Apache-2.0** by the NexusClaw Governance Engineering Team (`2026-12-29`).
