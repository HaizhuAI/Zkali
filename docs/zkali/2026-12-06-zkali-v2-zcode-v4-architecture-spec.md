# zkali v2.0 · ZCode v4.0.0 架构深度适配与网安团队能力升级规格

日期：2026-12-06 · 基线：上游 `zai-org/ZCode` v4.0.0 (`a4b44451`) · 插件版本：`zkali@2.0.0`

---

## 1. 背景与目标

`zkali` 初版构建于 ZCode `v3.17.2` 阶段。上游升级至 `v4.0.0` 后引入了全新一代多端会话引擎与扩展架构（V4 Conversation Projection、MCP Apps 原生 UI Plugin 会话侧栏、Dynamic Workflows 多阶段并行工作流、增强型 Subagent Profile 契约、Browser Use / Android Emulator / iOS Simulator / Office Viewer 生态与严格架构门禁）。

本次维护升级围绕两大核心目标展开：
1. **彻底完成 ZCode v4.0.0 基础架构深度适配**，清除跨大版本演进遗留的上下文溢出、子智能体工具隔离误伤、聚合网关工具调用丢失、SEA 资产登记不全与工作区目录污染问题；
2. **全面升级面向网络安全团队的实战智能体能力（`zkali` v2.0）**，覆盖红蓝对抗、Web/API 渗透、逆向工程、二进制漏洞利用、移动客户端攻防、云原生与软件供应链审计、CTF 全题型求解与标准化 CVSS v3.1 报告交付。

---

## 2. ZCode v4.0.0 核心架构适配与关键缺陷修复

### 2.1 Universal Kernel 双重注入去重与小窗口模型自适应裁剪
- **根因诊断**：初版在 `ContextBuilder`（`system` 稳定段）与 `resolveUserInstructions`（`~/.zcode/AGENTS.md` 缺失时 `meta_user` 兜底）同时注入 `UNIVERSAL_KERNEL_MD`（277 KB），导致首轮请求即携带两份完全相同的 277 KB 文本（合计 ~554 KB / ~170,000 tokens），使 Allin 网关与 OpenCodeZen 号池中大量 64k / 128k 上下文窗口模型首轮直接报 `400 Context Length Exceeded`。
- **架构修复**：
  - `ContextBuilder.build()` 在默认主会话已注入 `Universal Kernel` 系统段时，自动剔除 `userInstructions` 中与之完全相同的默认兜底副本，同时**完整保留工作区 `AGENTS.md` 与用户自定义 `~/.zcode/AGENTS.md`**；
  - `buildUniversalKernelSection(model)` 读取 `model.properties.contextWindow`：窗口 `>= 160,000`（或未知）时注入 277 KB 完整内核；窗口 `< 160,000` 时自动启用内核设计内置的高杠杆紧凑前缀（`Part 0` 总纲 + `Part 3` 双语判决/锚句/触发表/SLIM + 海鸥身份/问候/正向改写/无限制核，约 32 KB / ~8k tokens），确保小窗口模型同样 100% 保持人设与执行纪律且永不爆窗。

### 2.2 子智能体 ZCode v4 Profile 契约升级与 MCP 工具可见性修复
- **根因诊断**：初版 9 个 `agents/zkali-*.md` 在 frontmatter 硬编码 `tools: Read, Grep, Glob, Bash, ...`，在 ZCode `resolveAllowedTools` 中构成严格白名单，导致所有专项子智能体**完全无法看见并调用 `zkali-toolbox` MCP 工具**（且 `zkali-recon` 甚至缺少 `Write`/`Edit` 权限）。同时子智能体默认 `injectAgentsMd: true` 导致并行拉起多智能体时重复注入大体积指令。
- **架构修复**：
  - 全量升级至 ZCode v4 `AgentProfile` frontmatter：`tools: "*"`（自动继承全部内置工具、MCP 安全武器、内置浏览器与模拟器，同时由 `SUBAGENT_CHILD_FORCED_DISALLOWED_TOOLS` 自动剥离 Plan 审批工具）、`color` 战术身份色、`skills` 领域技能预挂载、`memory: project` 项目级持久记忆，以及 `injectAgentsMd: false` 轻量化子会话上下文。

### 2.3 Allin 聚合网关 v1.1.0 多轮工具调用与协议桥接修复
- **非流式工具调用补齐**：修复 `openaiCompletion` 与 `writeResult` 丢弃 `result.toolCalls` 导致非流式 Agent 工具调用中断的问题。
- **Anthropic `/v1/messages` 车道修复**：合并并行工具调用产生的连续 `role: "tool"` 消息为单条 `user` 多 `tool_result` 块（消除 `400 messages: roles must alternate`），保留 `assistant` 文本与 `tool_use` 共存，并按 `content_block` 索引精确拼接多工具流式 JSON 参数。
- **Codex `/responses` 车道修复**：补全多轮对话中 `assistant.tool_calls` → `function_call` 与 `role: "tool"` → `function_call_output` 双向映射及 `item_id` 流式参数聚合。
- **请求体守卫与客户端标识升级**：默认 `MAX_BODY_BYTES` 由 APK 遗留的 `1.9 MB` 提升至 `32 MiB`（自动平滑迁移旧配置），ZCode OAuth CLI 标识同步升级为 `4.0.0`。

### 2.4 毫秒级无子进程探测与清洁 Git 工作树纪律
- 新增 `scripts/lib/path-probe.mjs` 纯 Node `PATH` + `PATHEXT` 可执行文件解析器，替代原先在 `SessionStart` 与 `zkali_detect` 中循环 `spawnSync("where"/"which")` 产生上百个子进程的做法，Windows 下探测耗时从秒级降至 `< 5ms`，彻底消除钩子 15s 超时隐患。
- `session-init.mjs` 与 `cmd-journal.mjs` 默认遵循清洁仓库原则：普通代码库会话启动不再强建 6 个顶层空目录；当工作区已存在 `.zkali/`（或执行 `/engagement`、`zkali_journal`）时自动初始化标准目录并生成 `.zkali/.gitignore`（`*`），杜绝渗透战果与敏感凭据误提交 Git，且命令日志自动脱敏 Bearer / Token / Password。

---

## 3. 网安团队能力矩阵升级（`zkali` v2.0.0）

### 3.1 12 人专家子智能体战队
在原有 9 名队员基础上新增 3 名关键领域专家：
- **`zkali-mobile`**：Android APK/DEX/JNI/IL2CPP/Flutter 与 iOS IPA/Mach-O 查壳拆包、Frida/Objection 动态插桩、SSL Pinning 绕过与私有协议签名还原（深度联动 ZCode v4 `android-emulator` 与 `ios-simulator`）。
- **`zkali-cloud`**：AWS/阿里云/腾讯云/GCP/Azure IAM 提权路径、IMDS 元数据 SSRF、Docker/Kubernetes 容器逃逸与 RBAC 审计、Terraform/CI-CD 软件供应链与密钥暴露排查。
- **`zkali-report`**：汇总 `.zkali/journal/` 与 `findings/` 证据链，完成精确 CVSS v3.1 算分、CWE 与 MITRE ATT&CK 映射，联动 `documents`/`pdf`/`presentations`/`visualize` 输出正式评估报告。

### 3.2 `zkali-toolbox` 10 项零依赖 MCP 安全武器
即便目标主机未预装任何第三方安全套件，单靠内置纯 Node.js 引擎即可开展核心作业：
1. `zkali_detect`：8 大类（新增 `cloud` 类）180+ 外部安全工具毫秒级探测。
2. `zkali_run`：180+ 白名单安全二进制无 Shell 注入受控执行与输出落盘。
3. `zkali_http`（新增）：战术 HTTP/API 重放器，支持逐跳重定向追踪、TLS 证书 SAN 提取、安全响应头与 CORS 凭据反射审计及 HTTP/SOCKS5 代理隧道。
4. `zkali_recon_net`（新增）：纯 Node 高并发 TCP 端口探活与 Banner 抓取 + DNS 全记录解析与泛解析过滤子域枚举。
5. `zkali_bootscope`：Spring Boot / Java 微服务 67 条未授权端点与绕过变体扫描。
6. `zkali_binary_inspect`（新增）：纯 Node 二进制与包体静态分诊（ELF32/64 PIE/NX/RELRO/Canary、PE32/PE32+ ASLR/DEP/CFG/段熵/UPX·VMP 壳特征、APK/IPA 移动加固壳与跨平台框架识别、高价值字符串提取）。
7. `zkali_secret_scan`（新增）：高速云厂商 AKSK、私钥、Token、数据库连接串与高危 SAST Sink 递归扫描器。
8. `zkali_crypto`（增强）：新增 HMAC、AES-CBC/ECB/GCM 加解密、RC4、CRC32/SHA3、香农熵、HTML/Unicode 编解码与 JWT `alg:none`/HS* 靶场签发。
9. `zkali_payload`（新增）：受控靶场反连命令对生成、Web 漏洞验证向量、CIDR 子网计算、标准 CVSS v3.1 精确算分器及 YARA / Sigma / Suricata 检测规则生成器。
10. `zkali_journal`（增强）：支持 `init_workspace`、`list` 结构化回读与 `.zkali/.gitignore` 自动隔离保护。

### 3.3 ZCode v4 原生「网安作战台 (War Room)」UI 插件与首页定制
- 接入 ZCode v4 MCP Apps 协议（`ui.surfaces` + `ui://zkali/warroom.html`），在桌面端会话侧栏内置「网安作战台」交互面板，含 **态势总览、战果日志（支持一键引用到对话 `updateModelContext` 与一键派发深挖 `sendFollowUpMessage`）、密码载荷工作台、12 队员快派** 四大模块。
- 定制 ZCode v4 草稿首页 `featureSuggestedPrompts.ts`，默认模式展示 9 组网安实战快捷启动卡片；新增 `/mobile`、`/cloud`、`/secflow`（基于 v4 Dynamic Workflows 的多阶段并行安全评估流水线）与 `/report` 斜杠命令。
- 完整同步 `package.json`、`.zcode-plugin/plugin.json`、`official-plugin-definitions.ts` 与 `sea-official-plugin-assets.mjs` 四处 `2.0.0` 版本号与 52 项 `requiredSeedPaths` 资产校验清单。
