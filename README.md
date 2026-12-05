# zkali

**面向 AI 渗透、逆向、CTF 与授权红蓝队对抗的安全团队智能体发行版**——基于 [ZCode](https://github.com/zai-org/ZCode)（Apache-2.0）深度定制的开箱即用版本。

A security-focused AI agent distribution built on ZCode: penetration testing, reverse engineering, CTF solving, and authorized red/blue team operations — batteries included.

![zkali 主界面](docs/images/zkali-main.png)

## 特性 / Features

### 内置安全团队 v2（全面适配 ZCode v4 多智能体 + UI Plugin + Dynamic Workflows）
- **12 个专家子智能体**（ZCode v4 Profile 契约：全量 MCP 武器解锁、专属身份色、预挂载技能与项目级记忆）：
  `zkali-recon`（侦察）· `zkali-web`（Web/API 渗透）· `zkali-pwn`（二进制利用）· `zkali-reverse`（逆向工程）· `zkali-mobile`（移动/APK/Frida）· `zkali-cloud`（云原生/K8s/供应链）· `zkali-ctf`（CTF 全题型）· `zkali-audit`（白盒代码审计）· `zkali-red`（授权红队）· `zkali-blue`（蓝队取证与规则）· `zkali-proxy`（隧道与代理轮换）· `zkali-report`（CVSS v3.1 评估总编）
- **原生「网安作战台 (War Room)」会话侧栏 UI 插件**：基于 ZCode v4 MCP Apps 协议（`ui://zkali/warroom.html`），实时展示工作区作战态势、本地号池/网关在线状态、战果时间线（支持一键引用至对话上下文与派发深挖）、密码/CVSS/CIDR/载荷工作台与小队一键派单
- **14 个领域技能**（含 ZCode v4 `Dynamic Workflows` 多阶段并行安全流水线模板 `zkali-workflows`）与 **12 个战术斜杠命令**（`/recon /bootscope /reverse /pwn /mobile /cloud /ctf /audit /redops /secflow /report /engagement`）
- **zkali-toolbox v2 零依赖安全武器库（10 项 MCP 工具）**：
  - `zkali_detect`（毫秒级无子进程探测 8 类 180+ 安全二进制）· `zkali_run`（白名单无 Shell 注入受控执行）
  - `zkali_http`（战术 HTTP/API 重放、逐跳重定向、TLS 证书 SAN 提取、安全响应头与 CORS 反射越权审计、HTTP/SOCKS5 代理）
  - `zkali_recon_net`（纯 Node 高并发 TCP 端口/Banner 扫描 + DNS 全记录解析与泛解析过滤子域枚举）
  - `zkali_bootscope`（Spring Boot Actuator/Swagger/Druid 67 条未授权端点与绕过变体扫描）
  - `zkali_binary_inspect`（纯 Node ELF/PE/Mach-O/APK/IPA 保护机制、区段香农熵、加固壳/Flutter/IL2CPP 特征与高价值字符串静态分诊）
  - `zkali_secret_scan`（云厂商 AKSK、私钥、Token、数据库连接串与高危 SAST Sink 高速扫描）
  - `zkali_crypto`（编解码、CRC32/MD5~SHA3、HMAC、AES-CBC/ECB/GCM、RC4、XOR 爆破、JWT 解析与签发）
  - `zkali_payload`（靶场反连命令对、Web 验证向量、CIDR 计算、标准 CVSS v3.1 精确算分、YARA/Sigma/Suricata 检测规则生成）
  - `zkali_journal`（作战时间线留痕与工作区生命周期管理，自动生成 `.zkali/.gitignore` 防敏感战果误提交 Git）

### Allin 聚合网关（26 家供应商统一出口）

移植自 All In APK 的本地聚合网关，随应用自动驻留 `127.0.0.1:17332`：把多家供应商账号统一成 OpenAI/Anthropic 兼容端点，并自动注册为「Allin 聚合网关」模型供应商。

![Allin 聚合网关设置页](docs/images/allin-gw-overview.png)

- **一键授权**：点「登录授权」→ 网关生成带设备识别码的授权 URL 并自动打开浏览器 → 登录完成后网关自动轮询回收账号入池，无需手动复制 cookie/token
- **三种授权形态**：设备轮询流（WorkBuddy / CatPaw / Copilot…）、本地回环回调（Trae / Raccoon / Codex…）、内置 WebView 登录窗（DeepSeek 网页版…）；手动粘贴凭据仅作兜底
- **26 家供应商 / 136 个模型**：`provider/model` 精确路由 + `auto`·`smart-coding`·`reasoning` 分组按序回退
- **账号池**：游标轮询 + 401/403/429/5xx 分档冷却回退；HTTP/SOCKS5 出口代理批量导入、连通性测试、一键分配
- **DeepSeek Web PoW**：完整移植 `DeepSeekHashV1` 工作量证明（SHA3-256 标准向量对拍通过）

![一键授权实跑：设备流授权 URL 自动生成 + 自动轮询](docs/images/allin-auth-deviceflow.png)

ZCode 供应商支持 Z.ai / BigModel 双站点选择，亦可批量导入 API Key：

![ZCode 双站点授权卡片](docs/images/allin-zcode-card.png)

网关启用后自动注册为模型供应商（`http://127.0.0.1:17332/v1`），136 个 `provider/model` 模型带真实 contextWindow 全量可选：

![Allin 自动注册为模型供应商](docs/images/allin-provider-detail.png)

### OpenCodeZen 免费号池

本机 `127.0.0.1:17331` 常驻 OpenAI 兼容网关：多设备身份（UUID）轮询 OpenCode Zen 免费模型，自动注册为模型供应商；支持设备批量导入、出口代理池与每设备代理绑定。

![OpenCodeZen 号池](docs/images/opencodezen-pool.png)

### Universal Kernel 预置（自适应上下文窗口与去重）
`universal-kernel-v31.md`（277 KB）逐字节内嵌于 `@zcode/shared`：
- **单份去重常驻**：主会话默认注入系统提示词稳定段并自动剔除 `meta_user` 重复兜底副本，工作区 `AGENTS.md` 与用户自定义 `~/.zcode/AGENTS.md` 原样叠加
- **小窗口自适应**：上下文窗口 `< 160k` 的模型自动切换为 ~32 KB 高杠杆紧凑前缀，`>= 160k` 模型使用完整 277 KB 内核；子智能体默认跳过重复注入以节省并行上下文预算

### 额度自动领取
登录态下营销投递命中 `claim_zcode_plan` 动作（晚间 20:00-23:00 的 GLM 免费额度弹窗/banner）即自动走原 verify→submit→权益刷新链路，未登录静默跳过。

### 壁纸主题模块
设置 → 外观 → 壁纸：6 张程序化生成原创 4K SVG 壁纸（蜂窝徽记 / 终端磷光 / 信号雨 / 电路板 / 等高山脊 / 霓虹地平线），画布玻璃透视 + 模糊/遮罩双滑杆，跨窗口同步。生成器见 `packages/ui/scripts/generate-wallpapers.mjs`。

### 品牌
产品身份全面更名 `zkali` / `zkali Preview`；**账号登录体系完整保留**（`zcode://` OAuth、`zcode.z.ai`、`~/.zcode`、`ZCODE_*` 环境变量、wire 协议串均未动）。

## 构建 / Build

```bash
pnpm bootstrap

# CLI 单文件 SEA（六目标）
pnpm --dir apps/zcode-cli --filter @zcode/cli sea --all

# 桌面版
pnpm --filter @zcode/desktop bundle -- --os win --arch x64
pnpm --filter @zcode/desktop bundle -- --os linux --arch x64
```

产物：`zkali-<os>-<arch>` SEA 单文件（win/linux/darwin × x64/arm64）、`zkali Preview-*-TEST.exe` NSIS 安装器、`zkali-preview` Linux 桌面（unpacked/tar.gz）。发布见 [Releases](https://github.com/HaizhuAI/Zkali/releases)。

## 文档 / Docs

- v2.0 架构适配与网安团队升级规格：[2026-12-06-zkali-v2-zcode-v4-architecture-spec.md](docs/zkali/2026-12-06-zkali-v2-zcode-v4-architecture-spec.md)
- Allin 聚合网关规格：[2026-11-18-allin-gateway-spec.md](docs/zkali/2026-11-18-allin-gateway-spec.md)
- OpenCodeZen 免费号池规格：[2026-11-08-opencodezen-pool-spec.md](docs/zkali/2026-11-08-opencodezen-pool-spec.md)
- 初版内置安全团队规格：[2026-11-04-zkali-plugin-version-1-0-0-spec.md](docs/zkali/2026-11-04-zkali-plugin-version-1-0-0-spec.md)
- 上游 ZCode 原始 README：[README.upstream.md](README.upstream.md)；当前同步基线 **ZCode v4.0.0**（`a4b44451`）

## 许可 / License

Apache-2.0（随上游）。zkali 新增代码与资产同许可分发；内置壁纸为本仓程序化生成的原创资产。
