---
name: zkali-workflows
description: 基于 ZCode v4 Dynamic Workflows 引擎的多智能体网安协同流水线模板（全栈渗透测绘→并行验证→红蓝复盘→CVSS总报告、白盒代码多路审计、APK深度逆向流水线）。
---

# zkali 多智能体动态工作流（ZCode v4 Dynamic Workflows）

当面对中大型安全任务（多子域/多端口目标渗透、大型代码库多模块白盒审计、复杂 APK/固件联合逆向、红蓝对抗全流程演练）时，可先通过 `Skill(skill="dynamic-workflows")` 解锁 ZCode v4 工作流引擎，再调用 `CreateWorkflow` 编排确定性的多阶段并行流水线。

## 标准作战拓扑范式

### 拓扑 A：全栈授权渗透评估流水线（Recon → Fan-Out Verify → Report）
1. **Phase 1 — 攻击面测绘（`recon` 节点）**：
   - 调用 `zkali_recon_net`、`zkali_http`、`zkali_bootscope` 盘点存活端口、TLS 证书、Web 框架与未授权端点，产出结构化 JSON 攻击面清单并写入 `recon/attack-surface.md`。
2. **Phase 2 — 按攻击面并行扇出（`Promise.all`）**：
   - Web/API 节点群：每个高价值服务分派独立 subagent 深度验证认证绕过、注入、SSRF、越权并落盘 PoC；
   - 基础设施/云配置节点：排查暴露管理口、TLS/CORS 缺陷、敏感泄露与容器/云元数据风险。
3. **Phase 3 — 战果收敛与蓝队检测建议（`synth` 节点）**：
   - 汇总全部已验证漏洞，计算 CVSS v3.1 向量，生成 YARA/Sigma/Suricata 检测规则与 `findings/SECURITY-ASSESSMENT-REPORT.md`，并通过 `report()` 提交交付物。

### 拓扑 B：大型仓库分片白盒代码审计流水线（Map → Shard Audit → Taint Verify）
1. **Phase 1 — 入口与密钥普查**：
   - 用 `world.run` 或初筛 agent 运行 `zkali_secret_scan` 与路由枚举，把仓库拆分为互不重叠的业务模块切片（鉴权中心、文件上传/导出、支付/订单、管理后台、RPC/Webhook）。
2. **Phase 2 — 模块级并行污点审计**：
   - `Promise.all(shards.map(s => agent().ask<Finding[]>(...)))` 对每个切片独立追踪 Source→Sink 数据流与越权矩阵。
3. **Phase 3 — 误报剔除与 PoC 复核**：
   - 复核 agent 逐条核对真实代码行号与全局过滤器/参数化查询，剔除不可达假阳性，只保留实锤漏洞产出审计报告。

### 拓扑 C：客户端/APK 动静联合逆向流水线
1. **Phase 1 — 包体拆解与壳/框架识别**：`zkali_binary_inspect` + `zkali_secret_scan` 定位 DEX/Native SO/JS Bundle 与关键加密符号。
2. **Phase 2 — Java/逻辑层与 Native/算法层双轨并行分析**：一路还原接口路由与参数组装，一路逆向 Native 签名/加密常量与 Frida Hook 脚本。
3. **Phase 3 — 独立协议客户端合成与测试向量对拍**。

## 编写守则
- 严格遵循 `dynamic-workflows` 技能 §16 的 `workflow-facade.d.ts` 类型约束（先加载 `dynamic-workflows` 技能通过 skill gate，再调用 `CreateWorkflow`）。
- 扇出循环内的 `agent()` 不要传固定字符串名称（避免 9006 重名编译诊断）；固定阶段节点使用唯一语义名称以便中断续跑缓存命中。
