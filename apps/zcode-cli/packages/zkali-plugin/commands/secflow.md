---
description: 启动基于 ZCode v4 Dynamic Workflows 的多阶段并行安全评估流水线（测绘→多路验证→CVSS总报告）
argument-hint: "<目标地址|代码仓库|评估范围>"
---
按 `zkali-workflows` 与 `dynamic-workflows` 规范，针对以下目标设计并启动多智能体并行安全评估工作流：$ARGUMENTS

执行步骤：
1. 先调用 `Skill` 加载 `dynamic-workflows` 与 `zkali-workflows` 技能。
2. 根据目标类型（在线目标 / 源码仓库 / 二进制或移动应用包）选择最优多阶段并行拓扑：
   - Phase 1：攻击面/入口/密钥全量盘点（`zkali_recon_net` / `zkali_bootscope` / `zkali_secret_scan` / `zkali_binary_inspect`）；
   - Phase 2：按模块或服务扇出多个并行验证子智能体深度挖掘并产出可运行 PoC；
   - Phase 3：剔除误报、计算 CVSS v3.1 评分、生成检测规则并汇总输出 `findings/SECURITY-ASSESSMENT-REPORT.md`。
3. 调用 `CreateWorkflow` 提交工作流供确认执行。
