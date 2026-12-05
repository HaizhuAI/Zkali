---
description: 汇总当前工作区作战日志(.zkali/journal)与各域findings，完成CVSS v3.1定级并生成完整安全评估报告
argument-hint: "[项目/目标名称]"
---
委派 `zkali-report` 汇总当前作战工作区的全部证据与战果，生成正式安全评估报告：$ARGUMENTS

执行步骤：
1. 调用 `zkali_journal`（kind=`list`）读取 `.zkali/journal/` 全部记录，并扫描 `recon/`、`findings/`、`exploits/`、`loot/` 下的产物。
2. 核验每项发现的复现证据链，调用 `zkali_payload`（op=`cvss`）计算标准 CVSS v3.1 向量与分值，补充 CWE 与 MITRE ATT&CK 映射。
3. 生成包含管理层摘要、攻击路径 Mermaid 流程图、分级漏洞技术详单、修复路线图与 IOC 附录的 `findings/SECURITY-ASSESSMENT-REPORT.md`。
