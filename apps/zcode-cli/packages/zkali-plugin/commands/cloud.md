---
description: 云原生、容器(Docker/K8s)、IaC(Terraform)与软件供应链/密钥泄露深度安全审计
argument-hint: "<仓库路径|K8s配置|云目标>"
---
委派 `zkali-cloud`（代码仓场景并行联动 `zkali-audit`）开展云原生与供应链安全评估：$ARGUMENTS

执行步骤：
1. 调用 `zkali_secret_scan` 全量排查 AK/SK、ServiceAccount Token、Kubeconfig、私钥、`.env`、`.tfstate` 与 CI/CD 配置泄露。
2. 审计 Dockerfile / docker-compose / Kubernetes YAML / Helm / Terraform 中的特权容器、危险挂载、RBAC 过宽绑定、网络暴露与元数据 SSRF 风险。
3. 梳理 IAM / RBAC 最小提权路径与 CI/CD 注入风险，产出带最小权限修复配置的 `findings/cloud-*.md` 并写入 `zkali_journal`。
