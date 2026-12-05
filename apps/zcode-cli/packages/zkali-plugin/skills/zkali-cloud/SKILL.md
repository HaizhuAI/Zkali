---
name: zkali-cloud
description: 云原生、容器与软件供应链安全方法论——AWS/阿里云/腾讯云/GCP/Azure IAM提权链、元数据SSRF、Docker/Kubernetes逃逸与RBAC审计、IaC/CI-CD安全排查。
---

# zkali 云原生与供应链安全手册

## 1. 凭据暴露与供应链入口（`zkali_secret_scan`）
- 重点检索面：`.env*`、`~/.aws/credentials`、`~/.kube/config`、`docker-compose.yml`、Terraform `*.tfstate`（常含明文数据库密码与云密钥）、GitHub Actions `.github/workflows/*.yml`、Git 历史提交残余、前端 SourceMap 与容器镜像层环境变量（`docker inspect` / `env`）。
- 拿到云凭据后的**安全只读身份确认**（禁止执行破坏或修改动作）：
  - AWS：`sts get-caller-identity`；
  - 阿里云：`aliyun sts GetCallerIdentity`；
  - GCP：`gcloud auth list` / tokeninfo；
  - Kubernetes：`kubectl auth can-i --list`。

## 2. 云实例元数据（IMDS）与 SSRF 利用链
- AWS IMDSv1：`http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>`（核查是否强制 IMDSv2 `X-aws-ec2-metadata-token`）。
- 阿里云 ECS：`http://100.100.100.200/latest/meta-data/ram/security-credentials/<role>`。
- 腾讯云 CVM：`http://metadata.tencentyun.com/latest/meta-data/cam/security-credentials/<role>`。
- GCP：`http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`（需头 `Metadata-Flavor: Google`）。

## 3. 容器逃逸与 Kubernetes 风险清单
1. **容器内高危逃逸判据**：
   - 特权模式：`/proc/self/status` 中 `CapEff: 0000003fffffffff`（或全开掩码）→ 可直接挂载宿主机磁盘设备；
   - 危险挂载：`/var/run/docker.sock`、`/run/containerd/containerd.sock`、宿主机 `/etc` 或 `/root`、可写 cgroup `release_agent`；
   - 宿主机命名空间共享：`hostPID: true` / `hostNetwork: true` / `hostIPC: true`。
2. **Kubernetes 攻击面**：
   - Pod 默认挂载 `/var/run/secrets/kubernetes.io/serviceaccount/token`；
   - RBAC 提权高危权限组合：`pods`+`create`（挂载宿主机目录起特权 Pod）、`pods/exec`、`secrets`+`get/list`、`clusterrolebindings`+`patch/bind`、` CSR ` 签发、`nodes/proxy`；
   - Kubelet `10250` 未授权 `/pods` 与 `/run`、etcd `2379` 未授权读取全集群 Secret。

## 4. CI/CD 管道审计要点
- GitHub Actions：`pull_request_target` 检出外部 PR 代码并执行构建脚本；`${{ github.event.issue.title }}` 等不可信输入直接拼进 `run:` 造成 Shell 命令注入；`GITHUB_TOKEN` 默认 `permissions: write-all`；Artifact 泄露构建态凭据。
