---
description: 移动应用与客户端逆向安全测试：APK/IPA拆包分诊、查壳、密钥扫描、Frida Hook脚本生成与私有接口签名还原
argument-hint: "<APK/IPA路径|包名>"
---
委派 `zkali-mobile`（必要时并行联动 `zkali-reverse` 与 `zkali-web`）对目标客户端执行完整安全分析：$ARGUMENTS

执行步骤：
1. 调用 `zkali_binary_inspect` 解析安装包条目、Manifest/Plist、DEX/Native `.so`/Mach-O 架构、区段熵值（判壳与跨平台框架 Flutter/IL2CPP/RN）及关键字符串。
2. 调用 `zkali_secret_scan` 排查硬编码密钥、云存储 AK/SK、测试域名与敏感配置。
3. 审计导出组件、WebView/DeepLink、证书校验与本地存储缺陷。
4. 生成可直接挂载的 Frida 动态插桩脚本（`exploits/frida-*.js`）与独立协议签名复现脚本，并将完整证据写入 `findings/` 与 `zkali_journal`。
