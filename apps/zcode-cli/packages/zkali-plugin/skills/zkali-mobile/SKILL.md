---
name: zkali-mobile
description: 移动安全与客户端逆向方法论——Android APK/DEX/JNI/IL2CPP/Flutter 与 iOS IPA/Mach-O 静态审计、脱壳判据、Frida/Objection 动态插桩、SSL Pinning 绕过与私有协议还原。
---

# zkali 移动与客户端安全手册

## 1. 静态分诊流水线
1. **包结构与壳指纹（`zkali_binary_inspect`）**：
   - APK：检查 `AndroidManifest.xml`、`classes*.dex` 数量、`lib/<abi>/` 下的 `.so` 列表与各段熵值。
   - 常见加固特征：`libjiagu.so`/`libjgdtc.so`（360）、`libSecShell.so`/`libDexHelper.so`（梆梆）、`libexec.so`/`libexecmain.so`（爱加密）、`libshella*.so`/`libtup.so`（腾讯乐固）、`libpairipcore.so`（Google PairIP）。
   - 跨平台框架特征：`libflutter.so` + `libapp.so`（Flutter Dart AOT）、`libil2cpp.so` + `assets/bin/Data/Managed/Metadata/global-metadata.dat`（Unity IL2CPP）、`assets/index.android.bundle`（React Native Hermes/JS）。
2. **敏感凭据与端点扫描（`zkali_secret_scan`）**：
   - 扫描反编译目录中的 `strings.xml`、`BuildConfig.java`、`assets/`、H5 离线包与 `.env`，提取云存储 AK/SK、Map/Push Key、测试网关域名与私钥。
3. **组件与客户端漏洞审计**：
   - `exported="true"` 且无自定义权限保护的 Activity / Service / BroadcastReceiver / ContentProvider（SQL 注入与路径穿越 `openFile`）。
   - WebView：`setJavaScriptEnabled(true)` + DeepLink 可控 URL → Token 窃取 / `file://` 跨域读取 / JSBridge 越权调用。
   - PendingIntent 可变标志导致 Intent 劫持；不安全 `TrustManager` / `HostnameVerifier`。

## 2. 动态插桩与对抗绕过（Frida 标准范式）
- **Java 层通用加解密自吐**：Hook `javax.crypto.Cipher.doFinal`、`javax.crypto.Mac.doFinal`、`java.security.MessageDigest.digest`、`android.util.Base64`，同时打印调用栈（`Log.getStackTraceString(new Exception())`）秒定位业务签名入口。
- **Native JNI 定位**：
  - 静态导出：搜 `Java_<pkg>_<cls>_<method>`；
  - 动态注册：Hook `RegisterNatives`（从 `libart.so` 符号表枚举），一次性打印所有 `{javaClass, methodName, signature, fnPtr - module.base}`！
- **SSL Pinning 绕过**：
  - Java/OkHttp3：`CertificatePinner.check`、`SSLContext.init`、`TrustManagerImpl.verifyChain`；
  - Flutter `libflutter.so`：特征码定位 BoringSSL `ssl_crypto_x509_session_verify_cert_chain` 并用 `Interceptor.replace` 返回 `1`；
  - Cronet / 自研 QUIC：优先降级关闭 QUIC（阻断 UDP 443）逼回 TLS TCP，再 Hook `SSL_CTX_set_custom_verify`。
- **反调试检测点排查**：`TracerPid`（`/proc/self/status`）、`/proc/self/maps` 扫描 `frida-agent`、27042 端口探测、`pthread_create` 监控线程。

## 3. 协议还原闭环
拿到明文请求构造逻辑（Header 时间戳 + Nonce + 设备指纹 + HMAC/AES/RSA/自研哈希）后，编写零依赖 Node/Python 复现脚本，先用抓包真值做离线签名比对，一致后移交 `zkali-web` 进行接口参数越权与注入测试。
