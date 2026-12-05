#!/usr/bin/env node
/**
 * zkali-toolbox v2.0.0 — Zero-dependency MCP Server + ZCode v4 War Room UI Plugin Host.
 * Speaks MCP JSON-RPC 2.0 over newline-delimited stdio.
 *
 * 10 Security Tools:
 *   1. zkali_detect         — Sub-3ms pure-Node PATH scanner across 8 categories (180+ tools)
 *   2. zkali_run            — Allowlisted binary execution (argv array, no shell injection)
 *   3. zkali_http           — Tactical HTTP/API repeater, redirect hops, TLS SAN & CORS/header audit
 *   4. zkali_recon_net      — Pure-Node concurrent TCP port/banner scanner & DNS/subdomain enumerator
 *   5. zkali_bootscope      — Spring Boot Actuator/Swagger/Druid 67-path scanner + baseline calibration
 *   6. zkali_binary_inspect — Pure-Node ELF/PE/Mach-O/APK/IPA/ZIP mitigation, entropy & string triage
 *   7. zkali_secret_scan    — Fast AKSK/token/private-key & SAST dangerous-sink scanner
 *   8. zkali_crypto         — CTF & Reverse crypto workbench (encode/decode/hash/hmac/aes/rc4/xor/jwt)
 *   9. zkali_payload        — Lab revshell, web vectors, CIDR, CVSS v3.1 & YARA/Sigma/Suricata rules
 *  10. zkali_journal        — Engagement journal (append/list/init_workspace) with .gitignore guard
 *
 * MCP Apps Resources:
 *   - ui://zkali/warroom.html  (text/html;profile=mcp-app)
 *   - zkali://warroom/status   (application/json)
 */
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { platform } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { ALLOWLIST, TOOL_CATALOG, whichAllFast, whichFast } from "./lib/path-probe.mjs";
import { cryptoOp, payloadOp } from "./lib/crypto-payload.mjs";
import { httpProbe, PORT_PRESETS, reconNet } from "./lib/http-net.mjs";
import { binaryInspect, secretScan } from "./lib/binary-secscan.mjs";
import {
  appendJournalEntry,
  buildWarRoomStatus,
  ensureZkaliDir,
  initEngagementWorkspace,
  readJournalEntries,
  resolveWorkspaceRoot,
} from "./lib/warroom.mjs";

const SERVER = { name: "zkali-toolbox", version: "2.0.0" };
const isWin = platform() === "win32";
const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const WARROOM_URI = "ui://zkali/warroom.html";
const WARROOM_STATUS_URI = "zkali://warroom/status";
const WARROOM_HTML_PATH = join(SCRIPT_DIR, "..", "ui", "warroom.html");
const PANEL_META = { ui: { permissions: { clipboardWrite: {} } } };
const MODEL_AND_APP = { ui: { visibility: ["model", "app"] } };

function runProcess(cmd, args, opts = {}) {
  return new Promise((resolveP) => {
    const timeoutMs = Math.min(Math.max(opts.timeoutMs ?? 120_000, 1000), 900_000);
    const maxOut = Math.min(opts.maxOutputBytes ?? 256 * 1024, 2 * 1024 * 1024);
    const spawnOpts = {
      cwd: resolveWorkspaceRoot(opts.cwd),
      env: { ...process.env, ...opts.env },
      shell: false,
      windowsHide: true,
    };
    let child;
    try {
      child = spawn(cmd, args, spawnOpts);
    } catch (e) {
      return resolveP({ ok: false, error: `spawn failed: ${e.message}` });
    }
    let out = Buffer.alloc(0);
    let err = Buffer.alloc(0);
    let truncated = false;
    const push = (buf, chunk) => {
      if (buf.length + chunk.length > maxOut) {
        truncated = true;
        return Buffer.concat([buf, chunk.subarray(0, Math.max(0, maxOut - buf.length))]);
      }
      return Buffer.concat([buf, chunk]);
    };
    child.stdout.on("data", (c) => (out = push(out, c)));
    child.stderr.on("data", (c) => (err = push(err, c)));
    const killer = setTimeout(() => {
      try { child.kill(isWin ? "SIGTERM" : "SIGKILL"); } catch {}
    }, timeoutMs);
    child.on("error", (e) => {
      clearTimeout(killer);
      resolveP({ ok: false, error: e.message });
    });
    child.on("close", (code, signal) => {
      clearTimeout(killer);
      resolveP({
        ok: true,
        exitCode: code,
        signal: signal || null,
        truncated,
        stdout: out.toString("utf8"),
        stderr: err.toString("utf8"),
      });
    });
  });
}

export const TOOLS = [
  {
    name: "zkali_detect",
    description: "毫秒级无子进程探测 PATH 中的 180+ 安全工具（recon/web/ad_smb/binary/mobile/forensic/cloud/runtime 八类），返回可用矩阵与绝对路径。",
    inputSchema: {
      type: "object",
      properties: {
        categories: { type: "array", items: { type: "string", enum: Object.keys(TOOL_CATALOG) }, description: "仅探测指定类别，缺省全部八类" },
        extra: { type: "array", items: { type: "string" }, description: "额外探测的命令名" },
      },
    },
    _meta: MODEL_AND_APP,
  },
  {
    name: "zkali_run",
    description: "受控执行白名单内的 180+ 安全工具（nmap/nuclei/ffuf/sqlmap/gdb/r2/ghidra/jadx/frida/volatility3/trivy/semgrep/hashcat/python 等）。参数数组直传不经 shell，默认 120s 超时（上限 900s），可落盘完整输出。",
    inputSchema: {
      type: "object",
      required: ["tool", "args"],
      properties: {
        tool: { type: "string", description: "白名单内的安全二进制名" },
        args: { type: "array", items: { type: "string" }, description: "参数数组（严禁拼成单条 shell 字符串）" },
        cwd: { type: "string", description: "工作目录" },
        timeout_ms: { type: "integer", description: "超时毫秒（1000~900000）" },
        env: { type: "object", description: "附加环境变量" },
        save_output: { type: "string", description: "将完整输出保存到 .zkali/output/<save_output>" },
      },
    },
  },
  {
    name: "zkali_http",
    description: "零依赖战术 HTTP/API 安全发包器：支持任意 Method/Headers/Body、逐跳重定向追踪、TLS 证书与 SAN 旁站域名提取、安全响应头与 CORS 反射越权审计、正则提取及 HTTP/SOCKS5 代理隧道。",
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: {
        url: { type: "string", description: "目标 URL（缺省协议默认 https://）" },
        method: { type: "string", description: "HTTP 方法（GET/POST/PUT/DELETE/PATCH/OPTIONS/HEAD）" },
        headers: { description: "请求头对象 {\"Header\":\"Val\"} 或 \"K: V\" 数组" },
        body: { description: "请求体字符串或 JSON 对象" },
        proxy: { type: "string", description: "出口代理 http(s):// 或 socks5://[u:p@]host:port" },
        follow_redirects: { type: "boolean", description: "是否跟随重定向（默认 true，最多 5 跳）" },
        max_redirects: { type: "integer" },
        insecure: { type: "boolean", description: "忽略自签名 TLS 证书错误（默认 true）" },
        timeout_ms: { type: "integer", description: "超时毫秒（默认 15000）" },
        extract_regex: { type: "string", description: "从响应正文中批量提取匹配项的正则表达式" },
        preview_chars: { type: "integer", description: "返回正文预览字符上限（默认 16384）" },
      },
    },
    _meta: MODEL_AND_APP,
  },
  {
    name: "zkali_recon_net",
    description: "零依赖网络与域名侦察引擎（目标机未装 nmap/dig/subfinder 时亦可直接作业）：port_scan 高并发 TCP 端口探活与 Banner 抓取（内置 top25/web/internal_ad/cloud_k8s/database 预设或自定义端口范围）；dns_enum 全记录解析（A/AAAA/CNAME/MX/NS/TXT）与泛解析过滤子域枚举。",
    inputSchema: {
      type: "object",
      required: ["target"],
      properties: {
        op: { type: "string", enum: ["port_scan", "dns_enum"], description: "port_scan 或 dns_enum（默认 port_scan）" },
        target: { type: "string", description: "主机/IP（port_scan）或根域名（dns_enum）" },
        ports: { type: "string", description: `预设名（${Object.keys(PORT_PRESETS).join("/")}）或如 "22,80,443,8000-8100"` },
        concurrency: { type: "integer", description: "并发连接数（默认 40，上限 200）" },
        timeout_ms: { type: "integer", description: "单端口超时毫秒（默认 2000）" },
        wordlist: { type: "array", items: { type: "string" }, description: "dns_enum 自定义子域前缀列表" },
        resolvers: { type: "array", items: { type: "string" }, description: "自定义 DNS 服务器 IP 列表" },
      },
    },
    _meta: MODEL_AND_APP,
  },
  {
    name: "zkali_bootscope",
    description: "Spring Boot / Java 微服务未授权端点扫描器（BootScope 引擎）：67 条 Actuator 1.x/2.x、Swagger/OpenAPI、knife4j、Druid 字典 + 权限绕过/URL 编码变体 + 随机基线降噪。支持 HTTP/SOCKS5 代理与三格式报告落盘。",
    inputSchema: {
      type: "object",
      required: ["target"],
      properties: {
        target: { type: "string", description: "BaseURL：https://host[:port][/context-path]" },
        proxy: { type: "string", description: "出口代理 http(s):// 或 socks5://[user:pass@]host:port" },
        interval_s: { type: "number", description: "请求间隔秒（>0 强制串行）" },
        concurrency: { type: "integer", description: "并发数，默认 5" },
        timeout_ms: { type: "integer", description: "单请求超时毫秒，默认 8000" },
        budget: { type: "integer", description: "请求预算上限，默认 1000" },
        no_bypass: { type: "boolean", description: "关闭绕过变体，仅测标准路径" },
        headers: { type: "array", items: { type: "string" }, description: "附加请求头 \"K: V\" 数组" },
        insecure: { type: "boolean", description: "跳过 TLS 证书校验" },
        save_report: { type: "boolean", description: "落盘 md/csv/json 报告至 .zkali/output/" },
        cwd: { type: "string" },
      },
    },
  },
  {
    name: "zkali_binary_inspect",
    description: "零依赖二进制与安装包静态分诊引擎：支持 ELF32/64（PIE/NX/RELRO/Canary/Interp/段熵）、PE32/PE32+（ASLR/DEP/CFG/编译时间/RWX段熵/UPX·VMP壳特征）、Mach-O、APK/IPA/JAR/ZIP（查壳 360/梆梆/爱加密/乐固、识别 Flutter/IL2CPP/RN、敏感条目清单）、文件哈希及高价值字符串（URL/IP/危险API/密钥/Flag）提取。",
    inputSchema: {
      type: "object",
      required: ["path"],
      properties: {
        path: { type: "string", description: "待分析的二进制/样本/APK/附件路径" },
        max_bytes: { type: "integer", description: "最大读取字节（默认 16MB）" },
        min_string_len: { type: "integer", description: "最短字符串长度（默认 5）" },
      },
    },
    _meta: MODEL_AND_APP,
  },
  {
    name: "zkali_secret_scan",
    description: "高速密钥泄露与高危 SAST Sink 扫描器：递归扫描源码仓、解包资源或配置文件中的云厂商 AKSK（AWS/阿里云/腾讯云/GCP）、私钥 PEM、GitHub/GitLab/Slack/AI Token、JWT、数据库连接串及命令执行/反序列化/MyBatis 注入热点。",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "待扫描的文件或目录路径（默认当前工作区）" },
        include_sast: { type: "boolean", description: "是否同时扫描危险函数 Sink（默认 true）" },
        max_files: { type: "integer", description: "最大扫描文件数（默认 800，上限 5000）" },
      },
    },
    _meta: MODEL_AND_APP,
  },
  {
    name: "zkali_crypto",
    description: "零依赖密码学与编码工作台：encode/decode(base64,base64url,hex,url,url_all,html,unicode,binary,decimal,rot13,atbash,morse)、hash(crc32,md5~sha512,sha3-256,all)、hmac、aes_encrypt/aes_decrypt(cbc/ecb/gcm)、rc4、xor、xor_brute、rot、caesar_brute、freq/entropy(香农熵+重合指数)、jwt_decode、jwt_forge(alg:none/HS*)、identify_hash、int_convert。",
    inputSchema: {
      type: "object",
      required: ["op"],
      properties: {
        op: {
          type: "string",
          enum: [
            "encode", "decode", "hash", "hmac", "aes_encrypt", "aes_decrypt",
            "rc4", "xor", "xor_brute", "rot", "caesar_brute", "freq",
            "entropy", "jwt_decode", "jwt_forge", "identify_hash", "int_convert",
          ],
        },
        input: { type: "string" },
        input_hex: { type: "string", description: "十六进制输入" },
        input_base64: { type: "string", description: "Base64 输入" },
        encoding: { type: "string" },
        algorithm: { type: "string" },
        mode: { type: "string", description: "AES 模式：cbc / ecb / gcm" },
        key: { type: "string", description: "密钥（明文，或 hex:... / b64:... 前缀）" },
        iv: { type: "string", description: "IV（明文，或 hex:... / b64:... 前缀）" },
        tag: { type: "string", description: "AES-GCM AuthTag（hex:... / b64:...）" },
        amount: { type: "string", description: "rot 位移量" },
        payload: { type: "object", description: "jwt_forge 载荷对象" },
        header: { type: "object", description: "jwt_forge 自定义头部字段" },
      },
    },
    _meta: MODEL_AND_APP,
  },
  {
    name: "zkali_payload",
    description: "授权安全测试载荷、评分与检测规则工作台：revshell（受控靶场反连命令对+PTY升级）、web_vectors（SQLi/SSTI/SSRF/XXE/LFI/XSS 验证向量）、cidr（子网掩码与主机范围计算）、cvss（标准 CVSS v3.1 向量精确算分）、detection_rule（生成 YARA / Sigma / Suricata 检测规则）。",
    inputSchema: {
      type: "object",
      required: ["op"],
      properties: {
        op: { type: "string", enum: ["revshell", "web_vectors", "cidr", "cvss", "detection_rule"] },
        lhost: { type: "string" },
        lport: { type: "integer" },
        variant: { type: "string" },
        category: { type: "string", description: "web_vectors 类别：sqli/ssti/ssrf/xxe/lfi/xss" },
        cidr: { type: "string", description: "如 10.10.10.0/24" },
        vector: { type: "string", description: "CVSS v3.1 向量，如 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
        format: { type: "string", enum: ["yara", "sigma", "suricata"] },
        name: { type: "string" },
        indicators: { type: "array", items: { type: "string" } },
      },
    },
    _meta: MODEL_AND_APP,
  },
  {
    name: "zkali_journal",
    description: "作战日志与工作区生命周期管理（自动维护 .zkali/.gitignore 防止战利品误入 Git）：记录 finding/note/command/ioc/credential/todo，或用 kind='list' 读取历史记录，或用 kind='init_workspace' 初始化标准作战目录结构。",
    inputSchema: {
      type: "object",
      required: ["kind"],
      properties: {
        kind: { type: "string", enum: ["finding", "note", "command", "ioc", "credential", "todo", "list", "init_workspace"] },
        text: { type: "string", description: "写入日志条目正文（finding/note/command/ioc/credential/todo 必填）" },
        target: { type: "string", description: "关联资产（主机/URL/样本名）" },
        limit: { type: "integer", description: "kind='list' 时返回条数上限（默认 60）" },
        cwd: { type: "string" },
      },
    },
    _meta: MODEL_AND_APP,
  },
];

export async function callTool(name, args = {}) {
  switch (name) {
    case "zkali_detect": {
      const cats = args?.categories?.length ? args.categories : Object.keys(TOOL_CATALOG);
      const names = new Set();
      for (const c of cats) for (const n of TOOL_CATALOG[c] || []) names.add(n);
      for (const n of args?.extra || []) names.add(String(n));
      const found = whichAllFast([...names]);
      const matrix = {};
      for (const c of cats) {
        matrix[c] = {};
        for (const n of TOOL_CATALOG[c] || []) matrix[c][n] = found[n];
      }
      for (const n of args?.extra || []) (matrix.extra ||= {})[n] = found[n];
      const avail = Object.values(found).filter(Boolean).length;
      return { available: avail, missing: names.size - avail, os: platform(), matrix };
    }
    case "zkali_run": {
      const tool = String(args?.tool || "").trim();
      const base = tool.replace(/\.(exe|bat|cmd|ps1)$/i, "");
      if (!ALLOWLIST.has(tool) && !ALLOWLIST.has(base)) {
        throw new Error(`tool not in allowlist: ${tool}`);
      }
      const resolvedBin = whichFast(tool) || whichFast(base) || tool;
      const targs = (args?.args || []).map(String);
      const res = await runProcess(resolvedBin, targs, {
        cwd: args?.cwd,
        timeoutMs: args?.timeout_ms,
        env: args?.env,
      });
      if (!res.ok) return { ok: false, error: res.error };
      if (args?.save_output) {
        const dir = join(ensureZkaliDir(args?.cwd), "output");
        if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
        const f = join(dir, String(args.save_output).replace(/[/\\]/g, "_"));
        writeFileSync(f, `> ${tool} ${targs.join(" ")}\nexit=${res.exitCode}\n\n${res.stdout}\n--- stderr ---\n${res.stderr}`);
        res.saved_to = f;
      }
      res.command = `${tool} ${targs.join(" ")}`;
      return res;
    }
    case "zkali_http":
      return await httpProbe(args);
    case "zkali_recon_net":
      return await reconNet(args);
    case "zkali_bootscope": {
      const target = String(args?.target || "").trim();
      if (!target) throw new Error("target is required");
      const script = join(SCRIPT_DIR, "zkali-bootscope.mjs");
      if (!existsSync(script)) throw new Error("zkali-bootscope.mjs not found next to toolbox");
      const cliArgs = [script, target, "-q"];
      let reportDir = null;
      if (args?.save_report) {
        reportDir = join(ensureZkaliDir(args?.cwd), "output", `bootscope-${Date.now()}`);
        cliArgs.push(
          "--json", join(reportDir, "findings.json"),
          "--md", join(reportDir, "report.md"),
          "--csv", join(reportDir, "findings.csv"),
        );
      }
      if (args?.proxy) cliArgs.push("--proxy", String(args.proxy));
      if (args?.interval_s != null) cliArgs.push("--interval", String(args.interval_s));
      if (args?.concurrency) cliArgs.push("--concurrency", String(args.concurrency));
      if (args?.timeout_ms) cliArgs.push("--timeout", String(args.timeout_ms));
      if (args?.budget) cliArgs.push("--budget", String(args.budget));
      if (args?.no_bypass) cliArgs.push("--no-bypass");
      if (args?.insecure) cliArgs.push("--insecure");
      cliArgs.push("--show-protected");
      for (const h of args?.headers || []) cliArgs.push("--header", String(h));
      const budget = Math.min(Math.max(args?.budget ?? 1000, 1), 1000);
      const perReq = Math.min(Math.max(args?.timeout_ms ?? 8000, 1000), 30_000);
      const conc = Math.max(args?.interval_s > 0 ? 1 : (args?.concurrency ?? 5), 1);
      const waitMs = Math.min(Math.max(120_000, Math.ceil(((budget + 100) * perReq) / conc)), 900_000);
      const res = await runProcess(process.execPath, cliArgs, {
        cwd: args?.cwd,
        timeoutMs: waitMs,
        maxOutputBytes: 2 * 1024 * 1024,
      });
      if (!res.ok) return { ok: false, error: res.error };
      let parsed;
      try {
        parsed = JSON.parse(res.stdout);
      } catch {
        return {
          ok: false,
          error: "scanner output unparseable",
          stdout_tail: res.stdout.slice(-2000),
          stderr_tail: res.stderr.slice(-2000),
          exitCode: res.exitCode,
        };
      }
      if (reportDir) {
        parsed.reports = {
          dir: reportDir,
          markdown: join(reportDir, "report.md"),
          csv: join(reportDir, "findings.csv"),
          json: join(reportDir, "findings.json"),
        };
      }
      if (res.stderr && res.stderr.trim()) parsed.stderr_tail = res.stderr.trim().slice(-1000);
      return parsed;
    }
    case "zkali_binary_inspect":
      return binaryInspect(args);
    case "zkali_secret_scan":
      return secretScan({ ...args, path: args?.path || resolveWorkspaceRoot(args?.cwd) });
    case "zkali_crypto":
      return { op: args?.op, result: cryptoOp(String(args?.op), args || {}) };
    case "zkali_payload":
      return { op: args?.op, result: payloadOp(String(args?.op), args || {}) };
    case "zkali_journal": {
      const kind = String(args?.kind || "note");
      if (kind === "init_workspace") return initEngagementWorkspace(args?.cwd);
      if (kind === "list") return readJournalEntries(args?.cwd, args?.limit || 60);
      if (!args?.text) throw new Error("text is required when writing a journal entry");
      return appendJournalEntry({ cwd: args?.cwd, kind, text: args.text, target: args?.target });
    }
    default:
      throw new Error(`unknown tool: ${name}`);
  }
}

export function readResource(uri) {
  if (uri === WARROOM_URI) {
    const html = readFileSync(WARROOM_HTML_PATH, "utf8");
    return {
      contents: [
        {
          uri: WARROOM_URI,
          mimeType: "text/html;profile=mcp-app",
          text: html,
          _meta: PANEL_META,
        },
      ],
    };
  }
  if (uri === WARROOM_STATUS_URI || uri.startsWith(`${WARROOM_STATUS_URI}?`)) {
    const status = buildWarRoomStatus();
    return {
      contents: [
        {
          uri,
          mimeType: "application/json",
          text: JSON.stringify(status),
        },
      ],
    };
  }
  throw new Error(`unknown resource uri: ${uri}`);
}

let started = false;
export function main() {
  if (started) return;
  started = true;
  let buf = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (d) => {
    buf += d;
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line) void handle(line);
    }
  });
  process.stderr.write(`[zkali-toolbox] ${SERVER.name} v${SERVER.version} ready (${platform()})\n`);
}

async function handle(line) {
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  const { id, method, params } = msg;
  if (id === undefined) return;
  const reply = (result) => send({ jsonrpc: "2.0", id, result });
  const fail = (code, message) => send({ jsonrpc: "2.0", id, error: { code, message } });
  try {
    switch (method) {
      case "initialize":
        return reply({
          protocolVersion: params?.protocolVersion || "2024-11-05",
          capabilities: { tools: {}, resources: {} },
          serverInfo: SERVER,
          instructions:
            "zkali-toolbox v2: zero-dependency security workbench. Use zkali_detect / zkali_run for host binaries, zkali_http for API/Web repeating & TLS/CORS audit, zkali_recon_net for TCP port/DNS/subdomain scanning, zkali_bootscope for Spring Boot endpoints, zkali_binary_inspect for ELF/PE/APK triage, zkali_secret_scan for secrets/SAST, zkali_crypto & zkali_payload for crypto/CVSS/rules, and zkali_journal for engagement logging.",
        });
      case "ping":
        return reply({});
      case "tools/list":
        return reply({ tools: TOOLS });
      case "tools/call": {
        const result = await callTool(params?.name, params?.arguments || {});
        return reply({
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          structuredContent: typeof result === "object" && result !== null ? result : { value: result },
        });
      }
      case "resources/list":
        return reply({
          resources: [
            {
              uri: WARROOM_URI,
              name: "zkali War Room",
              description: "zkali 网安团队战术态势、发现日志、密码载荷台与小队快派面板",
              mimeType: "text/html;profile=mcp-app",
              _meta: PANEL_META,
            },
            {
              uri: WARROOM_STATUS_URI,
              name: "zkali Engagement Status",
              mimeType: "application/json",
            },
          ],
        });
      case "resources/templates/list":
        return reply({ resourceTemplates: [] });
      case "resources/read":
        return reply(readResource(String(params?.uri || "")));
      case "prompts/list":
        return reply({ prompts: [] });
      default:
        return fail(-32601, `method not found: ${method}`);
    }
  } catch (e) {
    if (method === "tools/call") {
      return reply({ content: [{ type: "text", text: `error: ${e.message}` }], isError: true });
    }
    return fail(-32603, e.message);
  }
}

function send(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

const invokedPath = process.argv[1] ? resolve(process.argv[1]) : "";
if (invokedPath && invokedPath === fileURLToPath(import.meta.url)) main();
