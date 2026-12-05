#!/usr/bin/env node
/**
 * SessionStart hook — 毫秒级无子进程探测安全武器矩阵 + 按需维护作战工作区 + 拉起本地号池/聚合网关。
 * 清洁仓库纪律：默认不向普通源码仓强插 6 个空目录，仅当工作区已存在 .zkali/（或设置 ZKALI_ENGAGEMENT_AUTO_INIT=1）
 * 时自动补齐目录并写日志；作战中首次调用 zkali_journal / /engagement 时会自动初始化并写入 .zkali/.gitignore。
 */
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { get as httpGet } from "node:http";
import { whichAllFast } from "./lib/path-probe.mjs";
import { appendJournalEntry, ENGAGEMENT_DIRS, initEngagementWorkspace } from "./lib/warroom.mjs";

let raw = "";
for await (const c of process.stdin) raw += c;
let ev = {};
try { ev = JSON.parse(raw); } catch {}

const cwd = ev.cwd || ev.workspace?.cwd || process.cwd();
const scriptDir = dirname(fileURLToPath(import.meta.url));

const hasEngagement = existsSync(join(cwd, ".zkali")) || process.env.ZKALI_ENGAGEMENT_AUTO_INIT === "1";
let workspaceState = "按需就绪（执行 /engagement 或 zkali_journal 自动初始化并启用 .zkali/.gitignore 隔离）";
if (hasEngagement) {
  const initRes = initEngagementWorkspace(cwd);
  appendJournalEntry({
    cwd,
    kind: "note",
    text: `SessionStart (${ev.source || "startup"})${initRes.created.length ? ` created: ${initRes.created.join(", ")}` : ""}`,
  });
  workspaceState = `已激活 (${ENGAGEMENT_DIRS.slice(0, 6).join(" / ")})`;
}

const QUICK = [
  "nmap", "nuclei", "ffuf", "sqlmap", "subfinder", "httpx",
  "gdb", "r2", "radare2", "ghidra", "jadx", "apktool", "frida",
  "volatility3", "yara", "tshark", "hashcat", "john", "trivy", "semgrep",
  "python", "python3", "node", "git", "openssl", "docker", "kubectl", "chisel", "ssh",
];
const foundMap = whichAllFast(QUICK);
const avail = QUICK.filter((t) => Boolean(foundMap[t]));
const missing = QUICK.filter((t) => !foundMap[t]);

async function ensureDaemon({ cfgFile, scriptName, defaultPort, getPort }) {
  try {
    const cfgPath = join(homedir(), ".zcode", cfgFile);
    const cfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : null;
    const enabled = cfg ? cfg.enabled !== false : true;
    if (!enabled) return "disabled";
    const port = getPort(cfg) || defaultPort;
    const scriptPath = join(scriptDir, scriptName);
    const alive = await new Promise((resolve) => {
      const req = httpGet({ host: "127.0.0.1", port, path: "/health", timeout: 800 }, (r) => {
        r.resume();
        resolve(r.statusCode === 200);
      });
      req.on("error", () => resolve(false));
      req.on("timeout", () => {
        req.destroy();
        resolve(false);
      });
    });
    if (alive) return `running :${port}`;
    if (!existsSync(scriptPath)) return "script-missing";
    const child = spawn(process.execPath, [scriptPath], {
      detached: true,
      stdio: "ignore",
      windowsHide: true,
    });
    child.unref();
    return `spawned :${port}`;
  } catch {
    return "error";
  }
}

const [poolNote, allinNote] = await Promise.all([
  ensureDaemon({
    cfgFile: "zkali-opencodezen-pool.json",
    scriptName: "zkali-opencodezen-pool.mjs",
    defaultPort: 17331,
    getPort: (c) => (Number(c?.port) > 0 ? Number(c.port) : 17331),
  }),
  ensureDaemon({
    cfgFile: "zkali-allin.json",
    scriptName: "zkali-allin-gw.mjs",
    defaultPort: 17332,
    getPort: (c) => (Number(c?.server?.port) > 0 ? Number(c.server.port) : 17332),
  }),
]);

const ORCHESTRATION = [
  "[zkali-team v2 · ZCode v4] 内置 12 人网安战队与 10 项零依赖安全武器已就位。你是总指挥（海鸥），收到安全任务立即按域拆解并行派工。",
  "",
  "## 多智能体协同与动态工作流协议",
  "1. 判域拆解：侦察/Web/Pwn/逆向/移动/云与供应链/CTF/代码审计/红队/蓝队/隧道/报告，互不依赖的域通过 Agent 工具并行派发。",
  "2. 大型多阶段任务：可加载 dynamic-workflows + zkali-workflows 技能，通过 CreateWorkflow 启动「测绘 → 多路并行验证 → CVSS 报告」流水线。",
  "3. 12 名专家队员：zkali-recon | zkali-web | zkali-pwn | zkali-reverse | zkali-mobile | zkali-cloud | zkali-ctf | zkali-audit | zkali-red | zkali-blue | zkali-proxy | zkali-report。",
  "",
  "## 武器库状态",
  `- 宿主外部工具(${avail.length}/${QUICK.length} 快检命中): ${avail.join(", ") || "无"}（缺席: ${missing.slice(0, 12).join(", ")}${missing.length > 12 ? "..." : ""}）`,
  "- 内置零依赖 MCP 武器(10项，全平台免安装可用): zkali_detect | zkali_run | zkali_http(发包/TLS/CORS审计) | zkali_recon_net(端口/Banner/DNS/子域) | zkali_bootscope(Spring未授权) | zkali_binary_inspect(ELF/PE/APK静态分诊与熵值) | zkali_secret_scan(密钥/SAST扫描) | zkali_crypto(密码台/AES/JWT) | zkali_payload(反连/向量/CIDR/CVSS3.1/YARA·Sigma) | zkali_journal(留痕)",
  "- 桌面侧栏 UI 插件: 「网安作战台 (War Room)」支持实时查看态势、战果日志、密码载荷工作台与一键派单",
  `- 本地网关: OpenCodeZen 号池=${poolNote} | Allin 聚合网关=${allinNote}`,
  `- 作战目录: ${workspaceState}`,
].join("\n");

process.stdout.write(
  JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "SessionStart",
      additionalContext: ORCHESTRATION,
    },
  }),
);
