/**
 * Pure Node.js Binary/Archive Triage (ELF, PE/COFF, Mach-O, APK/IPA/ZIP)
 * & Workspace Secret / SAST Sink Scanner. Zero external dependencies.
 */
import { createHash } from "node:crypto";
import { openSync, readSync, closeSync, statSync, readdirSync, readFileSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import { shannonEntropy } from "./crypto-payload.mjs";

const ELF_MACHINES = { 3: "x86", 8: "MIPS", 40: "ARM", 62: "x86_64", 183: "AArch64", 243: "RISC-V" };
const PE_MACHINES = { 0x014c: "x86", 0x8664: "x64", 0xaa64: "ARM64", 0x01c4: "ARMNT" };
const DANGEROUS_SYMS = [
  "gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "sscanf",
  "system", "popen", "execve", "WinExec", "ShellExecute", "CreateProcess",
  "VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "LoadLibrary",
  "dlopen", "dlsym", "ptrace", "IsDebuggerPresent", "JNI_OnLoad", "RegisterNatives",
];

function parseElfHeader(buf) {
  if (buf.length < 64) return null;
  const is64 = buf[4] === 2;
  const le = buf[5] === 1;
  const u16 = (off) => (le ? buf.readUInt16LE(off) : buf.readUInt16BE(off));
  const u32 = (off) => (le ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
  const u64 = (off) => (le ? buf.readBigUInt64LE(off) : buf.readBigUInt64BE(off));

  const eType = u16(16);
  const eMachine = u16(18);
  const entry = is64 ? `0x${u64(24).toString(16)}` : `0x${u32(24).toString(16)}`;
  const phOff = is64 ? Number(u64(32)) : u32(28);
  const shOff = is64 ? Number(u64(40)) : u32(32);
  const phEntSize = u16(is64 ? 54 : 42);
  const phNum = u16(is64 ? 56 : 44);
  const shEntSize = u16(is64 ? 58 : 46);
  const shNum = u16(is64 ? 60 : 48);
  const shStrNdx = u16(is64 ? 62 : 50);

  let nx = null;
  let relro = false;
  let interp = null;
  for (let i = 0; i < phNum && phOff + (i + 1) * phEntSize <= buf.length; i++) {
    const base = phOff + i * phEntSize;
    const pType = u32(base);
    const pFlags = is64 ? u32(base + 4) : u32(base + 24);
    const pOffset = is64 ? Number(u64(base + 8)) : u32(base + 4);
    const pFilesz = is64 ? Number(u64(base + 32)) : u32(base + 16);
    if (pType === 0x6474e551) nx = (pFlags & 1) === 0; // PT_GNU_STACK: PF_X == 0 => NX enabled
    if (pType === 0x6474e552) relro = true; // PT_GNU_RELRO
    if (pType === 3 && pOffset + pFilesz <= buf.length) {
      interp = buf.subarray(pOffset, pOffset + pFilesz).toString("utf8").replace(/\0+$/, "");
    }
  }

  const sections = [];
  let strTabOff = 0;
  if (shStrNdx < shNum && shOff + (shStrNdx + 1) * shEntSize <= buf.length) {
    const sb = shOff + shStrNdx * shEntSize;
    strTabOff = is64 ? Number(u64(sb + 24)) : u32(sb + 16);
  }
  for (let i = 0; i < Math.min(shNum, 48) && shOff + (i + 1) * shEntSize <= buf.length; i++) {
    const b = shOff + i * shEntSize;
    const nameOff = u32(b);
    const sOff = is64 ? Number(u64(b + 24)) : u32(b + 16);
    const sSize = is64 ? Number(u64(b + 32)) : u32(b + 20);
    let name = "";
    if (strTabOff && strTabOff + nameOff < buf.length) {
      const end = buf.indexOf(0, strTabOff + nameOff);
      name = buf.subarray(strTabOff + nameOff, end > 0 ? Math.min(end, strTabOff + nameOff + 64) : strTabOff + nameOff + 32).toString("utf8");
    }
    const entropy = sSize > 0 && sOff + sSize <= buf.length ? shannonEntropy(buf.subarray(sOff, sOff + Math.min(sSize, 262_144))) : 0;
    if (name || sSize > 0) sections.push({ name, offset: sOff, size: sSize, entropy });
  }

  const rawAscii = buf.toString("latin1");
  return {
    format: is64 ? "ELF64" : "ELF32",
    endian: le ? "little" : "big",
    arch: ELF_MACHINES[eMachine] || `machine_${eMachine}`,
    type: eType === 2 ? "EXEC (No PIE)" : eType === 3 ? "DYN (PIE / Shared)" : `type_${eType}`,
    entry,
    interp,
    mitigations: {
      pie: eType === 3,
      nx,
      relro: relro ? (rawAscii.includes("BIND_NOW") ? "partial_or_full" : "partial") : "none",
      canaryHint: rawAscii.includes("__stack_chk_fail"),
      fortifyHint: rawAscii.includes("_chk@"),
    },
    sections: sections.slice(0, 24),
  };
}

function parsePeHeader(buf) {
  if (buf.length < 0x100) return null;
  const peOff = buf.readUInt32LE(0x3c);
  if (peOff + 24 > buf.length || buf.subarray(peOff, peOff + 4).toString("ascii") !== "PE\0\0") return null;
  const machine = buf.readUInt16LE(peOff + 4);
  const numSections = buf.readUInt16LE(peOff + 6);
  const timestamp = buf.readUInt32LE(peOff + 8);
  const optSize = buf.readUInt16LE(peOff + 20);
  const characteristics = buf.readUInt16LE(peOff + 22);
  const optOff = peOff + 24;
  if (optOff + optSize > buf.length) return null;
  const magic = buf.readUInt16LE(optOff);
  const is64 = magic === 0x20b;
  const entryRva = buf.readUInt32LE(optOff + 16);
  const imageBase = is64 ? `0x${buf.readBigUInt64LE(optOff + 24).toString(16)}` : `0x${buf.readUInt32LE(optOff + 28).toString(16)}`;
  const dllChars = buf.readUInt16LE(optOff + 70);

  const secTableOff = optOff + optSize;
  const sections = [];
  const packerHints = [];
  for (let i = 0; i < Math.min(numSections, 32) && secTableOff + (i + 1) * 40 <= buf.length; i++) {
    const sb = secTableOff + i * 40;
    const name = buf.subarray(sb, sb + 8).toString("utf8").replace(/\0+$/, "");
    const vsize = buf.readUInt32LE(sb + 8);
    const rva = buf.readUInt32LE(sb + 12);
    const rawSize = buf.readUInt32LE(sb + 16);
    const rawPtr = buf.readUInt32LE(sb + 20);
    const flags = buf.readUInt32LE(sb + 36);
    const entropy = rawSize > 0 && rawPtr + rawSize <= buf.length
      ? shannonEntropy(buf.subarray(rawPtr, rawPtr + Math.min(rawSize, 262_144)))
      : 0;
    const rwx = `${flags & 0x40000000 ? "R" : "-"}${flags & 0x80000000 ? "W" : "-"}${flags & 0x20000000 ? "X" : "-"}`;
    if (/^UPX/i.test(name)) packerHints.push("UPX");
    if (/^\.vmp/i.test(name)) packerHints.push("VMProtect");
    if (/^\.themida/i.test(name)) packerHints.push("Themida");
    if (entropy > 7.25 && rawSize > 4096) packerHints.push(`high-entropy:${name}(${entropy})`);
    sections.push({ name, rva: `0x${rva.toString(16)}`, virtualSize: vsize, rawSize, permissions: rwx, entropy });
  }

  return {
    format: is64 ? "PE32+ (64-bit)" : "PE32 (32-bit)",
    arch: PE_MACHINES[machine] || `0x${machine.toString(16)}`,
    isDll: Boolean(characteristics & 0x2000),
    compileTimeUtc: new Date(timestamp * 1000).toISOString(),
    imageBase,
    entryRva: `0x${entryRva.toString(16)}`,
    mitigations: {
      aslr: Boolean(dllChars & 0x0040),
      highEntropyVa: Boolean(dllChars & 0x0020),
      depNx: Boolean(dllChars & 0x0100),
      cfg: Boolean(dllChars & 0x4000),
      noSeh: Boolean(dllChars & 0x0400),
    },
    packerHints,
    sections,
  };
}

function parseZipEntries(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return null;
  const totalEntries = buf.readUInt16LE(eocd + 10);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  if (cdOffset >= buf.length) return { totalEntries, entries: [] };
  const entries = [];
  let pos = cdOffset;
  while (pos + 46 <= buf.length && buf.readUInt32LE(pos) === 0x02014b50 && entries.length < 400) {
    const flags = buf.readUInt16LE(pos + 8);
    const compSize = buf.readUInt32LE(pos + 20);
    const uncompSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const name = buf.subarray(pos + 46, pos + 46 + nameLen).toString("utf8");
    entries.push({ name, compressed: compSize, uncompressed: uncompSize, encryptedFlag: Boolean(flags & 1) });
    pos += 46 + nameLen + extraLen + commentLen;
  }
  const names = entries.map((e) => e.name);
  const mobileIndicators = [];
  if (names.includes("AndroidManifest.xml")) mobileIndicators.push("Android APK");
  if (names.some((n) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(n))) mobileIndicators.push("iOS IPA");
  if (names.some((n) => /libflutter\.so$/i.test(n))) mobileIndicators.push("Flutter");
  if (names.some((n) => /libil2cpp\.so$/i.test(n))) mobileIndicators.push("Unity IL2CPP");
  if (names.some((n) => /index\.android\.bundle$/i.test(n))) mobileIndicators.push("React Native");
  if (names.some((n) => /lib(jiagu|jgdtc)\.so/i.test(n))) mobileIndicators.push("Packer:360加固");
  if (names.some((n) => /lib(SecShell|DexHelper)\.so/i.test(n))) mobileIndicators.push("Packer:梆梆");
  if (names.some((n) => /libexec(main)?\.so/i.test(n))) mobileIndicators.push("Packer:爱加密");
  if (names.some((n) => /lib(shella|tup)\.so/i.test(n))) mobileIndicators.push("Packer:腾讯乐固");

  return {
    format: mobileIndicators[0] || "ZIP/JAR Archive",
    totalEntries,
    mobileIndicators,
    notableEntries: entries.filter((e) =>
      /AndroidManifest\.xml|Info\.plist|\.dex$|\.so$|\.dll$|\.exe$|config|secret|key|\.env/i.test(e.name),
    ).slice(0, 60),
    sampleEntries: entries.slice(0, 40),
  };
}

function extractInterestingStrings(buf, minLen = 5) {
  const ascii = [];
  let cur = "";
  const limit = Math.min(buf.length, 4 * 1024 * 1024);
  for (let i = 0; i < limit; i++) {
    const b = buf[i];
    if (b >= 32 && b < 127) {
      cur += String.fromCharCode(b);
    } else {
      if (cur.length >= minLen) ascii.push(cur);
      cur = "";
    }
  }
  if (cur.length >= minLen) ascii.push(cur);

  const urls = new Set();
  const ips = new Set();
  const dangerousApis = new Set();
  const flagsAndKeys = new Set();
  for (const s of ascii) {
    if (/https?:\/\/[^\s"'<>]{4,120}/i.test(s)) urls.add(s.slice(0, 160));
    if (/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b/.test(s)) ips.add(s.slice(0, 80));
    for (const sym of DANGEROUS_SYMS) {
      if (s === sym || s.startsWith(`${sym}@`)) dangerousApis.add(sym);
    }
    if (/flag\{|ctf\{|BEGIN [A-Z ]*PRIVATE KEY|Authorization:|api[_-]?key|secret|password|SELECT\s+.+\s+FROM/i.test(s)) {
      flagsAndKeys.add(s.slice(0, 160));
    }
  }
  return {
    totalStrings: ascii.length,
    urls: [...urls].slice(0, 30),
    ips: [...ips].slice(0, 25),
    dangerousApis: [...dangerousApis],
    highInterest: [...flagsAndKeys].slice(0, 40),
    sample: ascii.slice(0, 30),
  };
}

export function binaryInspect(args = {}) {
  const filePath = resolve(String(args.path || ""));
  const st = statSync(filePath);
  const readCap = Math.min(st.size, args.max_bytes || 16 * 1024 * 1024);
  const buf = Buffer.alloc(readCap);
  const fd = openSync(filePath, "r");
  try {
    readSync(fd, buf, 0, readCap, 0);
  } finally {
    closeSync(fd);
  }

  const hashes = {
    md5: createHash("md5").update(buf).digest("hex"),
    sha1: createHash("sha1").update(buf).digest("hex"),
    sha256: createHash("sha256").update(buf).digest("hex"),
  };

  let parsed = { format: "Unknown / Raw Binary", magicHex: buf.subarray(0, 16).toString("hex") };
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    parsed = parseElfHeader(buf) || parsed;
  } else if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    parsed = parsePeHeader(buf) || { format: "DOS/MZ Executable" };
  } else if (buf.length >= 4 && [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(buf.readUInt32BE(0))) {
    parsed = { format: buf.readUInt32BE(0) === 0xcafebabe ? "Mach-O Universal / Java Class" : "Mach-O Binary", magicHex: buf.subarray(0, 16).toString("hex") };
  } else if (buf.length >= 4 && buf.readUInt32LE(0) === 0x04034b50) {
    parsed = parseZipEntries(buf) || { format: "ZIP Archive" };
  } else if (buf.length >= 8 && buf.subarray(0, 8).toString("hex") === "89504e470d0a1a0a") {
    parsed = { format: "PNG Image", width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
  } else if (buf.subarray(0, 5).toString("ascii") === "%PDF-") {
    parsed = { format: `PDF Document (${buf.subarray(0, 8).toString("ascii")})` };
  }

  return {
    path: filePath,
    sizeBytes: st.size,
    analyzedBytes: readCap,
    entropy: shannonEntropy(buf),
    hashes,
    details: parsed,
    strings: extractInterestingStrings(buf, args.min_string_len || 5),
  };
}

const SECRET_PATTERNS = [
  { id: "aws_access_key", severity: "critical", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "aliyun_access_key", severity: "critical", re: /\bLTAI[0-9A-Za-z]{16,24}\b/g },
  { id: "tencent_secret_id", severity: "critical", re: /\bAKID[0-9A-Za-z]{32}\b/g },
  { id: "google_api_key", severity: "high", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "private_key_pem", severity: "critical", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g },
  { id: "github_token", severity: "critical", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36,}\b|\bgithub_pat_[0-9A-Za-z_]{50,}\b/g },
  { id: "gitlab_token", severity: "critical", re: /\bglpat-[0-9A-Za-z_-]{20,}\b/g },
  { id: "slack_token", severity: "high", re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { id: "openai_or_sk_key", severity: "high", re: /\bsk-(?:proj-|ant-|or-v1-)?[0-9A-Za-z_-]{28,}\b/g },
  { id: "jwt_token", severity: "medium", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { id: "db_connection_uri", severity: "critical", re: /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp):\/\/[^/\s"']+:[^@\s"']+@[^\s"']+/gi },
  { id: "webhook_im", severity: "high", re: /https:\/\/(?:oapi\.dingtalk\.com\/robot\/send\?access_token=|open\.feishu\.cn\/open-apis\/bot\/v2\/hook\/|hooks\.slack\.com\/services\/)[^\s"']+/g },
  { id: "generic_secret_assign", severity: "medium", re: /\b(?:api[_-]?key|secret[_-]?key|app[_-]?secret|access[_-]?token|jwt[_-]?secret|private[_-]?key|db[_-]?password)\s*[:=]\s*["']([^"'\s]{12,120})["']/gi },
];

const SAST_SINKS = [
  { id: "sast_js_child_exec", severity: "medium", re: /\b(?:exec|execSync|spawnSync)\s*\([^)]*(?:\$\{|\+)/g },
  { id: "sast_py_unsafe_deser", severity: "high", re: /\b(?:pickle\.loads?|yaml\.(?:unsafe_)?load|marshal\.loads)\s*\(/g },
  { id: "sast_py_shell_true", severity: "high", re: /\bsubprocess\.(?:Popen|run|call|check_output)\s*\([^)]*shell\s*=\s*True/g },
  { id: "sast_java_deser_sink", severity: "high", re: /\b(?:ObjectInputStream|JSON\.parseObject|XMLDecoder|Yaml\s*\(\s*\)\.load|SpelExpressionParser)\b/g },
  { id: "sast_mybatis_sqli", severity: "high", re: /\$\{[a-zA-Z0-9_.]+\}/g },
];

const SKIP_DIRS = new Set([".git", "node_modules", ".next", "dist", "build", "target", "vendor", ".venv", "__pycache__", ".zkali"]);
const SKIP_EXTS = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".mp4", ".mp3", ".zip", ".gz", ".tar", ".7z", ".pdf", ".exe", ".dll", ".so", ".dylib", ".lock"]);

function redactHit(raw) {
  const s = String(raw);
  if (s.length <= 14) return s;
  return `${s.slice(0, 8)}...${s.slice(-4)}`;
}

export function secretScan(args = {}) {
  const targetPath = resolve(String(args.path || process.cwd()));
  const includeSast = args.include_sast !== false;
  const maxFiles = Math.min(Math.max(args.max_files || 800, 1), 5000);
  const rules = includeSast ? [...SECRET_PATTERNS, ...SAST_SINKS] : SECRET_PATTERNS;

  const files = [];
  const walk = (p) => {
    if (files.length >= maxFiles) return;
    let st;
    try { st = statSync(p); } catch { return; }
    if (st.isFile()) {
      if (st.size <= 1_572_864 && !SKIP_EXTS.has(extname(p).toLowerCase())) files.push(p);
      return;
    }
    if (!st.isDirectory()) return;
    let entries;
    try { entries = readdirSync(p, { withFileTypes: true }); } catch { return; }
    for (const ent of entries) {
      if (files.length >= maxFiles) break;
      if (SKIP_DIRS.has(ent.name)) continue;
      walk(join(p, ent.name));
    }
  };
  walk(targetPath);

  const findings = [];
  for (const file of files) {
    if (findings.length >= 250) break;
    let text;
    try { text = readFileSync(file, "utf8"); } catch { continue; }
    if (text.includes("\0")) continue;
    const lines = text.split(/\r?\n/);
    for (let idx = 0; idx < lines.length && findings.length < 250; idx++) {
      const line = lines[idx];
      if (line.length > 2000) continue;
      for (const rule of rules) {
        rule.re.lastIndex = 0;
        const m = rule.re.exec(line);
        if (!m) continue;
        const rawMatch = m[1] || m[0];
        if (/^(?:example|changeme|your[_-]|placeholder|xxxx|0000|test|dummy)/i.test(rawMatch)) continue;
        findings.push({
          rule: rule.id,
          severity: rule.severity,
          file: relative(targetPath, file) || file,
          line: idx + 1,
          matchPreview: rule.id.startsWith("sast_") ? rawMatch.slice(0, 120) : redactHit(rawMatch),
          lineSnippet: line.trim().slice(0, 160),
        });
      }
    }
  }

  return {
    scannedRoot: targetPath,
    filesScanned: files.length,
    findingCount: findings.length,
    findings,
  };
}
