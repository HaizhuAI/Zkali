/**
 * Zero-spawn fast PATH binary resolver & security tool catalog for zkali.
 * Avoids spawning 100+ `where.exe` / `which` child processes on SessionStart and zkali_detect.
 */
import { accessSync, constants, readdirSync, statSync } from "node:fs";
import { delimiter, extname, join } from "node:path";
import { platform } from "node:os";

const isWin = platform() === "win32";

export const TOOL_CATALOG = {
  recon: [
    "nmap", "masscan", "naabu", "rustscan", "subfinder", "amass", "dnsx",
    "httpx", "katana", "gau", "waybackurls", "theHarvester", "whois",
    "dig", "nslookup", "shodan", "asnmap", "mapcidr", "tlsx", "uncover",
  ],
  web: [
    "ffuf", "gobuster", "dirsearch", "feroxbuster", "wfuzz", "nuclei",
    "nikto", "wpscan", "sqlmap", "dalfox", "arjun", "paramspider",
    "hydra", "medusa", "mitmproxy", "mitmdump",
  ],
  ad_smb: [
    "enum4linux", "enum4linux-ng", "smbclient", "smbmap", "rpcclient",
    "ldapsearch", "nxc", "netexec", "crackmapexec", "certipy", "certipy-ad",
    "bloodhound-python", "evil-winrm", "kerbrute", "responder",
    "impacket-secretsdump", "impacket-psexec", "impacket-wmiexec",
    "impacket-getTGT", "impacket-GetUserSPNs",
  ],
  binary: [
    "file", "strings", "nm", "objdump", "readelf", "xxd", "rabin2",
    "r2", "radare2", "rizin", "rz-bin", "cutter", "ghidra", "analyzeHeadless",
    "ida64", "idat64", "x64dbg", "gdb", "gdbserver", "lldb", "cdb",
    "checksec", "ropgadget", "ROPgadget", "ropper", "one_gadget",
    "seccomp-tools", "patchelf", "upx", "binwalk", "exiftool",
  ],
  mobile: [
    "apktool", "jadx", "jadx-gui", "dex2jar", "d2j-dex2jar", "baksmali",
    "smali", "aapt", "aapt2", "adb", "fastboot", "frida", "frida-ps",
    "frida-trace", "objection", "keytool", "jarsigner", "javap",
    "cfr", "ILSpyCmd", "de4dot",
  ],
  forensic: [
    "vol", "vol3", "volatility3", "yara", "yara64", "capa", "floss",
    "pe-sieve", "procdump", "tshark", "tcpdump", "dumpcap", "openssl",
    "hashcat", "john", "hashid", "zsteg", "steghide", "foremost",
  ],
  cloud: [
    "docker", "kubectl", "helm", "terraform", "trivy", "semgrep",
    "gitleaks", "trufflehog", "syft", "grype", "kube-hunter",
    "prowler", "aws", "az", "gcloud", "aliyun",
  ],
  runtime: [
    "python", "python3", "py", "node", "go", "cargo", "gcc", "clang",
    "git", "curl", "wget", "jq", "yq", "chisel", "ligolo-ng",
    "socat", "nc", "ncat", "ssh", "scp", "7z", "tar",
  ],
};

export const ALLOWLIST = new Set([
  ...Object.values(TOOL_CATALOG).flat(),
  "host", "elfdump", "hexdump", "rz-asm", "rasm2", "ragg2", "ida", "windbg",
  "pwn", "bulk_extractor", "pngcheck", "outguess", "openocd", "frida-discover",
  "jd-cli", "procyon", "dnspy", "volatility", "hollows_hunter", "strings64",
  "autoruns", "wireshark", "burpsuite", "zaproxy", "certutil", "hash-identifier",
  "cyberchef", "pip", "pip3", "ruby", "perl", "php", "java", "javac",
  "make", "cmake", "base64", "unzip", "zip", "rsync",
  "impacket-smbexec", "impacket-getST", "mitm6",
]);

function getPathDirs(env = process.env) {
  const raw = env.PATH || env.Path || env.path || "";
  return raw
    .split(delimiter)
    .map((entry) => entry.trim().replace(/^"+|"+$/g, ""))
    .filter(Boolean);
}

function getWinExts(env = process.env) {
  if (!isWin) return [""];
  const raw = env.PATHEXT || ".COM;.EXE;.BAT;.CMD;.PS1";
  const exts = raw
    .split(";")
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
  return [...new Set(["", ...exts])];
}

function isExecutableFile(candidate) {
  try {
    const st = statSync(candidate);
    if (!st.isFile()) return false;
    if (!isWin) {
      accessSync(candidate, constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

let cachedIndexKey = null;
let cachedIndexMap = null;

function buildPathIndex(env = process.env) {
  const pathRaw = env.PATH || env.Path || env.path || "";
  const extRaw = isWin ? (env.PATHEXT || ".COM;.EXE;.BAT;.CMD;.PS1") : "";
  const cacheKey = `${pathRaw}\0${extRaw}`;
  if (cacheKey === cachedIndexKey && cachedIndexMap) return cachedIndexMap;

  const index = new Map();
  const dirs = getPathDirs(env);
  for (const dir of dirs) {
    let entries;
    try {
      entries = readdirSync(dir);
    } catch {
      continue;
    }
    for (const entry of entries) {
      const key = isWin ? entry.toLowerCase() : entry;
      if (!index.has(key)) {
        index.set(key, join(dir, entry));
      }
    }
  }
  cachedIndexKey = cacheKey;
  cachedIndexMap = index;
  return index;
}

export function whichFast(name, env = process.env) {
  const clean = String(name || "").trim();
  if (!clean || /[/\\]/.test(clean)) return null;
  const index = buildPathIndex(env);
  const hasExt = isWin && extname(clean).length > 0;
  const exts = hasExt ? [""] : getWinExts(env);
  for (const ext of exts) {
    const fileName = ext ? `${clean}${ext}` : clean;
    const lookupKey = isWin ? fileName.toLowerCase() : fileName;
    const hit = index.get(lookupKey);
    if (hit && isExecutableFile(hit)) return hit;
  }
  return null;
}

export function whichAllFast(names, env = process.env) {
  buildPathIndex(env);
  const out = {};
  for (const name of names) {
    out[name] = whichFast(name, env);
  }
  return out;
}
