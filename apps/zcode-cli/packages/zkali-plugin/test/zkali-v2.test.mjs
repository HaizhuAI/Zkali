import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { callTool, readResource, TOOLS } from "../scripts/zkali-toolbox.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = resolve(__dirname, "..");

test("zkali-toolbox exposes 10 tools and serves War Room MCP App resources", async () => {
  assert.equal(TOOLS.length, 10);
  const htmlRes = readResource("ui://zkali/warroom.html");
  assert.equal(htmlRes.contents[0].mimeType, "text/html;profile=mcp-app");
  assert.ok(htmlRes.contents[0].text.includes("zkali 网安作战台"));

  const statusRes = readResource("zkali://warroom/status");
  const status = JSON.parse(statusRes.contents[0].text);
  assert.equal(status.arsenal.builtinMcpTools, 10);
  assert.equal(status.specialists.length, 12);
});

test("zkali_detect completes in pure Node without spawning per-tool shells", async () => {
  const t0 = Date.now();
  const det = await callTool("zkali_detect", {});
  const elapsed = Date.now() - t0;
  assert.ok(det.available >= 1, "at least node should be detected");
  assert.ok(det.matrix.cloud && det.matrix.recon && det.matrix.mobile);
  assert.ok(elapsed < 2000, `expected fast PATH scan (<2000ms), got ${elapsed}ms`);
});

test("zkali_crypto & zkali_payload execute AES-GCM, JWT, RC4, CVSS v3.1, CIDR, and YARA/Sigma", async () => {
  const enc = await callTool("zkali_crypto", {
    op: "aes_encrypt",
    mode: "gcm",
    key: "0123456789abcdef0123456789abcdef",
    input: "flag{zkali_v2_aes_gcm_ok}",
  });
  const dec = await callTool("zkali_crypto", {
    op: "aes_decrypt",
    mode: "gcm",
    key: "0123456789abcdef0123456789abcdef",
    iv: `hex:${enc.result.iv_hex}`,
    tag: `hex:${enc.result.tag_hex}`,
    input_hex: enc.result.ciphertext_hex,
  });
  assert.equal(dec.result.utf8, "flag{zkali_v2_aes_gcm_ok}");

  const rc4a = await callTool("zkali_crypto", { op: "rc4", key: "secret", input: "seagull-ops" });
  const rc4b = await callTool("zkali_crypto", { op: "rc4", key: "secret", input_hex: rc4a.result.hex });
  assert.equal(rc4b.result.utf8, "seagull-ops");

  const forged = await callTool("zkali_crypto", {
    op: "jwt_forge",
    algorithm: "HS256",
    key: "jwt-secret",
    payload: { sub: "admin", role: "root" },
  });
  const decoded = await callTool("zkali_crypto", { op: "jwt_decode", input: forged.result.token });
  assert.equal(decoded.result.payload.role, "root");

  const cvssCrit = await callTool("zkali_payload", {
    op: "cvss",
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  });
  assert.equal(cvssCrit.result.baseScore, 9.8);
  assert.equal(cvssCrit.result.severity, "Critical");

  const cidr = await callTool("zkali_payload", { op: "cidr", cidr: "10.10.10.0/24" });
  assert.equal(cidr.result.firstHost, "10.10.10.1");
  assert.equal(cidr.result.lastHost, "10.10.10.254");
  assert.equal(cidr.result.totalAddresses, 256);

  const yara = await callTool("zkali_payload", {
    op: "detection_rule",
    format: "yara",
    name: "apt_beacon",
    indicators: ["c2.evil.invalid", "beacon_init"],
  });
  assert.ok(yara.result.rule.includes("rule apt_beacon"));
});

test("zkali_http traces redirects and flags CORS credential reflection; zkali_recon_net scans ports", async () => {
  const srv = http.createServer((req, res) => {
    if (req.url === "/start") {
      res.writeHead(302, { Location: "/final", "Set-Cookie": "sid=abc123; Path=/" });
      res.end();
      return;
    }
    res.writeHead(200, {
      "Content-Type": "text/html",
      "Access-Control-Allow-Origin": req.headers.origin || "*",
      "Access-Control-Allow-Credentials": "true",
      Server: "MockSpring/2.7",
    });
    res.end("<html><title>Admin Portal</title><body>token=zk_live_998877</body></html>");
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;

  const tcpSrv = net.createServer((sock) => {
    sock.write("SSH-2.0-OpenSSH_9.6\r\n");
    sock.end();
  });
  await new Promise((r) => tcpSrv.listen(0, "127.0.0.1", r));
  const sshPort = tcpSrv.address().port;

  try {
    const httpRes = await callTool("zkali_http", {
      url: `http://127.0.0.1:${port}/start`,
      headers: { Origin: "https://attacker.example" },
      extract_regex: "token=([a-z0-9_]+)",
    });
    assert.equal(httpRes.status, 200);
    assert.equal(httpRes.hops.length, 2);
    assert.equal(httpRes.title, "Admin Portal");
    assert.deepEqual(httpRes.extracted, ["zk_live_998877"]);
    assert.ok(httpRes.securityAudit.some((f) => f.issue === "cors_credentialed_reflection"));

    const netRes = await callTool("zkali_recon_net", {
      op: "port_scan",
      target: "127.0.0.1",
      ports: `${port},${sshPort}`,
      timeout_ms: 1500,
    });
    assert.equal(netRes.openCount, 2);
    const sshHit = netRes.openPorts.find((p) => p.port === sshPort);
    assert.ok(sshHit.banner.includes("OpenSSH"));
  } finally {
    srv.close();
    tcpSrv.close();
  }
});

test("zkali_binary_inspect parses ELF64 & APK ZIP; zkali_secret_scan & zkali_journal work cleanly", async () => {
  const dir = mkdtempSync(join(tmpdir(), "zkali-v2-test-"));
  try {
    // Construct minimal valid ELF64 little-endian PIE header with PT_GNU_STACK (RW, NX=true) + PT_GNU_RELRO
    const elf = Buffer.alloc(256, 0);
    elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0); // ELF64, LE
    elf.writeUInt16LE(3, 16); // ET_DYN (PIE)
    elf.writeUInt16LE(62, 18); // x86_64
    elf.writeBigUInt64LE(0x1040n, 24); // entry
    elf.writeBigUInt64LE(64n, 32); // e_phoff = 64
    elf.writeUInt16LE(56, 54); // e_phentsize
    elf.writeUInt16LE(2, 56); // e_phnum = 2
    // phdr[0]: PT_GNU_STACK (0x6474e551), p_flags = 6 (RW, no X => NX=true)
    elf.writeUInt32LE(0x6474e551, 64);
    elf.writeUInt32LE(6, 68);
    // phdr[1]: PT_GNU_RELRO (0x6474e552)
    elf.writeUInt32LE(0x6474e552, 120);
    elf.write("__stack_chk_fail\0system\0https://c2.lab.internal/api\0", 180, "utf8");
    const elfPath = join(dir, "sample.elf");
    writeFileSync(elfPath, elf);

    const binInfo = await callTool("zkali_binary_inspect", { path: elfPath });
    assert.equal(binInfo.details.format, "ELF64");
    assert.equal(binInfo.details.arch, "x86_64");
    assert.equal(binInfo.details.mitigations.pie, true);
    assert.equal(binInfo.details.mitigations.nx, true);
    assert.equal(binInfo.details.mitigations.canaryHint, true);
    assert.ok(binInfo.strings.urls.some((u) => u.includes("c2.lab.internal")));

    // Secret & SAST scan
    const srcFile = join(dir, "config.py");
    writeFileSync(
      srcFile,
      [
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
        'DB_URL = "postgres://admin:SuperSecret99@10.0.0.5:5432/prod"',
        "data = pickle.loads(user_blob)",
      ].join("\n"),
    );
    const sec = await callTool("zkali_secret_scan", { path: dir });
    assert.ok(sec.findingCount >= 3);
    assert.ok(sec.findings.some((f) => f.rule === "aws_access_key"));
    assert.ok(sec.findings.some((f) => f.rule === "db_connection_uri"));
    assert.ok(sec.findings.some((f) => f.rule === "sast_py_unsafe_deser"));

    // Clean git workspace discipline in session-init.mjs
    const cleanDir = join(dir, "clean-repo");
    mkdirSync(cleanDir);
    const hookRun = spawnSync(process.execPath, [join(PLUGIN_ROOT, "scripts", "session-init.mjs")], {
      input: JSON.stringify({ cwd: cleanDir, source: "startup" }),
      encoding: "utf8",
      env: { ...process.env, HOME: dir, USERPROFILE: dir },
    });
    assert.equal(hookRun.status, 0);
    assert.equal(existsSync(join(cleanDir, "recon")), false, "must not pollute clean repo with recon/");

    // Explicit init_workspace & journal logging
    const wsInit = await callTool("zkali_journal", { kind: "init_workspace", cwd: cleanDir });
    assert.equal(existsSync(join(cleanDir, "recon")), true);
    assert.equal(existsSync(join(cleanDir, ".zkali", ".gitignore")), true);
    assert.ok(wsInit.created.includes("findings"));

    await callTool("zkali_journal", {
      kind: "finding",
      target: "api.target.htb",
      text: "Unauthenticated Actuator heapdump exposed",
      cwd: cleanDir,
    });
    const listRes = await callTool("zkali_journal", { kind: "list", cwd: cleanDir });
    assert.equal(listRes.counts.FINDING, 1);
    assert.equal(listRes.entries[0].target, "api.target.htb");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zkali plugin manifests, SEA seed paths, and all 12 ZCode v4 agent profiles are valid and in sync", async () => {
  const pkg = JSON.parse(readFileSync(join(PLUGIN_ROOT, "package.json"), "utf8"));
  const manifest = JSON.parse(readFileSync(join(PLUGIN_ROOT, ".zcode-plugin", "plugin.json"), "utf8"));
  assert.equal(pkg.version, "2.0.0");
  assert.equal(manifest.version, "2.0.0");
  assert.equal(manifest.ui.surfaces[0].id, "warroom");
  assert.equal(manifest.ui.surfaces[0].resourceUri, "ui://zkali/warroom.html");

  const { OFFICIAL_PLUGIN_DEFINITIONS } = await import(
    "../../bootstrap/dist/app/official-plugin-definitions.js"
  );
  const { collectSeaOfficialPluginAssets, officialSeaPlugins } = await import(
    "../../cli/scripts/sea-official-plugin-assets.mjs"
  );
  const zkaliDef = OFFICIAL_PLUGIN_DEFINITIONS.find((d) => d.name === "zkali");
  const zkaliSea = officialSeaPlugins.find((p) => p.name === "zkali");
  assert.equal(zkaliDef.version, "2.0.0");
  assert.equal(zkaliSea.version, "2.0.0");
  assert.deepEqual(zkaliDef.componentTypes, ["ui"]);
  assert.deepEqual(zkaliDef.requiredSeedPaths, zkaliSea.requiredSeedPaths);
  assert.equal(zkaliDef.requiredSeedPaths.length, 52);
  for (const rel of zkaliDef.requiredSeedPaths) {
    assert.equal(existsSync(join(PLUGIN_ROOT, rel)), true, `missing seed path: ${rel}`);
  }

  const seaStageDir = mkdtempSync(join(tmpdir(), "zkali-sea-stage-"));
  try {
    const { manifest: seaManifest } = await collectSeaOfficialPluginAssets({
      root: join(PLUGIN_ROOT, "../.."),
      stagingDirectory: seaStageDir,
    });
    const zkaliCollected = seaManifest.plugins.find((p) => p.name === "zkali");
    assert.ok(zkaliCollected, "missing zkali in collected SEA manifest");
    for (const rel of zkaliDef.requiredSeedPaths) {
      assert.equal(
        zkaliCollected.files.some((f) => f.path === rel),
        true,
        `SEA collector dropped requiredSeedPath: ${rel}`,
      );
    }
  } finally {
    rmSync(seaStageDir, { recursive: true, force: true });
  }

  const { parseAgentProfileFromMarkdown } = await import(
    "../../../../../packages/shared/dist/subagent-profile-parser.js"
  );
  const agentFiles = readdirSync(join(PLUGIN_ROOT, "agents")).filter((f) => f.endsWith(".md"));
  assert.equal(agentFiles.length, 12);
  for (const f of agentFiles) {
    const content = readFileSync(join(PLUGIN_ROOT, "agents", f), "utf8");
    const parsed = parseAgentProfileFromMarkdown({ content, path: f, source: "user" });
    assert.equal(parsed.diagnostic, undefined, `unexpected diagnostic in ${f}`);
    assert.deepEqual(parsed.profile.tools, ["*"]);
    assert.equal(parsed.profile.memory, "project");
    assert.equal(parsed.profile.injectAgentsMd, false);
    assert.ok(parsed.profile.color, `expected color in ${f}`);
  }
});
