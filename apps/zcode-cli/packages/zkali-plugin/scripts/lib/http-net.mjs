/**
 * Pure Node.js Tactical HTTP Security Repeater & Network/DNS Reconnaissance Engine.
 * Supports HTTP/HTTPS, hop-by-hop redirect analysis, TLS cert SAN extraction,
 * security header/CORS auditing, HTTP/SOCKS5 proxies, TCP port/banner scanning, and DNS enumeration.
 */
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import zlib from "node:zlib";
import { Resolver } from "node:dns/promises";

const DEFAULT_SUBDOMAINS = [
  "www", "api", "dev", "staging", "test", "admin", "portal", "vpn", "mail",
  "git", "gitlab", "jenkins", "ci", "cdn", "static", "assets", "oss", "s3",
  "auth", "sso", "oauth", "login", "id", "gateway", "gw", "internal", "intra",
  "beta", "m", "app", "ws", "docs", "grafana", "kibana", "prometheus", "oa",
];

export const PORT_PRESETS = {
  top25: [21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 389, 443, 445, 1433, 1521, 2375, 3306, 3389, 5432, 6379, 6443, 8080, 8443, 9200],
  web: [80, 81, 443, 3000, 4200, 5000, 5173, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9443],
  internal_ad: [53, 88, 135, 139, 389, 445, 464, 636, 1433, 3268, 3269, 3389, 5985, 5986],
  cloud_k8s: [2375, 2376, 2379, 4243, 5000, 6443, 8001, 8080, 9090, 9100, 10250, 10255, 10256],
  database: [1433, 1521, 3306, 5432, 6379, 9042, 9200, 11211, 27017],
};

function parseProxy(proxyUrl) {
  if (!proxyUrl) return null;
  const u = new URL(String(proxyUrl));
  return {
    protocol: u.protocol.replace(":", "").toLowerCase(),
    host: u.hostname,
    port: Number(u.port) || (u.protocol.startsWith("socks") ? 1080 : 8080),
    username: decodeURIComponent(u.username || ""),
    password: decodeURIComponent(u.password || ""),
  };
}

function connectViaSocks5(proxy, dstHost, dstPort, timeoutMs) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: proxy.host, port: proxy.port });
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error("SOCKS5 proxy timeout"));
    }, timeoutMs);
    const fail = (err) => {
      clearTimeout(timer);
      sock.destroy();
      reject(err);
    };
    sock.once("error", fail);
    const readBytes = (n) =>
      new Promise((res) => {
        const tryRead = () => {
          const chunk = sock.read(n);
          if (chunk) {
            sock.removeListener("readable", tryRead);
            res(chunk);
          }
        };
        sock.on("readable", tryRead);
        tryRead();
      });

    sock.once("connect", async () => {
      try {
        const useAuth = Boolean(proxy.username || proxy.password);
        sock.write(Buffer.from(useAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00]));
        const greet = await readBytes(2);
        if (greet[0] !== 0x05 || greet[1] === 0xff) return fail(new Error("SOCKS5 greeting rejected"));
        if (greet[1] === 0x02) {
          const u = Buffer.from(proxy.username);
          const p = Buffer.from(proxy.password);
          sock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
          const authResp = await readBytes(2);
          if (authResp[1] !== 0x00) return fail(new Error("SOCKS5 authentication failed"));
        }
        const hostBuf = Buffer.from(dstHost, "utf8");
        const portBuf = Buffer.alloc(2);
        portBuf.writeUInt16BE(dstPort, 0);
        sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]), hostBuf, portBuf]));
        const head = await readBytes(4);
        if (head[1] !== 0x00) return fail(new Error(`SOCKS5 connect error 0x${head[1].toString(16)}`));
        const atyp = head[3];
        if (atyp === 0x01) await readBytes(6);
        else if (atyp === 0x04) await readBytes(18);
        else if (atyp === 0x03) {
          const len = await readBytes(1);
          await readBytes(len[0] + 2);
        }
        clearTimeout(timer);
        sock.removeListener("error", fail);
        resolve(sock);
      } catch (e) {
        fail(e);
      }
    });
  });
}

function connectViaHttpTunnel(proxy, dstHost, dstPort, timeoutMs) {
  return new Promise((resolve, reject) => {
    const headers = { Host: `${dstHost}:${dstPort}` };
    if (proxy.username || proxy.password) {
      headers["Proxy-Authorization"] = `Basic ${Buffer.from(`${proxy.username}:${proxy.password}`).toString("base64")}`;
    }
    const req = http.request({
      host: proxy.host,
      port: proxy.port,
      method: "CONNECT",
      path: `${dstHost}:${dstPort}`,
      headers,
      timeout: timeoutMs,
    });
    req.once("connect", (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`HTTP CONNECT status ${res.statusCode}`));
        return;
      }
      resolve(socket);
    });
    req.once("timeout", () => {
      req.destroy(new Error("HTTP CONNECT timeout"));
    });
    req.once("error", reject);
    req.end();
  });
}

function decompressBody(buf, encoding) {
  const enc = String(encoding || "").toLowerCase();
  try {
    if (enc.includes("gzip")) return zlib.gunzipSync(buf);
    if (enc.includes("deflate")) return zlib.inflateSync(buf);
    if (enc.includes("br")) return zlib.brotliDecompressSync(buf);
  } catch {}
  return buf;
}

function auditSecurityHeaders(headers, isHttps, reqOrigin) {
  const findings = [];
  const h = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), Array.isArray(v) ? v.join("; ") : String(v ?? "")]));
  if (isHttps && !h["strict-transport-security"]) {
    findings.push({ issue: "missing_hsts", severity: "low", detail: "HTTPS response lacks Strict-Transport-Security" });
  }
  if (!h["content-security-policy"]) {
    findings.push({ issue: "missing_csp", severity: "info", detail: "Missing Content-Security-Policy" });
  }
  if (!h["x-frame-options"] && !(h["content-security-policy"] || "").includes("frame-ancestors")) {
    findings.push({ issue: "clickjacking_surface", severity: "low", detail: "Missing X-Frame-Options / frame-ancestors" });
  }
  const acao = h["access-control-allow-origin"] || "";
  const acac = (h["access-control-allow-credentials"] || "").toLowerCase() === "true";
  if (acao && acac && (acao === "*" || acao === "null" || (reqOrigin && acao === reqOrigin))) {
    findings.push({
      issue: "cors_credentialed_reflection",
      severity: "high",
      detail: `ACAO=${acao} with Allow-Credentials=true`,
    });
  }
  const server = h.server || h["x-powered-by"] || h["x-aspnet-version"];
  if (server) {
    findings.push({ issue: "tech_banner_disclosure", severity: "info", detail: server });
  }
  const setCookies = Array.isArray(headers["set-cookie"]) ? headers["set-cookie"] : headers["set-cookie"] ? [headers["set-cookie"]] : [];
  for (const ck of setCookies) {
    const name = String(ck).split("=")[0]?.trim();
    if (!/httponly/i.test(ck)) findings.push({ issue: "cookie_missing_httponly", severity: "low", detail: name });
    if (isHttps && !/;\s*secure/i.test(ck)) findings.push({ issue: "cookie_missing_secure", severity: "low", detail: name });
  }
  return findings;
}

async function singleHttpRequest(urlStr, opts) {
  const u = new URL(urlStr);
  const isHttps = u.protocol === "https:";
  const dstPort = Number(u.port) || (isHttps ? 443 : 80);
  const timeoutMs = opts.timeoutMs || 15_000;
  const maxBytes = opts.maxBytes || 262_144;
  const proxy = parseProxy(opts.proxy);

  let customSocket = null;
  if (proxy) {
    if (proxy.protocol.startsWith("socks")) {
      const rawSock = await connectViaSocks5(proxy, u.hostname, dstPort, timeoutMs);
      customSocket = isHttps
        ? tls.connect({ socket: rawSock, servername: u.hostname, rejectUnauthorized: !opts.insecure })
        : rawSock;
    } else if (isHttps) {
      const rawSock = await connectViaHttpTunnel(proxy, u.hostname, dstPort, timeoutMs);
      customSocket = tls.connect({ socket: rawSock, servername: u.hostname, rejectUnauthorized: !opts.insecure });
    }
  }

  return new Promise((resolve, reject) => {
    const startMs = Date.now();
    const useHttpProxyDirect = proxy && !proxy.protocol.startsWith("socks") && !isHttps;
    const mod = isHttps ? https : http;
    const headers = { "User-Agent": "Mozilla/5.0 (compatible; zkali-http/2.0)", ...opts.headers };
    if (useHttpProxyDirect && (proxy.username || proxy.password)) {
      headers["Proxy-Authorization"] = `Basic ${Buffer.from(`${proxy.username}:${proxy.password}`).toString("base64")}`;
    }
    const reqOpts = {
      protocol: useHttpProxyDirect ? "http:" : u.protocol,
      hostname: useHttpProxyDirect ? proxy.host : u.hostname,
      port: useHttpProxyDirect ? proxy.port : dstPort,
      method: opts.method || "GET",
      path: useHttpProxyDirect ? u.toString() : `${u.pathname}${u.search}`,
      headers,
      timeout: timeoutMs,
      ...(isHttps ? { rejectUnauthorized: !opts.insecure } : {}),
      ...(customSocket ? { createConnection: () => customSocket } : {}),
    };
    const req = mod.request(reqOpts, (res) => {
      const chunks = [];
      let total = 0;
      let truncated = false;
      let tlsCert = null;
      if (isHttps && res.socket && typeof res.socket.getPeerCertificate === "function") {
        try {
          const c = res.socket.getPeerCertificate();
          if (c && Object.keys(c).length > 0) {
            tlsCert = {
              subject: c.subject,
              issuer: c.issuer,
              subjectaltname: c.subjectaltname || null,
              valid_from: c.valid_from,
              valid_to: c.valid_to,
              fingerprint256: c.fingerprint256,
            };
          }
        } catch {}
      }
      res.on("data", (c) => {
        if (total < maxBytes) {
          const slice = c.subarray(0, Math.max(0, maxBytes - total));
          chunks.push(slice);
        } else {
          truncated = true;
        }
        total += c.length;
      });
      res.on("end", () => {
        const rawBuf = Buffer.concat(chunks);
        const decoded = decompressBody(rawBuf, res.headers["content-encoding"]);
        resolve({
          status: res.statusCode,
          statusMessage: res.statusMessage,
          elapsedMs: Date.now() - startMs,
          headers: res.headers,
          tls: tlsCert,
          totalBytes: total,
          truncated: truncated || total > maxBytes,
          body: decoded.toString("utf8"),
        });
      });
    });
    req.once("timeout", () => req.destroy(new Error(`HTTP timeout after ${timeoutMs}ms`)));
    req.once("error", reject);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

export async function httpProbe(args = {}) {
  let currentUrl = String(args.url || "").trim();
  if (!currentUrl) throw new Error("url is required");
  if (!/^https?:\/\//i.test(currentUrl)) currentUrl = `https://${currentUrl}`;
  const method = String(args.method || "GET").toUpperCase();
  const maxRedirects = args.follow_redirects === false ? 0 : Math.min(Math.max(args.max_redirects ?? 5, 0), 10);
  const headers = {};
  if (args.headers && typeof args.headers === "object" && !Array.isArray(args.headers)) {
    Object.assign(headers, args.headers);
  } else if (Array.isArray(args.headers)) {
    for (const line of args.headers) {
      const idx = String(line).indexOf(":");
      if (idx > 0) headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }
  const body = args.body !== undefined
    ? (typeof args.body === "string" ? args.body : JSON.stringify(args.body))
    : undefined;
  if (body && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) {
    headers["Content-Length"] = String(Buffer.byteLength(body));
  }

  const hops = [];
  let curMethod = method;
  let curBody = body;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const resp = await singleHttpRequest(currentUrl, {
      method: curMethod,
      headers,
      body: curBody,
      proxy: args.proxy,
      insecure: args.insecure !== false,
      timeoutMs: args.timeout_ms || 15_000,
      maxBytes: args.max_bytes || 131_072,
    });
    const loc = resp.headers.location;
    hops.push({
      hop,
      url: currentUrl,
      method: curMethod,
      status: resp.status,
      elapsedMs: resp.elapsedMs,
      location: loc || null,
      setCookie: resp.headers["set-cookie"] || null,
      server: resp.headers.server || null,
    });
    if (hop < maxRedirects && loc && [301, 302, 303, 307, 308].includes(resp.status)) {
      currentUrl = new URL(loc, currentUrl).toString();
      if ([301, 302, 303].includes(resp.status) && !["GET", "HEAD"].includes(curMethod)) {
        curMethod = "GET";
        curBody = undefined;
        delete headers["Content-Length"];
      }
      continue;
    }
    const isHttps = currentUrl.startsWith("https:");
    const reqOrigin = headers.Origin || headers.origin || "";
    const titleMatch = resp.body.match(/<title[^>]*>([\s\S]{1,200}?)<\/title>/i);
    let matches = undefined;
    if (args.extract_regex) {
      const re = new RegExp(String(args.extract_regex), "g");
      matches = [...resp.body.matchAll(re)].slice(0, 50).map((m) => m[1] ?? m[0]);
    }
    return {
      finalUrl: currentUrl,
      status: resp.status,
      elapsedMs: resp.elapsedMs,
      title: titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim() : null,
      headers: resp.headers,
      tls: resp.tls,
      hops,
      securityAudit: auditSecurityHeaders(resp.headers, isHttps, reqOrigin),
      ...(matches ? { extracted: matches } : {}),
      truncated: resp.truncated,
      totalBytes: resp.totalBytes,
      bodyPreview: resp.body.slice(0, args.preview_chars || 16_384),
    };
  }
  return { hops };
}

function parsePorts(spec) {
  if (!spec) return PORT_PRESETS.top25;
  if (PORT_PRESETS[spec]) return PORT_PRESETS[spec];
  const out = new Set();
  for (const part of String(spec).split(",")) {
    const s = part.trim();
    if (!s) continue;
    if (s.includes("-")) {
      const [a, b] = s.split("-").map(Number);
      if (Number.isInteger(a) && Number.isInteger(b) && a > 0 && b >= a && b <= 65535) {
        for (let p = a; p <= b && out.size < 2048; p++) out.add(p);
      }
    } else {
      const p = Number(s);
      if (Number.isInteger(p) && p > 0 && p <= 65535) out.add(p);
    }
  }
  return [...out];
}

function probeTcpPort(host, port, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const start = Date.now();
    const sock = net.connect({ host, port });
    let banner = "";
    let settled = false;
    const finish = (open) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve(open ? { port, open: true, latencyMs: Date.now() - start, banner: banner.trim().slice(0, 160) || null } : { port, open: false });
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    sock.once("connect", () => {
      if ([80, 8080, 8000, 8081, 8888, 3000, 5000].includes(port)) {
        try { sock.write(`HEAD / HTTP/1.0\r\nHost: ${host}\r\n\r\n`); } catch {}
      }
      setTimeout(() => {
        clearTimeout(timer);
        finish(true);
      }, 350);
    });
    sock.once("data", (d) => {
      banner += d.toString("utf8");
      clearTimeout(timer);
      finish(true);
    });
    sock.once("error", () => {
      clearTimeout(timer);
      finish(false);
    });
  });
}

export async function reconNet(args = {}) {
  const op = String(args.op || "port_scan");
  if (op === "port_scan") {
    const host = String(args.target || "").trim();
    if (!host) throw new Error("target host/IP is required");
    const ports = parsePorts(args.ports);
    const concurrency = Math.min(Math.max(args.concurrency || 40, 1), 200);
    const timeoutMs = Math.min(Math.max(args.timeout_ms || 2000, 300), 15_000);
    const openPorts = [];
    let idx = 0;
    const workers = Array.from({ length: Math.min(concurrency, ports.length) }, async () => {
      while (idx < ports.length) {
        const p = ports[idx++];
        const r = await probeTcpPort(host, p, timeoutMs);
        if (r.open) openPorts.push(r);
      }
    });
    await Promise.all(workers);
    openPorts.sort((a, b) => a.port - b.port);
    return { target: host, scannedCount: ports.length, openCount: openPorts.length, openPorts };
  }

  if (op === "dns_enum") {
    const domain = String(args.target || "").trim().replace(/^https?:\/\//i, "").split("/")[0];
    if (!domain) throw new Error("target domain is required");
    const resolver = new Resolver();
    if (Array.isArray(args.resolvers) && args.resolvers.length) resolver.setServers(args.resolvers);
    const safeResolve = async (fn) => { try { return await fn(); } catch { return []; } };
    const [A, AAAA, MX, TXT, NS, CNAME] = await Promise.all([
      safeResolve(() => resolver.resolve4(domain)),
      safeResolve(() => resolver.resolve6(domain)),
      safeResolve(() => resolver.resolveMx(domain)),
      safeResolve(() => resolver.resolveTxt(domain)),
      safeResolve(() => resolver.resolveNs(domain)),
      safeResolve(() => resolver.resolveCname(domain)),
    ]);
    const wildcardProbe = await safeResolve(() => resolver.resolve4(`zkali-wildcard-${Date.now()}.${domain}`));
    const wildcardSet = new Set(wildcardProbe);
    const words = Array.isArray(args.wordlist) && args.wordlist.length ? args.wordlist.slice(0, 200) : DEFAULT_SUBDOMAINS;
    const subdomains = [];
    let i = 0;
    await Promise.all(Array.from({ length: 12 }, async () => {
      while (i < words.length) {
        const sub = `${words[i++]}.${domain}`;
        const ips = await safeResolve(() => resolver.resolve4(sub));
        const filtered = ips.filter((ip) => !wildcardSet.has(ip));
        if (filtered.length > 0) subdomains.push({ fqdn: sub, ipv4: filtered });
      }
    }));
    subdomains.sort((a, b) => a.fqdn.localeCompare(b.fqdn));
    return {
      domain,
      wildcardDetected: wildcardProbe.length > 0,
      records: { A, AAAA, CNAME, MX, NS, TXT: TXT.map((chunks) => chunks.join("")) },
      subdomains,
    };
  }

  throw new Error(`unknown recon_net op: ${op}`);
}
