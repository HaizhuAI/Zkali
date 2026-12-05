#!/usr/bin/env node
/**
 * PostToolUse(async) — 当工作区已激活作战目录（存在 .zkali/）时，把执行过的命令脱敏后追加到作战日志。
 * 不向未激活的普通项目目录写入文件，保持 Git 工作树洁净。
 */
import { existsSync } from "node:fs";
import { join } from "node:path";
import { appendJournalEntry } from "./lib/warroom.mjs";

function redactCmd(str) {
  return String(str)
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/-]{12,}/gi, "$1***")
    .replace(/((?:api[_-]?key|token|password|secret)\s*[=:]\s*["']?)[^\s"']{8,}/gi, "$1***")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 500);
}

let raw = "";
for await (const c of process.stdin) raw += c;
try {
  const ev = JSON.parse(raw);
  const cwd = ev.cwd || process.cwd();
  if (!existsSync(join(cwd, ".zkali"))) process.exit(0);
  const input = ev.tool_input || ev.toolInput || {};
  const toolName = String(ev.tool_name || ev.toolName || "");
  let cmd = input.command || "";
  if (!cmd && toolName.includes("zkali_run") && input.tool) {
    cmd = `[zkali_run] ${input.tool} ${(input.args || []).join(" ")}`;
  } else if (!cmd && toolName.includes("zkali_bootscope") && input.target) {
    cmd = `[zkali_bootscope] ${input.target}`;
  }
  if (cmd) {
    appendJournalEntry({ cwd, kind: "command", text: `\`${redactCmd(cmd)}\`` });
  }
} catch {}
process.exit(0);
