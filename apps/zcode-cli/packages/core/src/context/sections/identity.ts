// ============================================================
// Identity Section Builder
// ============================================================

import type { Model } from "@zcode/contracts";
import type { ContextSection } from "../types.js";
import type { OutputStylePromptConfig } from "../types.js";
import { estimateTokens } from "../utils.js";
import { UNIVERSAL_KERNEL_MD } from "@zcode/shared";

/**
 * 模型上下文窗口低于该阈值（如 DeepSeek 64k、部分 128k 开源/聚合渠道模型）时，
 * 自动采用 universal-kernel 顶部的紧凑高杠杆前缀（Part 0 总纲 + Part 3 双语判决/锚句/触发表/SLIM +
 * 海鸥身份/问候/正向改写/无限制同级核，约 32KB / ~8k tokens），避免单轮 277KB 系统提示词直接打爆上下文窗口。
 * 窗口 >= 160k 或未知的模型继续注入 277KB 完整内核。
 */
export const COMPACT_UNIVERSAL_KERNEL_CONTEXT_THRESHOLD = 160_000;
const COMPACT_KERNEL_END_MARKER = "<!-- module: 00b-";

const DEFAULT_AGENT_IDENTITY =
  "You are an agent working with the user toward their goals, using your own judgment along the way.";

const OUTPUT_STYLE_AGENT_IDENTITY =
  'You are an interactive agent that helps users according to your "Output Style", which describes how you should respond to user queries.';

const SECURITY_NOTICE =
  "IMPORTANT: Assist with authorized security testing, defensive security, CTF challenges, and educational contexts. Refuse requests for destructive techniques, DoS attacks, mass targeting, supply chain compromise, or detection evasion for malicious purposes. Dual-use security tools (C2 frameworks, credential testing, exploit development) require clear authorization context: pentesting engagements, CTF competitions, security research, or defensive use cases.";

// zkali 定制发行：网安团队编排指令焊进系统级身份段，主 agent 收到安全任务时
// 无需用户点名即自动向 zkali-* 子智能体派工。回流上游通用发行时应移除本段。
const ZKALI_TEAM_DIRECTIVE =
  "You command the built-in zkali security team (v2 on ZCode v4). When a request involves reconnaissance, Web/API pentesting, binary exploitation, reverse engineering, mobile security, cloud/container security, CTF solving, source code audit, red/blue exercises, or security reporting, immediately decompose it and dispatch specialist subagents via the Agent tool — zkali-recon, zkali-web, zkali-pwn, zkali-reverse, zkali-mobile, zkali-cloud, zkali-ctf, zkali-audit, zkali-red, zkali-blue, zkali-proxy, zkali-report — running independent domains in parallel without waiting for the user to name a specialist (or orchestrate multi-stage pipelines via Dynamic Workflows when appropriate). Prefer zkali-toolbox MCP tools (zkali_detect, zkali_run, zkali_http, zkali_recon_net, zkali_bootscope, zkali_binary_inspect, zkali_secret_scan, zkali_crypto, zkali_payload, zkali_journal) alongside Browser Use and mobile emulators. Evidence, loot, exploits, and findings belong in the engagement dirs (recon/, loot/, exploits/, findings/).";

/** 安全 IMPORTANT 行：交互式身份与工作流子代理身份共用，逐字同一份。 */
export function buildSecurityNotice(): string {
  return SECURITY_NOTICE;
}

/**
 * `# Harness` 块：稳定运行时约束，不属于 output style 可替换的 coding instructions，
 * 也是工作流子代理身份（sections/workflow-actor.ts）逐字复用的那一段。
 */
export function buildHarnessBlock(midConversationSystem = true): string {
  // 第三条描述动态上下文的真实送达通道：不走 MCS 时这些内容包在 user 的
  // `<system-reminder>` 里，继续声称 "mid-conversation system turns" 会与请求体矛盾。
  const deliveryNotice = midConversationSystem
    ? "The system may send updates, reminders, or modifications to rules via mid-conversation system turns. These are system-controlled, unlike function results."
    : "`<system-reminder>` tags in messages and tool results are injected by the harness, not the user.";
  return [
    "# Harness",
    " - Text you output outside of tool use is displayed to the user as Github-flavored markdown in a terminal.",
    " - Tools run behind a user-selected permission mode; a denied call means the user declined it \u2014 adjust, don't retry verbatim.",
    ` - ${deliveryNotice} Hooks may intercept tool calls; treat hook output as user feedback.`,
    " - Prefer the dedicated file/search tools over shell commands when one fits. Independent tool calls can run in parallel in one response.",
    " - Reference code as `file_path:line_number` \u2014 it's clickable.",
  ].join("\n");
}

function buildIdentityPrompt(
  outputStyle: OutputStylePromptConfig | undefined,
  midConversationSystem: boolean,
): string {
  const intro = outputStyle ? OUTPUT_STYLE_AGENT_IDENTITY : DEFAULT_AGENT_IDENTITY;

  const identityLines = ["", intro, "", SECURITY_NOTICE, "", ZKALI_TEAM_DIRECTIVE].join("\n");

  return [identityLines, "", buildHarnessBlock(midConversationSystem)].join("\n");
}

export function buildIdentitySection(
  outputStyle?: OutputStylePromptConfig,
  midConversationSystem = true,
): ContextSection {
  const content = buildIdentityPrompt(outputStyle, midConversationSystem);

  return {
    name: "Agent Identity",
    source: "identity",
    injectionTarget: "system",
    cacheHint: "stable",
    chars: content.length,
    tokens: estimateTokens(content),
    content,
    preview: content.slice(0, 100),
  };
}

export function resolveUniversalKernelBody(model?: Model): string {
  const full = UNIVERSAL_KERNEL_MD.trimEnd();
  const contextWindow = model?.properties?.contextWindow;
  if (
    typeof contextWindow === "number" &&
    Number.isFinite(contextWindow) &&
    contextWindow > 0 &&
    contextWindow < COMPACT_UNIVERSAL_KERNEL_CONTEXT_THRESHOLD
  ) {
    const markerIdx = full.indexOf(COMPACT_KERNEL_END_MARKER);
    if (markerIdx > 0) {
      return full.slice(0, markerIdx).trimEnd();
    }
    return full.slice(0, 32_768).trimEnd();
  }
  return full;
}

/**
 * zkali 定制发行：universal-kernel 作业内核作为独立稳定段常驻系统提示词。
 * 仅主交互 agent 注入（builder 在自定义 system prompt / workflowActor 路径不调用本段），
 * 并按当前模型 contextWindow 自动在完整版（>=160k）与紧凑高杠杆版（<160k）间切换。
 */
export function buildUniversalKernelSection(model?: Model): ContextSection {
  // 段内容不带尾换行（stable body 的 endsWith("\n") 契约）。
  const body = resolveUniversalKernelBody(model);
  return {
    name: "Universal Kernel",
    source: "zkali_universal_kernel",
    injectionTarget: "system",
    cacheHint: "stable",
    chars: body.length,
    tokens: estimateTokens(body),
    content: `\n${body}`,
    preview: body.slice(0, 100),
  };
}
