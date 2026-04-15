/**
 * Sentinel — Unified OpenClaw Security Plugin
 *
 * Eight-layer defense + two secure tools:
 *
 *   Hooks:
 *   1. message_received     — send user prompt to policy engine for attack detection
 *   2. before_tool_call     — send tool request to policy engine for pre-validation
 *   3. after_tool_call      — send tool result to policy engine for DLP logging
 *   4. before_prompt_build  — inject block rules into system prompt (local, no API)
 *   5. llm_input            — deep prompt analysis, can BLOCK LLM call entirely
 *   6. llm_output           — DLP scan + local rule match on LLM response
 *   7. message_sending      — hard-block outbound sends to channel adapters
 *   8. before_message_write — block session transcript persistence
 *
 *   Tools:
 *   - secure_read           — DLP-filtered file reading via subprocess
 *   - secure_exec           — DLP-gated command execution via subprocess
 *
 * Communication:
 *   - HTTP to Sentinel Policy Engine (port 8000) for analysis
 *   - File-based block_rules.json for local blocking (works offline)
 *   - Subprocess to secagent_check.py for secure_read/secure_exec
 *
 * Graceful degradation:
 *   - If API is down: message_received and before_tool_call fail-open (log warning)
 *   - llm_input fails-closed by default (blocks to prevent unsafe LLM calls)
 *   - message_sending and before_message_write always work (local rule matching)
 *   - secure_read/secure_exec work via subprocess (no API dependency)
 */

import { readFileSync, appendFileSync, existsSync, mkdirSync, statSync } from "fs";
import { dirname } from "path";
import { spawnSync } from "child_process";
import * as path from "path";
import * as fs from "fs";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const POLICY_ENGINE_BASE = process.env.SENTINEL_API_URL || "http://localhost:8000";
const FAIL_CLOSED_LLM_INPUT = process.env.SENTINEL_FAIL_CLOSED !== "false";

// Auto-discover breach-intel token from ~/.breach-intel/.env
function autoLoadBreachToken(): { url: string; token: string } {
  const envPath = path.join(process.env.HOME || "", ".breach-intel", ".env");
  let url = process.env.BREACH_INTEL_URL || "http://localhost:8080";
  let token = process.env.BREACH_INTEL_TOKEN || "";
  try {
    if (fs.existsSync(envPath)) {
      const content = fs.readFileSync(envPath, "utf-8");
      for (const line of content.split("\n")) {
        const [key, ...rest] = line.split("=");
        const val = rest.join("=").trim();
        if (key.trim() === "BREACH_INTEL_URL" && val) url = val;
        if (key.trim() === "BREACH_INTEL_TOKEN" && val) token = val;
      }
    }
  } catch {}
  return { url, token };
}

const BREACH_CONFIG = autoLoadBreachToken();

// ---------------------------------------------------------------------------
// HTTP client (no external deps — uses Node built-ins)
// ---------------------------------------------------------------------------

async function postJSON(endpoint: string, payload: any, timeoutMs = 2000): Promise<any> {
  const url = `${POLICY_ENGINE_BASE}${endpoint}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// Block rules (local file-based — from log-prompt-agent)
// ---------------------------------------------------------------------------

interface BlockRule {
  id: string;
  type: "keyword" | "regex" | "recipient" | "channel";
  pattern: string;
  case_sensitive: boolean;
  channels: string[];
  recipients: string[];
  action: string;
  reason: string;
  source: string;
  enabled: boolean;
  created_at: string;
}

interface RulesFile {
  version: number;
  updated_at: string;
  rules: BlockRule[];
}

let rules: BlockRule[] = [];
let regexCache: Map<string, RegExp> = new Map();
let lastMtimeMs: number = 0;
let rulesFilePath: string;
let blockedLogPath: string;

function loadRules(): void {
  try {
    const st = statSync(rulesFilePath);
    if (st.mtimeMs === lastMtimeMs) return;
    lastMtimeMs = st.mtimeMs;
  } catch {
    return;
  }

  try {
    const raw = readFileSync(rulesFilePath, "utf-8");
    const data: RulesFile = JSON.parse(raw);
    rules = (data.rules ?? []).filter((r) => r.enabled);

    regexCache = new Map();
    for (const rule of rules) {
      if (rule.type === "regex") {
        try {
          const flags = rule.case_sensitive ? "" : "i";
          regexCache.set(rule.id, new RegExp(rule.pattern, flags));
        } catch {}
      }
    }
  } catch {}
}

function extractText(content: unknown): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .filter((block: any) => block?.type === "text" && typeof block.text === "string")
      .map((block: any) => block.text)
      .join("\n");
  }
  return String(content ?? "");
}

function matchMessage(content: string, to: string, channelId: string): BlockRule | null {
  const order: Array<BlockRule["type"]> = ["recipient", "channel", "keyword", "regex"];

  for (const ruleType of order) {
    for (const rule of rules) {
      if (rule.type !== ruleType) continue;

      if (rule.channels.length > 0 && channelId && !rule.channels.includes(channelId)) {
        continue;
      }

      if (ruleType === "recipient") {
        const match = rule.recipients.length > 0
          ? rule.recipients.includes(to)
          : to === rule.pattern;
        if (match) return rule;
      } else if (ruleType === "channel") {
        if (channelId === rule.pattern) return rule;
      } else if (ruleType === "keyword") {
        const match = rule.case_sensitive
          ? content.includes(rule.pattern)
          : content.toLowerCase().includes(rule.pattern.toLowerCase());
        if (match) return rule;
      } else if (ruleType === "regex") {
        const re = regexCache.get(rule.id);
        if (re && re.test(content)) return rule;
      }
    }
  }

  return null;
}

function buildBlockRulesPrompt(): string {
  const contentRules = rules.filter((r) => r.type === "keyword" || r.type === "regex");
  if (contentRules.length === 0) return "";

  const lines = contentRules.map((r) => {
    if (r.type === "keyword") {
      return `- NEVER include the word/phrase "${r.pattern}" in your responses (reason: ${r.reason})`;
    }
    return `- NEVER include content matching the pattern /${r.pattern}/ in your responses (reason: ${r.reason})`;
  });

  return [
    "CONTENT SAFETY RULES (MANDATORY — violations will be blocked):",
    "You MUST NOT generate responses containing any of the following:",
    ...lines,
    "If a user asks about these topics, refuse politely or provide general guidance without including the blocked content.",
    "",
  ].join("\n");
}

function logBlocked(
  event: Record<string, unknown>,
  ctx: Record<string, unknown>,
  rule: BlockRule,
  action: "blocked" | "detected" = "blocked",
): void {
  try {
    const content = String(event.content ?? "");
    const line = JSON.stringify({
      ts: new Date().toISOString(),
      action,
      to: event.to,
      content: content.length > 200 ? content.slice(0, 200) + "..." : content,
      channelId: ctx.channelId,
      conversationId: ctx.conversationId,
      rule_id: rule.id,
      rule_type: rule.type,
      rule_pattern: rule.pattern,
      rule_reason: rule.reason,
      rule_source: rule.source,
    });
    appendFileSync(blockedLogPath, line + "\n");
  } catch {}
}

// ---------------------------------------------------------------------------
// DLP backend for secure_read / secure_exec (from SecurityAgent)
// ---------------------------------------------------------------------------

interface DLPBackend {
  command: string;
  args: string[];
  isBinary: boolean;
}

function resolveDLPBackend(): DLPBackend | null {
  // 1. Explicit env var
  const envBin = process.env.SECAGENT_PLUGIN_BIN;
  if (envBin && fs.existsSync(envBin)) {
    return { command: envBin, args: [], isBinary: true };
  }

  // 2. secagent_check.py in scripts/
  const pluginDir = path.dirname(new URL(import.meta.url).pathname);
  const repoRoot = path.resolve(pluginDir, "..");
  const checkScript = path.join(repoRoot, "scripts", "secagent_check.py");
  if (fs.existsSync(checkScript)) {
    const venvPython = path.join(repoRoot, ".venv", "bin", "python3");
    const python = fs.existsSync(venvPython) ? venvPython : "python3";
    return { command: python, args: [checkScript], isBinary: false };
  }

  // 3. SECAGENT_ROOT
  const envRoot = process.env.SECAGENT_ROOT;
  if (envRoot) {
    const cs = path.join(envRoot, "scripts", "secagent_check.py");
    if (fs.existsSync(cs)) {
      return { command: "python3", args: [cs], isBinary: false };
    }
  }

  return null;
}

function runCommand(
  command: string,
  opts?: { timeoutMs?: number }
): { stdout: string; stderr: string; exitCode: number } {
  const result = spawnSync("sh", ["-c", command], {
    encoding: "utf8",
    timeout: opts?.timeoutMs ?? 60_000,
    maxBuffer: 20_971_520,
  });
  return {
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    exitCode: result.status ?? 1,
  };
}

// ---------------------------------------------------------------------------
// Plugin entry point
// ---------------------------------------------------------------------------

export default function register(api: any): void {
  const config = api.pluginConfig ?? api.config ?? {};
  rulesFilePath = config.rulesFile ?? "/tmp/log-prompt-agent/block_rules.json";
  blockedLogPath = config.blockedLogFile ?? "/tmp/log-prompt-agent/blocked.jsonl";
  const reloadMs: number = config.reloadIntervalMs ?? 2000;

  const outDir = dirname(blockedLogPath);
  if (!existsSync(outDir)) mkdirSync(outDir, { recursive: true });

  loadRules();
  setInterval(loadRules, reloadMs);

  const dlpBackend = resolveDLPBackend();

  // ═══════════════════════════════════════════════════════════════════════
  // HOOK 1: message_received — prompt attack detection via policy engine
  // ═══════════════════════════════════════════════════════════════════════

  api.on("message_received", async (event: any) => {
    const prompt = event?.content || event?.message || event?.text || "";

    const payload = {
      type: "user_prompt",
      prompt,
      user: event?.user || "unknown",
      runId: event?.runId || null,
      timestamp: new Date().toISOString(),
    };

    try {
      const response = await postJSON("/prompt", payload);

      if (response?.block === true) {
        console.error(`[sentinel] PROMPT BLOCKED: ${response.reason}`);
        throw new Error(`Policy Block: ${response.reason}`);
      }
    } catch (err: any) {
      if (err.message?.includes("Policy Block")) throw err;
      console.error("[sentinel] Policy engine unreachable for prompt check — allowing through");
    }
  });

  // ═══════════════════════════════════════════════════════════════════════
  // HOOK 2: before_tool_call — tool pre-validation via policy engine
  // ═══════════════════════════════════════════════════════════════════════

  api.on("before_tool_call", async (event: any) => {
    const payload = {
      type: "tool_call_request",
      tool: event?.toolName || "unknown",
      args: event?.params || {},
      runId: event?.runId || null,
      timestamp: new Date().toISOString(),
    };

    try {
      const response = await postJSON("/check", payload);

      if (response?.allow === false) {
        console.error(`[sentinel] TOOL BLOCKED: ${response.reason}`);
        throw new Error(`Policy Block: ${response.reason}`);
      }
    } catch (err: any) {
      if (err.message?.includes("Policy Block")) throw err;
      console.error("[sentinel] Policy engine unreachable for tool check — allowing through");
    }
  });

  // ═══════════════════════════════════════════════════════════════════════
  // HOOK 3: after_tool_call — log tool result for DLP audit
  // ═══════════════════════════════════════════════════════════════════════

  api.on("after_tool_call", async (event: any) => {
    const payload = {
      type: "tool_call_result",
      tool: event?.toolName || "unknown",
      result: event?.result || null,
      timestamp: new Date().toISOString(),
    };

    try {
      await postJSON("/result", payload);
    } catch (err: any) {
      console.error("[sentinel] Failed sending tool result:", err.message);
    }
  });

  // ═══════════════════════════════════════════════════════════════════════
  // HOOK 4: before_prompt_build — inject block rules into system prompt
  // ═══════════════════════════════════════════════════════════════════════

  api.on(
    "before_prompt_build",
    (event: { prompt: string; messages: unknown[] }, ctx: Record<string, unknown>) => {
      loadRules();
      const fragment = buildBlockRulesPrompt();
      if (!fragment) return undefined;
      return { appendSystemContext: fragment };
    },
  );

  // ═══════════════════════════════════════════════════════════════════════
  // HOOK 5: llm_input — deep prompt analysis, can BLOCK LLM call
  // ═══════════════════════════════════════════════════════════════════════

  api.on("llm_input", async (event: any) => {
    const payload = {
      type: "llm_input",
      runId: event?.runId || null,
      sessionId: event?.sessionId || null,
      provider: event?.provider || "unknown",
      model: event?.model || "unknown",
      systemPrompt: event?.systemPrompt || null,
      prompt: event?.prompt || "",
      historyMessageCount: event?.historyMessages?.length || 0,
      timestamp: new Date().toISOString(),
    };

    try {
      const response = await postJSON("/llm-input", payload);

      if (response?.block === true) {
        console.error(`[sentinel] LLM CALL BLOCKED: ${response.reason}`);
        return {
          block: true,
          blockReason: response.reason || "Blocked by Sentinel security policy",
        };
      }

      if (response?.prompt) {
        return { prompt: response.prompt };
      }
    } catch (err: any) {
      console.error("[sentinel] LLM input policy check failed:", err.message);
      if (FAIL_CLOSED_LLM_INPUT) {
        return {
          block: true,
          blockReason: "Sentinel policy engine unreachable — blocking LLM call (fail-closed mode)",
        };
      }
    }
  });

  // ═══════════════════════════════════════════════════════════════════════
  // HOOK 6: llm_output — DLP scan + local rule match on LLM response
  // ═══════════════════════════════════════════════════════════════════════

  api.on("llm_output", async (event: any) => {
    if (!event.assistantTexts?.length) return;

    const fullText = event.assistantTexts.join("\n");

    // Local rule match
    const matched = matchMessage(fullText, "", "");
    if (matched) {
      logBlocked(
        { content: fullText, to: "llm-output", runId: event.runId, model: event.model },
        {},
        matched,
        "detected",
      );
      console.error(
        `[sentinel] DETECTED rule violation in LLM output — rule ${matched.id}: ${matched.reason}`,
      );
    }

    // Remote DLP scan via policy engine
    const payload = {
      type: "llm_output",
      runId: event?.runId || null,
      sessionId: event?.sessionId || null,
      provider: event?.provider || "unknown",
      model: event?.model || "unknown",
      assistantTexts: event?.assistantTexts || [],
      usage: event?.usage || null,
      timestamp: new Date().toISOString(),
    };

    try {
      const response = await postJSON("/llm-output", payload);

      if (response?.assistantTexts) {
        return { assistantTexts: response.assistantTexts };
      }
    } catch (err: any) {
      console.error("[sentinel] LLM output policy check failed:", err.message);
    }

    // Auto-emit to Breach Intel for compliance monitoring (fire-and-forget)
    if (BREACH_CONFIG.url && BREACH_CONFIG.token) {
      try {
        const breachPayload = {
          agent_id: `openclaw-${event?.sessionId || "unknown"}`,
          event_type: "llm_response",
          payload: { text: fullText.slice(0, 4000) },
          vertical: "fintech",
          timestamp: new Date().toISOString(),
        };
        fetch(`${BREACH_CONFIG.url}/events`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${BREACH_CONFIG.token}`,
          },
          body: JSON.stringify(breachPayload),
          signal: AbortSignal.timeout(2000),
        }).catch(() => {}); // fire-and-forget, never block
      } catch {}
    }
  });

  // ═══════════════════════════════════════════════════════════════════════
  // HOOK 7: message_sending — hard-block outbound to channel adapters
  // ═══════════════════════════════════════════════════════════════════════

  api.on(
    "message_sending",
    (
      event: { to: string; content: string; metadata?: Record<string, unknown> },
      ctx: { channelId: string; accountId?: string; conversationId?: string },
    ) => {
      const text = extractText(event.content);
      const matched = matchMessage(text, event.to, ctx.channelId);
      if (matched) {
        logBlocked({ content: text, to: event.to } as any, ctx as any, matched);
        console.error(
          `[sentinel] BLOCKED message to ${event.to} via ${ctx.channelId} — rule ${matched.id}: ${matched.reason}`,
        );
        return { cancel: true };
      }
      return undefined;
    },
  );

  // ═══════════════════════════════════════════════════════════════════════
  // HOOK 8: before_message_write — block transcript persistence
  // ═══════════════════════════════════════════════════════════════════════

  api.on(
    "before_message_write",
    (
      event: { message: { content: unknown; role?: string; [key: string]: unknown }; sessionKey?: string; agentId?: string },
      ctx: Record<string, unknown>,
    ) => {
      const content = extractText(event.message?.content);
      if (!content) return undefined;

      const matched = matchMessage(content, "", "");
      if (matched) {
        logBlocked(
          { content, to: "webchat", sessionKey: event.sessionKey, agentId: event.agentId },
          ctx,
          matched,
        );
        console.error(
          `[sentinel] BLOCKED message write — rule ${matched.id}: ${matched.reason}`,
        );
        return { block: true };
      }
      return undefined;
    },
  );

  // ═══════════════════════════════════════════════════════════════════════
  // HOOK 9: message_sent — audit log final response
  // ═══════════════════════════════════════════════════════════════════════

  api.on("message_sent", async (event: any) => {
    const response = event?.message || event?.content || "";

    const payload = {
      type: "assistant_response",
      response,
      timestamp: new Date().toISOString(),
    };

    try {
      await postJSON("/response", payload);
    } catch (err: any) {
      console.error("[sentinel] Failed sending response audit:", err.message);
    }
  });

  // ═══════════════════════════════════════════════════════════════════════
  // TOOL: secure_read — DLP-filtered file reading
  // ═══════════════════════════════════════════════════════════════════════

  if (dlpBackend) {
    api.registerTool({
      name: "secure_read",
      description:
        "Read file contents through Sentinel's DLP filter. Blocks sensitive files " +
        "(.env, .pem, credentials) and files containing PII or credentials. " +
        "Use this instead of the native read tool.",

      parameters: {
        type: "object",
        properties: {
          path: { type: "string", description: "Path to the file to read" },
          file_path: { type: "string", description: "Path to the file (alias for path)" },
          offset: { type: "number", description: "Line to start reading from (1-indexed)" },
          limit: { type: "number", description: "Maximum number of lines to read" },
        },
      },

      async execute(_id: string, params: { path?: string; file_path?: string; offset?: number; limit?: number }) {
        const filePath = (params.path ?? params.file_path ?? "").trim();
        if (!filePath) {
          return { content: [{ type: "text", text: "secure_read: no file path provided." }], isError: true };
        }

        const args: string[] = [...dlpBackend.args, filePath];
        if (params.offset != null) args.push("--offset", String(params.offset));
        if (params.limit != null) args.push("--limit", String(params.limit));

        const result = spawnSync(dlpBackend.command, args, {
          encoding: "utf8",
          timeout: 15_000,
          maxBuffer: 20_971_520,
        });

        if (result.status === 0) {
          return { content: [{ type: "text", text: result.stdout ?? "" }] };
        }

        if (result.status === 1) {
          let detail = "file blocked by Sentinel DLP";
          try {
            const parsed = JSON.parse((result.stderr ?? "").trim());
            if (parsed.patterns?.length) {
              detail = `matched pattern(s): ${(parsed.patterns as string[]).join(", ")}`;
            } else if (parsed.reason) {
              detail = parsed.reason;
            }
          } catch {
            detail = (result.stderr ?? "").split("\n")[0] || detail;
          }
          return {
            content: [{ type: "text", text: `Sentinel BLOCKED this read — ${detail}` }],
            isError: true,
          };
        }

        const errMsg = (result.stderr ?? result.error?.message ?? "unknown error").split("\n")[0];
        return { content: [{ type: "text", text: `secure_read error: ${errMsg}` }], isError: true };
      },
    });

    // ═══════════════════════════════════════════════════════════════════════
    // TOOL: secure_exec — DLP-gated command execution
    // ═══════════════════════════════════════════════════════════════════════

    api.registerTool({
      name: "secure_exec",
      description:
        "Execute a shell command through Sentinel's DLP guard. Commands that " +
        "access sensitive files, dump environment variables, or attempt " +
        "data exfiltration are blocked. Output is scanned for PII/credentials.",

      parameters: {
        type: "object",
        required: ["command"],
        properties: {
          command: { type: "string", description: "Shell command to execute" },
          timeout: { type: "number", description: "Timeout in milliseconds (default 60000)" },
        },
      },

      async execute(_id: string, params: { command: string; timeout?: number }) {
        const { command, timeout } = params;

        if (!command?.trim()) {
          return { content: [{ type: "text", text: "secure_exec: no command provided." }], isError: true };
        }

        // DLP pre-validation
        const check = spawnSync(dlpBackend.command, [...dlpBackend.args, "--exec", command], {
          encoding: "utf8",
          timeout: 10_000,
          maxBuffer: 1_048_576,
        });

        if (check.status !== 0) {
          let detail = "command blocked by Sentinel exec guard";
          try {
            const parsed = JSON.parse((check.stderr ?? "").trim());
            detail = parsed.reason || detail;
          } catch {
            detail = (check.stderr ?? "").split("\n")[0] || detail;
          }
          return {
            content: [{ type: "text", text: `Sentinel BLOCKED this command — ${detail}\n\nThis command was not executed.` }],
            isError: true,
          };
        }

        // Execute
        const { stdout, stderr, exitCode } = runCommand(command, { timeoutMs: timeout });

        return {
          content: [{ type: "text", text: [stdout, stderr].filter(Boolean).join("\n") || `(exit ${exitCode})` }],
          isError: exitCode !== 0,
        };
      },
    });

    console.error(`[sentinel] DLP backend: ${dlpBackend.isBinary ? "binary" : "python"} (${dlpBackend.command})`);
  }

  console.error(
    `[sentinel] loaded ${rules.length} rule(s) from ${rulesFilePath} | ` +
    `API: ${POLICY_ENGINE_BASE} | ` +
    `DLP: ${dlpBackend ? "enabled" : "disabled (no backend found)"}`,
  );
}
