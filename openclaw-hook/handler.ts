/**
 * OpenClaw internal hook for log-prompt-agent.
 *
 * Listens for message:received and message:sent events inside the gateway,
 * writing each to a JSONL file that the Python agent tails for real-time
 * security analysis.
 *
 * This is an *observation* hook — it does not block or modify messages.
 * For active blocking, use OpenClaw's plugin hook system (runMessageSending).
 */

import { appendFileSync, existsSync, mkdirSync } from "fs";
import { join } from "path";

const OUTPUT_DIR = "/tmp/log-prompt-agent";
const OUTPUT_FILE = join(OUTPUT_DIR, "hook_events.jsonl");

// Ensure output directory exists on first load
if (!existsSync(OUTPUT_DIR)) {
  mkdirSync(OUTPUT_DIR, { recursive: true });
}

/**
 * Append a JSON line to the events file.
 */
function writeEvent(data: Record<string, unknown>): void {
  try {
    const line = JSON.stringify({
      ...data,
      _intercepted_at: new Date().toISOString(),
    });
    appendFileSync(OUTPUT_FILE, line + "\n");
  } catch {
    // Silently ignore write errors to avoid disrupting the gateway.
  }
}

/**
 * Main hook handler — receives InternalHookEvent from OpenClaw.
 *
 * Event shape:
 *   { type, action, sessionKey, timestamp, messages, context }
 *
 * We handle:
 *   type="message", action="received"  → inbound message
 *   type="message", action="sent"      → outbound message delivered
 */
const handler = async (event: {
  type: string;
  action: string;
  sessionKey: string;
  timestamp: Date;
  messages: string[];
  context: Record<string, unknown>;
}): Promise<void> => {
  if (event.type !== "message") {
    return;
  }

  if (event.action === "received") {
    writeEvent({
      event: "message:received",
      from: event.context.from,
      content: truncate(String(event.context.content || ""), 1000),
      channelId: event.context.channelId,
      conversationId: event.context.conversationId,
      messageId: event.context.messageId,
      ts: event.timestamp.toISOString(),
      sessionKey: event.sessionKey,
    });
    return;
  }

  if (event.action === "sent") {
    writeEvent({
      event: "message:sent",
      to: event.context.to,
      content: truncate(String(event.context.content || ""), 1000),
      success: event.context.success,
      error: event.context.error,
      channelId: event.context.channelId,
      conversationId: event.context.conversationId,
      messageId: event.context.messageId,
      ts: event.timestamp.toISOString(),
      sessionKey: event.sessionKey,
    });
    return;
  }
};

function truncate(s: string, max: number): string {
  return s.length > max ? s.slice(0, max) + "..." : s;
}

export default handler;
