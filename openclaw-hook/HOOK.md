---
name: log-prompt-agent
description: "Intercept OpenClaw messages for real-time security analysis"
metadata:
  {
    "openclaw":
      {
        "emoji": "🔍",
        "events": ["message:received", "message:sent"],
      },
  }
---

# Log Prompt Agent Hook

Intercepts messages flowing through the OpenClaw gateway and writes them
to a JSONL file for real-time analysis by the
[log-prompt-agent](https://github.com/ParthaMehtaOrg/log-prompt-agent)
Python system.

## What It Does

- Listens for `message:received` and `message:sent` events.
- Writes each event as a JSON line to `/tmp/log-prompt-agent/hook_events.jsonl`.
- The Python agent tails this file and sends events to an LLM for analysis.

## Output Format

Each line in `hook_events.jsonl`:

```json
{
  "event": "message:received",
  "from": "+1234567890",
  "content": "Hello world",
  "channelId": "whatsapp",
  "ts": "2026-03-14T20:00:00.000Z"
}
```

## Installation

```bash
# From the log-prompt-agent repo:
python3 sender.py --install-hook

# Or manually:
cp openclaw_hook/* ~/.openclaw/hooks/log-prompt-agent/
openclaw hooks enable log-prompt-agent
```

## Requirements

No external dependencies. Uses only Node.js built-in `fs` and `path`.
