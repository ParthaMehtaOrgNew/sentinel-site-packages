#!/bin/bash
# Sentinel OpenClaw Plugin Installer
# Installs the sentinel-security plugin into your local OpenClaw setup.
#
# Usage: bash install.sh

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_DEST="$HOME/.openclaw/extensions/sentinel-security"

echo "Installing Sentinel Security plugin..."
mkdir -p "$PLUGIN_DEST"

# Copy plugin files
cp "$SCRIPT_DIR/index.ts" "$PLUGIN_DEST/"
cp "$SCRIPT_DIR/openclaw.plugin.json" "$PLUGIN_DEST/"

# Patch openclaw.json
python3 - <<'PYEOF'
import json, os, sys

cfg_path = os.path.expanduser("~/.openclaw/openclaw.json")
if not os.path.exists(cfg_path):
    print(f"openclaw.json not found at {cfg_path}", file=sys.stderr)
    sys.exit(1)

with open(cfg_path) as f:
    cfg = json.load(f)

# Add plugin to allow list
cfg.setdefault("plugins", {}).setdefault("allow", [])
if "sentinel-security" not in cfg["plugins"]["allow"]:
    cfg["plugins"]["allow"].append("sentinel-security")

# Write plugin config
cfg["plugins"].setdefault("entries", {})["sentinel-security"] = {
    "config": {
        "rulesFile": "/tmp/log-prompt-agent/block_rules.json",
        "blockedLogFile": "/tmp/log-prompt-agent/blocked.jsonl",
        "reloadIntervalMs": 2000,
    }
}

with open(cfg_path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")

print("openclaw.json patched")
PYEOF

echo ""
echo "Sentinel Security plugin installed."
echo ""
echo "Config written to ~/.openclaw/openclaw.json"
echo ""
echo "Restart the gateway to load the plugin:"
echo "  openclaw gateway restart"
echo ""
echo "Then verify:"
echo "  openclaw plugins list"
