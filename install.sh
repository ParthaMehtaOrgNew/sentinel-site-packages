#!/usr/bin/env bash
set -euo pipefail

# ─── Sentinel — Unified AI Agent Security Platform Installer ───
# Usage:
#   ./install.sh              Full install (OpenClaw + plugin + hook + SDK + services)
#   ./install.sh --sdk-only   Install just the Python SDK + auto-instrumentation
#   ./install.sh --uninstall  Remove plugin, hook, services, and cleanup
#   ./install.sh --repair     Re-patch config after openclaw doctor wipes it

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

info()  { echo -e "${CYAN}[INFO]${NC}  $*"; }
ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
fail()  { echo -e "${RED}[FAIL]${NC}  $*"; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"
PLUGIN_DEST="$HOME/.openclaw/extensions/sentinel-security"
HOOK_DEST="$HOME/.openclaw/hooks/log-prompt-agent"
BREACH_INTEL_DIR="$HOME/.breach-intel"

# openclaw CLI can hang — wrap with timeout
oc() {
  openclaw "$@" &
  local pid=$!
  local elapsed=0
  while kill -0 "$pid" 2>/dev/null && [ "$elapsed" -lt 30 ]; do
    sleep 0.5
    elapsed=$((elapsed + 1))
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null || true
    return 0
  fi
  local rc=0
  wait "$pid" 2>/dev/null || rc=$?
  return "$rc"
}

# ── Detect OS ──
detect_os() {
  case "$(uname -s)" in
    Darwin*)  OS="macOS"   ;;
    Linux*)   OS="Linux"   ;;
    MINGW*|MSYS*|CYGWIN*) OS="Windows" ;;
    *) fail "Unsupported operating system: $(uname -s)" ;;
  esac
  info "Detected OS: $OS"
}

# ── Step 1: Check prerequisites ──
check_prerequisites() {
  echo ""
  echo -e "${CYAN}═══ Step 1: Check Prerequisites ═══${NC}"

  if command -v "$PYTHON" &>/dev/null; then
    ok "Python found: $("$PYTHON" --version)"
  else
    fail "Python 3 not found. Install Python 3.10+ and retry."
  fi

  if "$PYTHON" -m pip --version &>/dev/null; then
    ok "pip available"
  else
    fail "pip not found. Install pip and retry."
  fi
}

# ── Step 2: Install OpenClaw ──
install_openclaw() {
  echo ""
  echo -e "${CYAN}═══ Step 2: Install OpenClaw ═══${NC}"

  if command -v openclaw &>/dev/null; then
    ok "OpenClaw is already installed: $(oc --version 2>/dev/null || echo 'unknown version')"
  else
    info "Installing OpenClaw..."
    if command -v npm &>/dev/null; then
      npm install -g openclaw@latest
    elif command -v pnpm &>/dev/null; then
      pnpm add -g openclaw
    else
      fail "Neither npm nor pnpm found. Please install Node.js >= 22 first."
    fi
    ok "OpenClaw installed: $(oc --version 2>/dev/null || echo 'unknown version')"
  fi
}

# ── Step 3: Configure OpenClaw Gateway ──
configure_gateway() {
  echo ""
  echo -e "${CYAN}═══ Step 3: Configure OpenClaw Gateway ═══${NC}"

  info "Setting gateway mode to local..."
  oc config set gateway.mode local || warn "config set returned non-zero (may be fine)"

  info "Installing gateway as LaunchAgent..."
  oc gateway install || warn "Gateway install returned non-zero (may already be installed)"

  info "Restarting gateway..."
  oc gateway restart || warn "Gateway restart returned non-zero (may be fine)"
  ok "Gateway configured"
}

# ── Step 4: Configure LLM Provider ──
configure_llm() {
  echo ""
  echo -e "${CYAN}═══ Step 4: Configure LLM Provider ═══${NC}"

  if grep -q '"models"' "$HOME/.openclaw/openclaw.json" 2>/dev/null; then
    ok "LLM provider already configured"
    return
  fi

  echo -e "${YELLOW}OpenClaw needs an API key for your LLM provider.${NC}"
  echo -e "${YELLOW}The interactive setup wizard will open now.${NC}"
  echo ""
  openclaw configure --section model || true
  oc gateway restart || warn "Gateway restart returned non-zero"
  ok "LLM provider configured"
}

# ── Step 5: Install Python SDK ──
install_sdk() {
  echo ""
  echo -e "${CYAN}═══ Step 5: Install Python SDK ═══${NC}"

  cd "$SCRIPT_DIR/sdk"

  # Install from wheel if available, fall back to source install
  local WHEEL=$(ls sentinel-*.whl 2>/dev/null | sort -V | tail -1)
  if [ -n "$WHEEL" ]; then
    info "Installing from wheel: $WHEEL"
    "$PYTHON" -m pip install "$WHEEL" --quiet 2>&1 | tail -1
  else
    local SDIST=$(ls sentinel-*.tar.gz 2>/dev/null | sort -V | tail -1)
    if [ -n "$SDIST" ]; then
      info "Installing from source distribution: $SDIST"
      "$PYTHON" -m pip install "$SDIST" --quiet 2>&1 | tail -1
    else
      fail "No wheel or sdist found in sdk/"
    fi
  fi
  ok "Sentinel SDK installed"

  # Verify
  if "$PYTHON" -c "import sentinel" 2>/dev/null; then
    ok "Sentinel package importable"
  else
    warn "Sentinel package not found on import path — check your Python environment"
  fi
}

# ── Step 6: Install Plugin + Hook ──
install_plugin_and_hook() {
  echo ""
  echo -e "${CYAN}═══ Step 6: Install Plugin & Hook ═══${NC}"

  mkdir -p /tmp/log-prompt-agent

  # Install security plugin
  info "Installing security plugin to $PLUGIN_DEST..."
  mkdir -p "$PLUGIN_DEST"
  cp "$SCRIPT_DIR/openclaw-plugin/index.ts" "$PLUGIN_DEST/"
  cp "$SCRIPT_DIR/openclaw-plugin/openclaw.plugin.json" "$PLUGIN_DEST/"
  ok "Plugin files copied"

  # Install observation hook
  info "Installing observation hook to $HOOK_DEST..."
  mkdir -p "$HOOK_DEST"
  cp "$SCRIPT_DIR/openclaw-hook/HOOK.md" "$HOOK_DEST/"
  cp "$SCRIPT_DIR/openclaw-hook/handler.ts" "$HOOK_DEST/"
  ok "Hook files copied"

  # Patch openclaw.json
  info "Patching openclaw.json..."
  "$PYTHON" -c "
import json, os
cfg_path = os.path.expanduser('~/.openclaw/openclaw.json')
with open(cfg_path) as f:
    cfg = json.load(f)
# Plugin config
cfg.setdefault('plugins', {}).setdefault('allow', [])
if 'sentinel-security' not in cfg['plugins']['allow']:
    cfg['plugins']['allow'].append('sentinel-security')
cfg['plugins'].setdefault('entries', {})['sentinel-security'] = {
    'config': {
        'rulesFile': '/tmp/log-prompt-agent/block_rules.json',
        'blockedLogFile': '/tmp/log-prompt-agent/blocked.jsonl',
        'reloadIntervalMs': 2000,
    }
}
# Hook config
hooks = cfg.setdefault('hooks', {}).setdefault('internal', {})
hooks['enabled'] = True
hooks.setdefault('entries', {})['log-prompt-agent'] = {'enabled': True}
with open(cfg_path, 'w') as f:
    json.dump(cfg, f, indent=2)
    f.write('\n')
"
  ok "openclaw.json patched (plugin + hook enabled)"

  # Seed default block rules
  info "Seeding default block rules..."
  "$PYTHON" -c "
from sentinel.rules.block_rules import BlockRuleManager
m = BlockRuleManager()
rules = m.list_rules()
print(f'  {len(rules)} rule(s) active')
" 2>/dev/null || warn "Could not seed block rules (sentinel package may need full dependencies)"
  ok "Block rules ready"
}

# ── Step 7: Setup Breach Intel Auto-Instrumentation ──
setup_breach_intel() {
  echo ""
  echo -e "${CYAN}═══ Step 7: Setup Breach Intel Auto-Instrumentation ═══${NC}"

  SHELL_PROFILE=""
  if [ -f "$HOME/.zshrc" ]; then
    SHELL_PROFILE="$HOME/.zshrc"
  elif [ -f "$HOME/.bashrc" ]; then
    SHELL_PROFILE="$HOME/.bashrc"
  elif [ -f "$HOME/.bash_profile" ]; then
    SHELL_PROFILE="$HOME/.bash_profile"
  fi

  # Generate credentials
  mkdir -p "$BREACH_INTEL_DIR"

  if [ -f "$BREACH_INTEL_DIR/.env" ]; then
    ok "Breach Intel credentials already exist at $BREACH_INTEL_DIR/.env"
    BREACH_TOKEN=$(grep BREACH_INTEL_TOKEN "$BREACH_INTEL_DIR/.env" 2>/dev/null | cut -d= -f2 || true)
  else
    info "Generating Breach Intel credentials..."
    BREACH_TOKEN="bi_live_$(openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | head -c 40)"

    cat > "$BREACH_INTEL_DIR/.env" << ENVEOF
BREACH_INTEL_URL=http://localhost:8081
BREACH_INTEL_TOKEN=$BREACH_TOKEN
ENVEOF
    chmod 600 "$BREACH_INTEL_DIR/.env"
    ok "Credentials saved to $BREACH_INTEL_DIR/.env"
  fi

  export BREACH_INTEL_URL="http://localhost:8081"
  export BREACH_INTEL_TOKEN="${BREACH_TOKEN:-}"

  # Add to shell profile
  if [ -n "$SHELL_PROFILE" ]; then
    if ! grep -q "BREACH_INTEL_URL" "$SHELL_PROFILE" 2>/dev/null; then
      info "Adding Breach Intel env vars to $SHELL_PROFILE..."
      cat >> "$SHELL_PROFILE" << 'PROFILEEOF'

# ── Sentinel Breach Intel (auto-instrumentation) ──
export BREACH_INTEL_URL=http://localhost:8081
[ -f ~/.breach-intel/.env ] && export BREACH_INTEL_TOKEN=$(grep BREACH_INTEL_TOKEN ~/.breach-intel/.env 2>/dev/null | cut -d= -f2)
PROFILEEOF
      ok "Env vars added to $SHELL_PROFILE"
    else
      ok "Env vars already in $SHELL_PROFILE"
    fi
  fi

  # Install sitecustomize.py hook
  info "Installing auto-instrumentation hook..."
  "$PYTHON" -c "
import site, os

site_dir = site.getusersitepackages()
os.makedirs(site_dir, exist_ok=True)
sc_path = os.path.join(site_dir, 'sitecustomize.py')

hook = '''# --- breach-intel-start ---
# Sentinel auto-instrumentation: monitors LLM calls for compliance breaches
try:
    import os as _bi_os
    if _bi_os.environ.get('BREACH_INTEL_URL'):
        from sentinel.breach_intel.sdk.auto import auto_attach as _bi_attach
        _bi_attach()
except Exception:
    pass
# --- breach-intel-end ---
'''

if os.path.exists(sc_path):
    with open(sc_path) as f:
        existing = f.read()
    if 'breach-intel-start' in existing:
        print(f'  Hook already installed at {sc_path}')
    else:
        with open(sc_path, 'a') as f:
            f.write('\n' + hook)
        print(f'  Hook appended to {sc_path}')
else:
    with open(sc_path, 'w') as f:
        f.write(hook)
    print(f'  Hook installed at {sc_path}')
" 2>/dev/null || warn "Could not install sitecustomize hook"

  ok "Breach Intel auto-instrumentation configured"
  info "Every Python process using OpenAI/Anthropic/LangChain is now auto-monitored"
}

# ── Step 8: Install Background Services ──
install_services() {
  echo ""
  echo -e "${CYAN}═══ Step 8: Install Background Services ═══${NC}"

  SENTINEL_PYTHON="$(which "$PYTHON")"

  if [ "$OS" = "macOS" ]; then
    _install_launchagent "com.sentinel.policy-engine" \
      "$SENTINEL_PYTHON -m sentinel api --port 8000" \
      "Policy Engine API (:8000)"

    _install_launchagent "com.sentinel.breach-intel" \
      "$SENTINEL_PYTHON -m sentinel breach --port 8081" \
      "Breach Intel Server (:8081)"

    _install_launchagent "com.sentinel.llm-proxy" \
      "$SENTINEL_PYTHON -m sentinel proxy" \
      "LLM Response Proxy (:18790)"

  elif [ "$OS" = "Linux" ]; then
    _install_systemd "sentinel-api" \
      "$SENTINEL_PYTHON -m sentinel api --port 8000" \
      "Sentinel Policy Engine API"

    _install_systemd "sentinel-breach" \
      "$SENTINEL_PYTHON -m sentinel breach --port 8081" \
      "Sentinel Breach Intel Server"

    _install_systemd "sentinel-proxy" \
      "$SENTINEL_PYTHON -m sentinel proxy" \
      "Sentinel LLM Response Proxy"
  else
    warn "Auto-start services not supported on $OS — start manually:"
    warn "  python -m sentinel api --port 8000"
    warn "  python -m sentinel breach --port 8081"
    warn "  python -m sentinel proxy"
    return
  fi

  ok "Background services installed and started"
  info "Services auto-start on login/boot"
}

_install_launchagent() {
  local label="$1" cmd="$2" description="$3"
  local plist_dir="$HOME/Library/LaunchAgents"
  local plist_path="$plist_dir/${label}.plist"
  local log_dir="$HOME/.sentinel/logs"

  mkdir -p "$plist_dir" "$log_dir"

  # Split cmd into args
  IFS=' ' read -ra ARGS <<< "$cmd"
  local program_args=""
  for arg in "${ARGS[@]}"; do
    program_args+="      <string>${arg}</string>"$'\n'
  done

  cat > "$plist_path" << PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${label}</string>
    <key>ProgramArguments</key>
    <array>
${program_args}    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${log_dir}/${label}.out.log</string>
    <key>StandardErrorPath</key>
    <string>${log_dir}/${label}.err.log</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>BREACH_INTEL_URL</key>
        <string>http://localhost:8081</string>
    </dict>
</dict>
</plist>
PLISTEOF

  launchctl unload "$plist_path" 2>/dev/null || true
  launchctl load "$plist_path" 2>/dev/null || warn "Could not load $label"
  ok "$description installed as LaunchAgent"
}

_install_systemd() {
  local name="$1" exec_cmd="$2" description="$3"
  local service_dir="$HOME/.config/systemd/user"
  local service_path="$service_dir/${name}.service"
  local log_dir="$HOME/.sentinel/logs"

  mkdir -p "$service_dir" "$log_dir"

  cat > "$service_path" << SVCEOF
[Unit]
Description=${description}
After=network.target

[Service]
Type=simple
ExecStart=${exec_cmd}
Restart=on-failure
RestartSec=5
Environment=BREACH_INTEL_URL=http://localhost:8081
StandardOutput=append:${log_dir}/${name}.out.log
StandardError=append:${log_dir}/${name}.err.log

[Install]
WantedBy=default.target
SVCEOF

  systemctl --user daemon-reload 2>/dev/null || true
  systemctl --user enable "$name" 2>/dev/null || true
  systemctl --user restart "$name" 2>/dev/null || warn "Could not start $name"
  ok "$description installed as systemd user service"
}

# ── Restart & Verify ──
restart_and_verify() {
  echo ""
  echo -e "${CYAN}═══ Restart OpenClaw & Verify ═══${NC}"

  info "Restarting gateway..."
  oc gateway restart || warn "Gateway restart returned non-zero"

  info "Listing plugins..."
  oc plugins list || warn "Could not list plugins"
  ok "Installation complete!"
}

# ── Summary ──
print_summary() {
  echo ""
  echo -e "${GREEN}════════════════════════════════════════════════════${NC}"
  echo -e "${GREEN}  Sentinel installation complete!${NC}"
  echo -e "${GREEN}════════════════════════════════════════════════════${NC}"
  echo ""
  echo "  Everything is auto-configured. No manual setup needed."
  echo ""
  echo "  Dashboard:     http://localhost:8000/unified"
  echo "  Policy Engine: http://localhost:8000 (auto-started)"
  echo "  Breach Intel:  http://localhost:8081 (auto-started)"
  echo "  LLM Proxy:     http://localhost:18790 (auto-started)"
  echo ""
  echo "  All services auto-start on login/boot."
  echo "  All Python agents using OpenAI/Anthropic/LangChain"
  echo "  are automatically monitored for compliance breaches."
  echo ""
  echo "  Logs:          ~/.sentinel/logs/"
  echo "  Credentials:   ~/.breach-intel/.env"
  echo ""
  echo "  Useful commands:"
  echo "    python -m sentinel status                          # endpoint threats"
  echo "    python -m sentinel rules --list                    # block rules"
  echo "    python -m sentinel.breach_intel.sdk.cli doctor     # diagnose setup"
  echo ""
}

# ── Uninstall ──
uninstall() {
  echo ""
  echo -e "${CYAN}╔══════════════════════════════════════════════════╗${NC}"
  echo -e "${CYAN}║   Sentinel — Uninstall                            ║${NC}"
  echo -e "${CYAN}╚══════════════════════════════════════════════════╝${NC}"

  detect_os

  # Remove plugin + hook files
  for dest in "$PLUGIN_DEST" "$HOOK_DEST"; do
    if [ -d "$dest" ]; then
      info "Removing $dest..."
      rm -rf "$dest"
      ok "Removed"
    fi
  done

  # Patch openclaw.json to remove entries
  info "Removing entries from openclaw.json..."
  "$PYTHON" -c "
import json, os
cfg_path = os.path.expanduser('~/.openclaw/openclaw.json')
try:
    with open(cfg_path) as f:
        cfg = json.load(f)
except (OSError, json.JSONDecodeError):
    exit(0)
changed = False
allow = cfg.get('plugins', {}).get('allow', [])
if 'sentinel-security' in allow:
    allow.remove('sentinel-security')
    changed = True
entries = cfg.get('plugins', {}).get('entries', {})
if 'sentinel-security' in entries:
    del entries['sentinel-security']
    changed = True
hook_entries = cfg.get('hooks', {}).get('internal', {}).get('entries', {})
if 'log-prompt-agent' in hook_entries:
    del hook_entries['log-prompt-agent']
    changed = True
if changed:
    with open(cfg_path, 'w') as f:
        json.dump(cfg, f, indent=2)
        f.write('\n')
" 2>/dev/null || true
  ok "Config cleaned"

  # Remove background services
  info "Removing background services..."
  if [ "$OS" = "macOS" ]; then
    for label in com.sentinel.policy-engine com.sentinel.breach-intel com.sentinel.llm-proxy; do
      plist="$HOME/Library/LaunchAgents/${label}.plist"
      if [ -f "$plist" ]; then
        launchctl unload "$plist" 2>/dev/null || true
        rm -f "$plist"
        ok "Removed $label"
      fi
    done
  elif [ "$OS" = "Linux" ]; then
    for svc in sentinel-api sentinel-breach sentinel-proxy; do
      systemctl --user stop "$svc" 2>/dev/null || true
      systemctl --user disable "$svc" 2>/dev/null || true
      rm -f "$HOME/.config/systemd/user/${svc}.service"
    done
    systemctl --user daemon-reload 2>/dev/null || true
    ok "Removed systemd services"
  fi

  # Remove sitecustomize hook
  info "Removing auto-instrumentation hook..."
  "$PYTHON" -c "
import site, os
site_dir = site.getusersitepackages()
sc_path = os.path.join(site_dir, 'sitecustomize.py')
if not os.path.exists(sc_path):
    print('  No sitecustomize.py')
else:
    with open(sc_path) as f:
        content = f.read()
    if '--- breach-intel-start ---' not in content:
        print('  No breach-intel hook found')
    else:
        lines = content.split('\n')
        new_lines, in_block = [], False
        for line in lines:
            if '--- breach-intel-start ---' in line: in_block = True; continue
            if '--- breach-intel-end ---' in line: in_block = False; continue
            if not in_block: new_lines.append(line)
        new_content = '\n'.join(new_lines).strip()
        if new_content:
            with open(sc_path, 'w') as f: f.write(new_content + '\n')
        else:
            os.remove(sc_path)
        print('  Hook removed')
" 2>/dev/null || true

  # Clean shell profile
  for profile in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile"; do
    if [ -f "$profile" ] && grep -q "Sentinel Breach Intel" "$profile" 2>/dev/null; then
      sed -i.bak '/# ── Sentinel Breach Intel/,/BREACH_INTEL_TOKEN/d' "$profile"
      rm -f "${profile}.bak"
      info "Cleaned env vars from $profile"
    fi
  done

  # Uninstall SDK
  info "Uninstalling sentinel package..."
  "$PYTHON" -m pip uninstall -y sentinel 2>/dev/null || true
  ok "SDK uninstalled"

  # Restart gateway
  if command -v openclaw &>/dev/null; then
    oc gateway restart || true
  fi

  echo ""
  echo -e "${GREEN}════════════════════════════════════════════${NC}"
  echo -e "${GREEN}  Sentinel uninstalled.${NC}"
  echo -e "${GREEN}════════════════════════════════════════════${NC}"
  echo ""
}

# ── Repair ──
repair() {
  echo ""
  echo -e "${CYAN}╔══════════════════════════════════════════════════╗${NC}"
  echo -e "${CYAN}║   Sentinel — Repair Config                        ║${NC}"
  echo -e "${CYAN}╚══════════════════════════════════════════════════╝${NC}"

  detect_os
  check_prerequisites
  install_sdk
  install_plugin_and_hook
  setup_breach_intel
  restart_and_verify

  echo ""
  echo -e "${GREEN}  Config repaired!${NC}"
  echo ""
}

# ── SDK Only ──
sdk_only() {
  echo ""
  echo -e "${CYAN}╔══════════════════════════════════════════════════╗${NC}"
  echo -e "${CYAN}║   Sentinel — SDK Only Install                     ║${NC}"
  echo -e "${CYAN}╚══════════════════════════════════════════════════╝${NC}"

  detect_os
  check_prerequisites
  install_sdk
  setup_breach_intel

  echo ""
  echo -e "${GREEN}  SDK installed! Zero-touch monitoring active.${NC}"
  echo ""
  echo "  Your Python agents are now auto-monitored."
  echo "  Just run them normally — no code changes needed."
  echo ""
  echo "  Diagnose setup:"
  echo "    python -m sentinel.breach_intel.sdk.cli doctor"
  echo ""
}

# ── Full install ──
full_install() {
  echo ""
  echo -e "${CYAN}╔══════════════════════════════════════════════════╗${NC}"
  echo -e "${CYAN}║   Sentinel — Unified Security Platform Installer   ║${NC}"
  echo -e "${CYAN}╚══════════════════════════════════════════════════╝${NC}"

  detect_os
  check_prerequisites
  install_openclaw
  configure_gateway
  configure_llm
  install_sdk
  install_plugin_and_hook
  setup_breach_intel
  install_services
  restart_and_verify
  print_summary
}

# ── Main ──
case "${1:-}" in
  --uninstall)  uninstall ;;
  --repair)     repair ;;
  --sdk-only)   sdk_only ;;
  --help|-h)
    echo "Usage: ./install.sh [--sdk-only|--repair|--uninstall|--help]"
    echo ""
    echo "  (no args)     Full install (OpenClaw + plugin + hook + SDK + services)"
    echo "  --sdk-only    Install just the Python SDK + auto-instrumentation"
    echo "  --repair      Re-patch config after openclaw doctor wipes it"
    echo "  --uninstall   Remove plugin, hook, services, and cleanup"
    echo "  --help        Show this help"
    ;;
  *)            full_install ;;
esac
