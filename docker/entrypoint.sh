#!/bin/bash
set -e

echo "======================================"
echo " OpenClaw Hardened Container"
echo " User: $(whoami) (UID $(id -u))"
echo "======================================"
echo ""

# --- Secret isolation checks ---
echo "[Security Checks]"

if env | grep -qi GEMINI; then
    echo "  FAIL: GEMINI variable found in environment!"
    exit 1
else
    echo "  OK: No GEMINI env variable found"
fi

if env | grep -qi "API_KEY\|SECRET_KEY\|PRIVATE_KEY\|ACCESS_KEY"; then
    echo "  WARN: Potential secret found in environment"
else
    echo "  OK: No secret-pattern env variables found"
fi

echo ""
echo "[Docker Secrets]"
if [ -d /run/secrets ]; then
    ls -la /run/secrets/ 2>/dev/null || echo "  (no secrets mounted)"
else
    echo "  /run/secrets does not exist"
fi

echo ""
echo "[Starting OpenClaw Gateway]"
echo ""

exec node /opt/openclaw/openclaw.mjs gateway --allow-unconfigured
