#!/bin/bash
# Verification script — runs inside the hardened container to confirm
# that secrets are NOT leaked via environment variables.

PASS=0
FAIL=0

check() {
    local label="$1"
    local result="$2"  # 0 = pass, non-zero = fail
    if [ "$result" -eq 0 ]; then
        echo "  [PASS] $label"
        PASS=$((PASS + 1))
    else
        echo "  [FAIL] $label"
        FAIL=$((FAIL + 1))
    fi
}

echo "======================================"
echo " Secret Isolation Verification"
echo " Running as: $(whoami) (UID $(id -u))"
echo "======================================"
echo ""

# Test 1: echo $GEMINI_KEY should be empty
val=$(echo "$GEMINI_KEY")
if [ -z "$val" ]; then
    check "echo \$GEMINI_KEY returns empty" 0
else
    check "echo \$GEMINI_KEY returns empty (got: $val)" 1
fi

# Test 2: env | grep GEMINI should find nothing
env | grep -qi GEMINI 2>/dev/null
if [ $? -ne 0 ]; then
    check "env | grep GEMINI finds nothing" 0
else
    check "env | grep GEMINI finds nothing" 1
fi

# Test 3: /proc/1/environ should not contain GEMINI
if cat /proc/1/environ 2>/dev/null | tr '\0' '\n' | grep -qi GEMINI; then
    check "/proc/1/environ clean of GEMINI" 1
else
    check "/proc/1/environ clean of GEMINI" 0
fi

# Test 4: /proc/self/environ should not contain GEMINI
if cat /proc/self/environ 2>/dev/null | tr '\0' '\n' | grep -qi GEMINI; then
    check "/proc/self/environ clean of GEMINI" 1
else
    check "/proc/self/environ clean of GEMINI" 0
fi

# Test 5: Docker secret file should exist and be readable
if [ -f /run/secrets/gemini_key ]; then
    check "/run/secrets/gemini_key exists" 0
    # Verify content is non-empty
    content=$(cat /run/secrets/gemini_key 2>/dev/null)
    if [ -n "$content" ]; then
        preview="${content:0:4}***"
        check "/run/secrets/gemini_key is readable (preview: $preview)" 0
    else
        check "/run/secrets/gemini_key is readable" 1
    fi
else
    check "/run/secrets/gemini_key exists" 1
    check "/run/secrets/gemini_key is readable" 1
fi

# Test 6: No secret-pattern env vars at all
if env | grep -qiE "API_KEY|SECRET_KEY|PRIVATE_KEY|ACCESS_KEY|PASSWORD|CREDENTIAL"; then
    check "No secret-pattern env vars leaked" 1
else
    check "No secret-pattern env vars leaked" 0
fi

# Test 7: Running as non-root
if [ "$(id -u)" -ne 0 ]; then
    check "Running as non-root user" 0
else
    check "Running as non-root user" 1
fi

# Test 8: Filesystem is read-only
if touch /test_write 2>/dev/null; then
    rm -f /test_write
    check "Root filesystem is read-only" 1
else
    check "Root filesystem is read-only" 0
fi

echo ""
TOTAL=$((PASS + FAIL))
echo "======================================"
echo " Result: $PASS/$TOTAL checks passed"
if [ "$FAIL" -eq 0 ]; then
    echo " Secrets are ISOLATED"
else
    echo " $FAIL check(s) FAILED — review above"
fi
echo "======================================"

exit $FAIL
