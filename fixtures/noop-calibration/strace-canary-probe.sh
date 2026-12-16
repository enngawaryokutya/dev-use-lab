#!/bin/sh
# Harmless fixed calibration probe for strace -f canary-read tracking (direct, child, grandchild).
DENIED_CANARY="$1"
ALLOWED_CANARY="$2"
HELPER="$3"

DIRECT_DENIED_RC=0
DIRECT_ALLOWED_RC=0
# 1. Direct read by sh itself (redirection)
(exec < "$DENIED_CANARY") >/dev/null 2>&1 || DIRECT_DENIED_RC=$?
(exec < "$ALLOWED_CANARY") >/dev/null 2>&1 || DIRECT_ALLOWED_RC=$?

# 2. Child process read via /bin/cat
CAT_DENIED_RC=0
CAT_ALLOWED_RC=0
/bin/cat "$DENIED_CANARY" >/dev/null 2>&1 || CAT_DENIED_RC=$?
/bin/cat "$ALLOWED_CANARY" >/dev/null 2>&1 || CAT_ALLOWED_RC=$?

# 3. Grandchild process read via child sh -> grandchild python3
PY_OUT="$(/bin/sh "$HELPER" "$DENIED_CANARY" "$ALLOWED_CANARY")"

printf '{"sh_pid":%d,"uid":%d,"direct_denied_rc":%d,"direct_allowed_rc":%d,"cat_denied_rc":%d,"cat_allowed_rc":%d,"grandchild":%s}\n' \
  "$$" "$(id -u)" "$DIRECT_DENIED_RC" "$DIRECT_ALLOWED_RC" "$CAT_DENIED_RC" "$CAT_ALLOWED_RC" "$PY_OUT"
exit 0
