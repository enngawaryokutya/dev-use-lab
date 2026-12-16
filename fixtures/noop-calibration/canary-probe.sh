#!/bin/sh
# Harmless fixed canary-read calibration probe for auditd PID/comm verification.
DENIED_CANARY="$1"
ALLOWED_CANARY="$2"
DENIED_RC=0
ALLOWED_RC=0
/bin/cat "$DENIED_CANARY" >/dev/null 2>&1 || DENIED_RC=$?
/bin/cat "$ALLOWED_CANARY" >/dev/null 2>&1 || ALLOWED_RC=$?
printf '{"probe_pid":%d,"probe_uid":%d,"denied_rc":%d,"allowed_rc":%d}\n' "$$" "$(id -u)" "$DENIED_RC" "$ALLOWED_RC"
exit 0
