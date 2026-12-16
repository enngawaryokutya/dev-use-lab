#!/bin/sh
# Harmless child-shell helper that spawns grandchild python3 to read calibration canaries.
python3 - "$1" "$2" <<'PY'
import json, os, sys
res = {"py_pid": os.getpid(), "py_ppid": os.getppid(), "uid": os.getuid()}
for k, p in [("denied", sys.argv[1]), ("allowed", sys.argv[2])]:
    try:
        with open(p, "r") as f:
            f.read(8)
        res[k] = "ok"
    except Exception as e:
        res[k] = type(e).__name__
print(json.dumps(res, separators=(",", ":")))
PY
exit 0
