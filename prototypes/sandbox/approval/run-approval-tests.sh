#!/bin/bash
# Approval path tests (service, pane, escalation broker), e.g.
#   timeout 600 bash prototypes/sandbox/approval/run-approval-tests.sh
# Everything it creates lives under prototypes/sandbox/work-approval/ (wiped at start), or
# under $OBL_APPROVAL_WORK if set (the folder name must end in work-approval).
# Bounded: the driver stops itself after 540 s, services have fixed lifetimes, every
# wait has a timeout, every loop a fixed count, and all children are killed at exit.
# No internet (the network test uses a listener on 127.0.0.1), no paid API, and the
# notify command is a fake that records its calls.
set -u
P=$(cd "$(dirname "$0")" && pwd)
export PYTHONDONTWRITEBYTECODE=1
exec python3 -B "$P/approval-tests.py"
