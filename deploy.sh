#!/usr/bin/env bash
# deploy.sh — install caching + delta layer for Nokia CTI Bi-Weekly report.
#
# Run on threatfeeder01 as root.
# Default target: /opt/weekly-opencti-test/  (sandbox)
# To deploy to prod: WORKDIR=/opt/weekly-opencti  ./deploy.sh
set -euo pipefail

WORKDIR="${WORKDIR:-/opt/weekly-opencti-test}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=== biweekly-cti-upgrade — deploy ==="
echo "Target: $WORKDIR"
echo

if [[ ! -d "$WORKDIR" ]]; then
    echo "ERROR: $WORKDIR does not exist" >&2
    exit 1
fi

if [[ ! -f "$WORKDIR/report.py" ]]; then
    echo "ERROR: $WORKDIR/report.py not found" >&2
    exit 1
fi

echo "[1/4] Installing cache_helpers.py"
cp -v "$SCRIPT_DIR/cache_helpers.py" "$WORKDIR/cache_helpers.py"

echo
echo "[2/4] Patching report.py (idempotent)"
python3 "$SCRIPT_DIR/patch_report.py" "$WORKDIR/report.py"

echo
echo "[3/4] Pre-creating cache directories"
mkdir -p "$WORKDIR/cache/llm" "$WORKDIR/cache/snapshots"
ls -la "$WORKDIR/cache/"

echo
echo "[4/4] Syntax check"
"$WORKDIR/venv/bin/python" -c "
import ast, sys
for f in ['$WORKDIR/report.py', '$WORKDIR/cache_helpers.py']:
    try:
        ast.parse(open(f).read())
        print(f'  OK: {f}')
    except SyntaxError as e:
        print(f'  SYNTAX ERROR in {f}: {e}')
        sys.exit(1)
"

echo
echo "=== Done ==="
echo "Run a timed test:"
echo
echo "  cd $WORKDIR && set -a && . .env && set +a && \\"
echo "    time ./venv/bin/python report.py 2>&1 | tee reports/test_run_\$(date +%Y%m%d_%H%M%S).log"
echo
echo "First run: similar timing as before (LLM cache populates)."
echo "Second run: 5–30 sec total (cache hits)."
