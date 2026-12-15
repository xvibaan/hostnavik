#!/usr/bin/env bash
# 1-click live WPT + Public Corpus Sweep runner for HostNavik v1.0.0
# Usage: ./scripts/run_live_corpus.sh [urls_file] [concurrency]
set -euo pipefail
BIN="${HOSTNAVIK_BIN:-./target/release/hostnavik}"
URLS="${1:-}"
CONC="${2:-8}"

echo "=== 1. HostNavik Doctor ==="
"$BIN" doctor

echo "=== 2. Built-in WPT Core & SPA Obstacle Course ==="
"$BIN" wpt

if [ -n "$URLS" ] && [ -f "$URLS" ]; then
  echo "=== 3. Live Corpus Reliability Sweep ($URLS, concurrency=$CONC) ==="
  "$BIN" sweep "$URLS" --concurrency "$CONC" --out sweep_report.json
  echo "Saved full report to sweep_report.json"
fi
