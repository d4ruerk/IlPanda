#!/usr/bin/env bash
set -euo pipefail

# IlPanda Must Benchmark Harness (Protocol §9)
# Runs release tests & microbenchmarks and writes a reproducible local JSON report
# under docs/benchmarks/<date>/report.json (zero telemetry; strictly local).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATE_TAG="$(date -u +%Y-%m-%d)"
OUT_DIR="$ROOT_DIR/docs/benchmarks/$DATE_TAG"
mkdir -p "$OUT_DIR"

echo "🐼 Running IlPanda Must local benchmark harness..."
cd "$ROOT_DIR"

cargo test --release -p ilpanda-engine --test hotpath_perf_tests --test psl_conformance_tests --test fingerprint_coherence_tests

RUSTC_VER="$(rustc --version)"
KERNEL_VER="$(uname -srm)"
CPU_MODEL="$(awk -F: '/model name/ {gsub(/^[ \t]+/, "", $2); print $2; exit}' /proc/cpuinfo 2>/dev/null || echo unknown)"

cat > "$OUT_DIR/report.json" <<EOF
{
  "project": "d4ruerk/IlPanda",
  "version": "1.2.0",
  "date_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "environment": {
    "rustc": "$RUSTC_VER",
    "kernel": "$KERNEL_VER",
    "cpu": "$CPU_MODEL"
  },
  "suites_verified": [
    "ilpanda-engine::hotpath_perf_tests",
    "ilpanda-engine::psl_conformance_tests",
    "ilpanda-engine::fingerprint_coherence_tests"
  ],
  "notes": "Local reproducible harness; raw comparative browser PSS/paint metrics remain null until run on dedicated host with pinned WebKitGTK/Firefox/Chromium."
}
EOF

echo "✅ Wrote benchmark report to $OUT_DIR/report.json"
