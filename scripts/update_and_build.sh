#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "🐼 ========================================================="
echo "🐼 IlPanda Must Browser — Automated Update & Flatpak Pipeline"
echo "🐼 ========================================================="

cd "${SOURCE_DIR}"

echo "🧪 [1/3] Running Rust workspace unit & integration tests..."
cargo test --workspace

echo "🔍 [2/3] Running IlPanda Master Verification Suite..."
cargo run --bin ilpanda -- --test-suite

echo "📦 [3/3] Rebuilding Flatpak bundle (IlPanda 1.2.0.flatpak)..."
"${SCRIPT_DIR}/build_flatpak.sh"
