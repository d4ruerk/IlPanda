#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${SOURCE_DIR}/.." && pwd)"

SOURCE_IMG="${SOURCE_DIR}/assets/branding/ilpanda-original.png"
OUTPUT_DIR="${SOURCE_DIR}/assets/icons"
FREEDESKTOP_DIR="${SOURCE_DIR}/assets/freedesktop"

if [[ ! -f "${SOURCE_IMG}" ]]; then
    SOURCE_IMG="${REPO_ROOT}/assets/branding/ilpanda-original.png"
fi

if [[ ! -f "${SOURCE_IMG}" ]]; then
    echo "Error: Source image not found at ${SOURCE_IMG}"
    exit 1
fi

mkdir -p "${OUTPUT_DIR}"
mkdir -p "${FREEDESKTOP_DIR}/hicolor"

SIZES=(16 32 48 64 128 256 512)

echo "🐼 Generating IlPanda multi-resolution PNG icons..."
for SIZE in "${SIZES[@]}"; do
    TARGET_PNG="${OUTPUT_DIR}/ilpanda-${SIZE}x${SIZE}.png"
    magick "${SOURCE_IMG}" -resize "${SIZE}x${SIZE}" "${TARGET_PNG}"
    echo "  -> Created ${TARGET_PNG}"

    HICOLOR_DIR="${FREEDESKTOP_DIR}/hicolor/${SIZE}x${SIZE}/apps"
    mkdir -p "${HICOLOR_DIR}"
    cp "${TARGET_PNG}" "${HICOLOR_DIR}/io.github.d4ruerk.IlPanda.png"
done

cp "${OUTPUT_DIR}/ilpanda-512x512.png" "${OUTPUT_DIR}/ilpanda.png"
cp "${OUTPUT_DIR}/ilpanda-512x512.png" "${FREEDESKTOP_DIR}/io.github.d4ruerk.IlPanda.png"

echo "🐼 Generating multi-resolution Windows ICO..."
magick "${SOURCE_IMG}" -define icon:auto-resize=256,128,64,48,32,16 "${OUTPUT_DIR}/ilpanda.ico"
echo "  -> Created ${OUTPUT_DIR}/ilpanda.ico"

echo "🐼 Generating Apple macOS ICNS..."
magick "${SOURCE_IMG}" -resize 512x512 "${OUTPUT_DIR}/ilpanda.icns"
echo "  -> Created ${OUTPUT_DIR}/ilpanda.icns"

echo "✅ All IlPanda icons generated successfully!"
