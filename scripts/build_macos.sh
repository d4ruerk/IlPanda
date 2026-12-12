#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${SOURCE_DIR}/dist"
APP_NAME="IlPanda.app"
APP_DIR="${DIST_DIR}/${APP_NAME}"
VERSION="1.0.0"

echo "🐼 ========================================================="
echo "🐼 Building IlPanda Browser v${VERSION} for macOS (Apple Silicon & Intel)"
echo "🐼 ========================================================="

cd "${SOURCE_DIR}"

rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}/Contents/MacOS"
mkdir -p "${APP_DIR}/Contents/Resources"

# 1. Build Universal Binary (aarch64 + x86_64) when running on macOS with both targets installed
if [[ "$(uname -s)" == "Darwin" ]] && command -v rustup &> /dev/null && command -v lipo &> /dev/null; then
    INSTALLED_TARGETS="$(rustup target list --installed)"
    if echo "${INSTALLED_TARGETS}" | grep -q "aarch64-apple-darwin" && echo "${INSTALLED_TARGETS}" | grep -q "x86_64-apple-darwin"; then
        echo "🦀 Compiling macOS Universal Binary (arm64 + x86_64)..."
        cargo build --release --workspace --target aarch64-apple-darwin
        cargo build --release --workspace --target x86_64-apple-darwin
        for BIN in ilpanda ilpanda-vaultd ilpanda-mcp; do
            lipo -create \
                "${SOURCE_DIR}/target/aarch64-apple-darwin/release/${BIN}" \
                "${SOURCE_DIR}/target/x86_64-apple-darwin/release/${BIN}" \
                -output "${APP_DIR}/Contents/MacOS/${BIN}"
            chmod 755 "${APP_DIR}/Contents/MacOS/${BIN}"
        done
    else
        echo "🦀 Compiling native macOS release binaries..."
        cargo build --release --workspace
        for BIN in ilpanda ilpanda-vaultd ilpanda-mcp; do
            install -m755 "${SOURCE_DIR}/target/release/${BIN}" "${APP_DIR}/Contents/MacOS/${BIN}"
        done
    fi
else
    echo "🦀 Compiling release binaries with Cargo..."
    cargo build --release --workspace
    for BIN in ilpanda ilpanda-vaultd ilpanda-mcp; do
        install -m755 "${SOURCE_DIR}/target/release/${BIN}" "${APP_DIR}/Contents/MacOS/${BIN}"
    done
fi

# 2. Copy Info.plist and Icon
cp "${SOURCE_DIR}/assets/macos/Info.plist" "${APP_DIR}/Contents/Info.plist"
cp "${SOURCE_DIR}/assets/icons/ilpanda.icns" "${APP_DIR}/Contents/Resources/ilpanda.icns"

# 3. Ad-hoc codesign bundle & create DMG if running on macOS
if [[ "$(uname -s)" == "Darwin" ]]; then
    echo "🔏 Performing ad-hoc code signature..."
    codesign --force --deep -s - "${APP_DIR}" || true

    if command -v hdiutil &> /dev/null; then
        echo "💿 Creating macOS DMG disk image..."
        DMG_TEMP="${DIST_DIR}/dmg_staging"
        mkdir -p "${DMG_TEMP}"
        cp -r "${APP_DIR}" "${DMG_TEMP}/"
        ln -s /Applications "${DMG_TEMP}/Applications"
        hdiutil create -volname "IlPanda ${VERSION}" -srcfolder "${DMG_TEMP}" -ov -format UDZO "${DIST_DIR}/IlPanda-${VERSION}.dmg"
        rm -rf "${DMG_TEMP}"
        echo "✅ Created disk image: ${DIST_DIR}/IlPanda-${VERSION}.dmg"
    fi
fi

# 4. Create distribution tarball
echo "📦 Packaging macOS distribution tarball..."
tar -czvf "${DIST_DIR}/ilpanda-macos-v${VERSION}.tar.gz" -C "${DIST_DIR}" "${APP_NAME}"

echo "========================================================="
echo "✅ macOS App Bundle & Archive created successfully in ${DIST_DIR}!"
echo "========================================================="
