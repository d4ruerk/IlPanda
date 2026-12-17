#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${SOURCE_DIR}/.." && pwd)"

echo "🐼 ========================================================="
echo "🐼 Building IlPanda Flatpak Package & Installable Bundle"
echo "🐼 ========================================================="

cd "${SOURCE_DIR}"

# 1. Ensure icons are generated
if [[ ! -f "${SOURCE_DIR}/assets/icons/ilpanda-512x512.png" ]]; then
    "${SOURCE_DIR}/scripts/generate_icons.sh"
fi

# 2. Build Rust Release Binaries
echo "🦀 Compiling IlPanda optimized release binaries..."
VERSION="$(grep -m1 '^version' "${SOURCE_DIR}/Cargo.toml" | cut -d'"' -f2)"
cargo build --release --locked --workspace

# 3. Prepare Flatpak staging directories (strictly inside source/target)
STAGING_DIR="${SOURCE_DIR}/target/flatpak-staging"
BUILD_DIR="${STAGING_DIR}/build"
REPO_DIR="${STAGING_DIR}/repo"
BUNDLE_FILE="${ROOT_DIR}/IlPanda-${VERSION}.flatpak"

rm -rf "${STAGING_DIR}"
mkdir -p "${BUILD_DIR}/files/bin"
mkdir -p "${BUILD_DIR}/files/share/applications"
mkdir -p "${BUILD_DIR}/files/share/metainfo"
mkdir -p "${BUILD_DIR}/files/share/icons/hicolor"

# 4. Copy Binaries
echo "📦 Installing binaries into Flatpak tree..."
install -m755 "${SOURCE_DIR}/target/release/ilpanda" "${BUILD_DIR}/files/bin/ilpanda"
install -m755 "${SOURCE_DIR}/target/release/ilpanda-vaultd" "${BUILD_DIR}/files/bin/ilpanda-vaultd"
install -m755 "${SOURCE_DIR}/target/release/ilpanda-mcp" "${BUILD_DIR}/files/bin/ilpanda-mcp"

# 5. Copy Desktop File, MetaInfo and Legal Docs
install -m644 "${SOURCE_DIR}/io.github.d4ruerk.IlPanda.desktop" "${BUILD_DIR}/files/share/applications/io.github.d4ruerk.IlPanda.desktop"
install -m644 "${SOURCE_DIR}/io.github.d4ruerk.IlPanda.metainfo.xml" "${BUILD_DIR}/files/share/metainfo/io.github.d4ruerk.IlPanda.metainfo.xml"
mkdir -p "${BUILD_DIR}/files/share/doc/io.github.d4ruerk.IlPanda"
install -m644 "${SOURCE_DIR}/LICENSE" "${BUILD_DIR}/files/share/doc/io.github.d4ruerk.IlPanda/LICENSE"
install -m644 "${SOURCE_DIR}/README.md" "${BUILD_DIR}/files/share/doc/io.github.d4ruerk.IlPanda/README.md"

# 6. Copy Icons
SIZES=(16 32 48 64 128 256 512)
for SIZE in "${SIZES[@]}"; do
    TARGET_DIR="${BUILD_DIR}/files/share/icons/hicolor/${SIZE}x${SIZE}/apps"
    mkdir -p "${TARGET_DIR}"
    install -m644 "${SOURCE_DIR}/assets/icons/ilpanda-${SIZE}x${SIZE}.png" "${TARGET_DIR}/io.github.d4ruerk.IlPanda.png"
done

# 7. Write Initial Metadata
cat << 'EOF' > "${BUILD_DIR}/metadata"
[Application]
name=io.github.d4ruerk.IlPanda
runtime=org.gnome.Platform/x86_64/50
sdk=org.gnome.Sdk/x86_64/50
command=ilpanda

[Context]
shared=ipc;network;
sockets=fallback-x11;wayland;pulseaudio;
devices=dri;
filesystems=xdg-download;~/.local/share/ilpanda:create;xdg-data/ilpanda:create;xdg-config/ilpanda:create;
EOF

# 8. Finalize Flatpak build directory
echo "🔒 Finalizing Flatpak build permissions with sandboxing & portals..."
flatpak build-finish "${BUILD_DIR}" \
    --command=ilpanda \
    --share=ipc \
    --share=network \
    --socket=fallback-x11 \
    --socket=wayland \
    --socket=pulseaudio \
    --own-name=org.mpris.MediaPlayer2.ilpanda \
    --device=dri \
    --filesystem=xdg-download \
    --filesystem="~/.local/share/ilpanda:create" \
    --filesystem="xdg-data/ilpanda:create" \
    --filesystem="xdg-config/ilpanda:create" \
    --talk-name=org.freedesktop.portal.DynamicLauncher \
    --talk-name=org.freedesktop.portal.Desktop \
    --talk-name=org.freedesktop.portal.Flatpak \
    --talk-name=org.freedesktop.Flatpak \
    --allow=devel

# 9. Initialize OSTree repository and export commit
echo "🏛️ Exporting to OSTree repository..."
rm -rf "${REPO_DIR}"
ostree init --mode=archive-z2 --repo="${REPO_DIR}"
flatpak build-export --disable-sandbox "${REPO_DIR}" "${BUILD_DIR}" master

# 10. Generate installable .flatpak bundle
echo "📦 Generating standalone .flatpak bundle..."
flatpak build-bundle --runtime-repo=https://flathub.org/repo/flathub.flatpakrepo "${REPO_DIR}" "${BUNDLE_FILE}" io.github.d4ruerk.IlPanda master

# 11. Cleanup temporary build artifacts
rm -rf "${STAGING_DIR}"

echo "========================================================="
echo "✅ FLATPAK BUNDLE CREATED SUCCESSFULLY!"
echo "File: ${BUNDLE_FILE}"
ls -lh "${BUNDLE_FILE}"
echo "========================================================="
