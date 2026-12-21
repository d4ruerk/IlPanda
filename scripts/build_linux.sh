#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${SOURCE_DIR}/dist"
VERSION="1.2.0"
PKG_NAME="ilpanda-linux-x86_64-v${VERSION}"
TARGET_DIR="${DIST_DIR}/${PKG_NAME}"

echo "🐼 ========================================================="
echo "🐼 Building IlPanda Browser v${VERSION} for Linux (Standalone Native)"
echo "🐼 ========================================================="

cd "${SOURCE_DIR}"

# 1. Compile Release Binaries
echo "🦀 Compiling release binaries with Cargo..."
cargo build --release --workspace

# 2. Setup Staging Directory
rm -rf "${TARGET_DIR}"
mkdir -p "${TARGET_DIR}/bin"
mkdir -p "${TARGET_DIR}/share/applications"
mkdir -p "${TARGET_DIR}/share/icons/hicolor/512x512/apps"

# 3. Copy Binaries
install -m755 "${SOURCE_DIR}/target/release/ilpanda" "${TARGET_DIR}/bin/ilpanda"
install -m755 "${SOURCE_DIR}/target/release/ilpanda-vaultd" "${TARGET_DIR}/bin/ilpanda-vaultd"
install -m755 "${SOURCE_DIR}/target/release/ilpanda-mcp" "${TARGET_DIR}/bin/ilpanda-mcp"

# 4. Copy Desktop file and Icons
install -m644 "${SOURCE_DIR}/io.github.d4ruerk.IlPanda.desktop" "${TARGET_DIR}/share/applications/io.github.d4ruerk.IlPanda.desktop"
install -m644 "${SOURCE_DIR}/assets/icons/ilpanda-512x512.png" "${TARGET_DIR}/share/icons/hicolor/512x512/apps/io.github.d4ruerk.IlPanda.png"
install -m644 "${SOURCE_DIR}/README.md" "${TARGET_DIR}/README.md"
install -m644 "${SOURCE_DIR}/LICENSE" "${TARGET_DIR}/LICENSE"

# 5. Create 1-click Install & Uninstall Scripts for Native Linux
cat << 'EOF' > "${TARGET_DIR}/install.sh"
#!/usr/bin/env bash
set -e
PREFIX="${HOME}/.local"
echo "🐼 Installing IlPanda to ${PREFIX}..."
mkdir -p "${PREFIX}/bin" "${PREFIX}/share/applications" "${PREFIX}/share/icons/hicolor/512x512/apps"
cp bin/ilpanda "${PREFIX}/bin/"
cp bin/ilpanda-vaultd "${PREFIX}/bin/"
cp bin/ilpanda-mcp "${PREFIX}/bin/"
cp share/applications/io.github.d4ruerk.IlPanda.desktop "${PREFIX}/share/applications/"
cp share/icons/hicolor/512x512/apps/io.github.d4ruerk.IlPanda.png "${PREFIX}/share/icons/hicolor/512x512/apps/"
echo "✅ IlPanda installed! You can launch it by running 'ilpanda' or from your application menu."
EOF
chmod +x "${TARGET_DIR}/install.sh"

cat << 'EOF' > "${TARGET_DIR}/uninstall.sh"
#!/usr/bin/env bash
set -e
PREFIX="${HOME}/.local"
echo "🐼 Uninstalling IlPanda from ${PREFIX}..."
rm -f "${PREFIX}/bin/ilpanda" "${PREFIX}/bin/ilpanda-vaultd" "${PREFIX}/bin/ilpanda-mcp"
rm -f "${PREFIX}/share/applications/io.github.d4ruerk.IlPanda.desktop"
rm -f "${PREFIX}/share/icons/hicolor/512x512/apps/io.github.d4ruerk.IlPanda.png"
echo "✅ IlPanda has been removed."
EOF
chmod +x "${TARGET_DIR}/uninstall.sh"

# 6. Compress Tarball
echo "📦 Creating native Linux tarball: ${DIST_DIR}/${PKG_NAME}.tar.gz"
tar -czvf "${DIST_DIR}/${PKG_NAME}.tar.gz" -C "${DIST_DIR}" "${PKG_NAME}"

echo "========================================================="
echo "✅ Native Linux package created: ${DIST_DIR}/${PKG_NAME}.tar.gz"
echo "========================================================="
