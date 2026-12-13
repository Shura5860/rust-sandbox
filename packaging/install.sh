#!/usr/bin/env bash
set -euo pipefail

REPO="${RSB_REPO:-Shura5860/rust-sandbox}"
INSTALL_DIR="${RSB_INSTALL_DIR:-$HOME/.local/bin}"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64) ASSET_ARCH="x86_64" ;;
  *)
    echo "Prebuilt musl tarball currently ships x86_64; build from source with 'cargo install rsb-cli'." >&2
    exit 1
    ;;
esac

TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
if [[ -z "$TAG" ]]; then
  echo "Failed to determine latest release tag from GitHub" >&2
  exit 1
fi

ARCHIVE="rust-sandbox-${TAG}-${ASSET_ARCH}-unknown-linux-musl.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ARCHIVE} (${TAG})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

(cd "$TMP_DIR" && sha256sum -c SHA256SUMS.txt)
tar -C "$TMP_DIR" -xzf "${TMP_DIR}/${ARCHIVE}"

mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/rust-sandbox-${TAG}-${ASSET_ARCH}-unknown-linux-musl/rsb" "${INSTALL_DIR}/rsb"
echo "Installed rsb to ${INSTALL_DIR}/rsb"

if command -v rsb >/dev/null 2>&1 || [[ -x "${INSTALL_DIR}/rsb" ]]; then
  "${INSTALL_DIR}/rsb" doctor || true
fi
