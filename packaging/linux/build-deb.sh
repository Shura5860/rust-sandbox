#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.3.0}"
HOST_ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
ARCH="${2:-$HOST_ARCH}"
case "$ARCH" in
  amd64) RUST_TARGET="x86_64-unknown-linux-gnu" ;;
  arm64) RUST_TARGET="aarch64-unknown-linux-gnu" ;;
  *)
    echo "Unsupported Debian architecture '$ARCH' (expected amd64 or arm64)" >&2
    exit 2
    ;;
esac

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

if [[ "$ARCH" == "$HOST_ARCH" ]]; then
  cargo build --release --locked --manifest-path "$ROOT/Cargo.toml" -p rsb-cli -p rsb-ffi
  BIN_DIR="$ROOT/target/release"
else
  cargo build --release --locked --target "$RUST_TARGET" --manifest-path "$ROOT/Cargo.toml" -p rsb-cli -p rsb-ffi
  BIN_DIR="$ROOT/target/${RUST_TARGET}/release"
fi

PKG_DIR="$STAGE/rsb-sandbox_${VERSION}_${ARCH}"
mkdir -p "$PKG_DIR/DEBIAN" "$PKG_DIR/usr/bin" "$PKG_DIR/usr/lib" "$PKG_DIR/usr/include"
install -m 0755 "$BIN_DIR/rsb" "$PKG_DIR/usr/bin/rsb"
install -m 0755 "$BIN_DIR/librsb_ffi.so" "$PKG_DIR/usr/lib/librsb_ffi.so"
install -m 0644 "$ROOT/bindings/c/rsb.h" "$PKG_DIR/usr/include/rsb.h"

cat > "$PKG_DIR/DEBIAN/control" <<EOF
Package: rsb-sandbox
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Shura5860 <noreply@users.noreply.github.com>
Homepage: https://github.com/Shura5860/rust-sandbox
Description: Zero-C-dependency Linux process sandbox and L2/L3 egress filter
EOF

OUT_DEB="$ROOT/target/rsb-sandbox_${VERSION}_${ARCH}.deb"
dpkg-deb --build "$PKG_DIR" "$OUT_DEB"
echo "Built $OUT_DEB"
