#!/bin/sh
# Builds the desktop app (dist/sufox-desktop).
# The frontend is built on the host with Bun; the Rust part is compiled in a container that has the
# WebKitGTK development packages, so the host only needs the WebKitGTK runtime.
#   tools/build-desktop.sh            frontend + Rust
#   tools/build-desktop.sh rust       Rust only (frontend already built)
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
image=localhost/sufox-desktop-builder:latest
cache=${SUFOX_BUILD_CACHE:-$HOME/.cache/sufox-build}
mkdir -p "$cache/cargo-home" "$root/dist"
if [ "${1:-all}" != rust ]; then
  (cd "$root/apps/desktop" && bun run build)
fi
podman image exists "$image" || podman build -t "$image" -f "$root/tools/desktop-builder/Containerfile" "$root/tools/desktop-builder"
podman run --rm --userns=keep-id \
  -v "$root/apps/desktop:/src:Z" -v "$cache/cargo-home:/cargo:Z" \
  -e CARGO_HOME=/cargo -e HOME=/tmp -w /src/src-tauri \
  "$image" cargo build --release --features custom-protocol
# Replace in one step: a running copy keeps its old file.
cp "$root/apps/desktop/src-tauri/target/release/sufox-desktop" "$root/dist/.sufox-desktop.new"
mv -f "$root/dist/.sufox-desktop.new" "$root/dist/sufox-desktop"
echo "built $root/dist/sufox-desktop"
