#!/bin/sh
# Regenerate native icons from the same SVG used by the website and desktop UI.
# Requires ImageMagick 7 with librsvg. Tauri reads 8-bit RGBA PNG files.
set -eu
cd "$(dirname "$0")/.."
icons=apps/desktop/src-tauri/icons
for size in 32 128 512; do
  file="${size}x${size}.png"
  if [ "$size" = 512 ]; then file=icon.png; fi
  magick -background none -size 1536x1536 RSVG:docs/assets/fox.svg \
    -resize "${size}x${size}" -strip "PNG32:$icons/$file"
done
cp "$icons/icon.png" packaging/linux/sufox.png
