#!/bin/sh
# Regenerates public/ icons from icon/mark.svg. Needs rsvg-convert and ImageMagick.
set -eu
cd "$(dirname "$0")/.."
mark=$(cat icon/mark.svg)
out=public

svg() { # $1 corner radius, $2 background, $3 scale around the tile's centre. The bird reaches below the tile, so the tile cuts it.
    printf '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><clipPath id="tile"><rect width="32" height="32" rx="%s"/></clipPath><g clip-path="url(#tile)">%s<g transform="translate(16 16) scale(%s) translate(-16 -16)">%s</g></g></svg>\n' "$1" "$2" "$3" "$mark"
}
black='<path d="M0 0h32v32H0z"/>'

svg 7 "$black" 1 > "$out/favicon.svg"
svg 7 "$black" 1 | rsvg-convert -w 192 -h 192 -o "$out/icon-192.png"
svg 7 "$black" 1 | rsvg-convert -w 512 -h 512 -o "$out/icon-512.png"
svg 0 "$black" 0.78 | rsvg-convert -w 512 -h 512 -o "$out/icon-maskable-512.png"
svg 0 "$black" 0.9 | rsvg-convert -w 180 -h 180 -o "$out/apple-touch-icon.png"
svg 7 "$black" 1 | rsvg-convert -w 32 -h 32 -o "$out/favicon-32.png"
svg 7 "$black" 1 | rsvg-convert -w 16 -h 16 -o "$out/favicon-16.png"
convert "$out/favicon-16.png" "$out/favicon-32.png" "$out/favicon.ico"
rm "$out/favicon-16.png" "$out/favicon-32.png"
