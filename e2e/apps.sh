#!/bin/sh
# Fetches Bitwarden's apps into e2e/apps: apps.sh oldest|newest extension|desktop...
# Which releases these are: scripts/app-tag.sh.
set -eu
which=$1
shift
cd "$(dirname "$0")"
mkdir -p apps

fetch() { # tag, file
    echo "$1"
    curl -fsSL --retry 3 -o apps/file "https://github.com/bitwarden/clients/releases/download/$1/$2"
}

for app; do
    rm -rf "apps/$app"*
    case $app in
    extension)
        tag=$(../scripts/app-tag.sh "$which" clients "browser-v*")
        fetch "$tag" "bit-dist-chrome-${tag#browser-v}.zip"
        unzip -q apps/file -d apps/extension
        ;;
    desktop)
        tag=$(../scripts/app-tag.sh "$which" clients "desktop-v*")
        file=Bitwarden-${tag#desktop-v}-amd64.deb
        # name without "bit-" until 2026.10
        fetch "$tag" "bit-$file" || fetch "$tag" "$file"
        dpkg-deb --extract apps/file apps/desktop
        ;;
    esac
done
rm -f apps/file
