#!/bin/sh
# Fetches Bitwarden's apps into e2e/apps: apps.sh oldest|newest extension|desktop|android...
# Which releases these are: scripts/app-tag.sh.
set -eu
which=$1
shift
cd "$(dirname "$0")"
mkdir -p apps

fetch() { # repository, tag, file
    echo "$2"
    curl -fsSL --retry 3 -o apps/file "https://github.com/bitwarden/$1/releases/download/$2/$3"
}

for app; do
    rm -rf "apps/$app"*
    case $app in
    extension)
        tag=$(../scripts/app-tag.sh "$which" clients "browser-v*")
        fetch clients "$tag" "bit-dist-chrome-${tag#browser-v}.zip"
        unzip -q apps/file -d apps/extension
        ;;
    desktop)
        tag=$(../scripts/app-tag.sh "$which" clients "desktop-v*")
        file=Bitwarden-${tag#desktop-v}-amd64.deb
        # name without "bit-" until 2026.10
        fetch clients "$tag" "bit-$file" || fetch clients "$tag" "$file"
        dpkg-deb --extract apps/file apps/desktop
        ;;
    android)
        fetch android "$(../scripts/app-tag.sh "$which" android "v*-bwpm")" com.x8bit.bitwarden.apk
        mv apps/file apps/android.apk
        shop/build.sh
        ;;
    esac
done
rm -f apps/file
