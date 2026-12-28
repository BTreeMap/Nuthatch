#!/bin/sh
# Makes .build/debug/phone, with swift: build.sh oldest|newest. Which releases these are: scripts/app-tag.sh.
set -eu
cd "$(dirname "$0")"

fetch() { # folder, repository, tag or commit
    rm -rf "$1"
    git init -q "$1"
    git -C "$1" fetch -q --depth 1 "https://github.com/bitwarden/$2" "$3"
    git -C "$1" checkout -q FETCH_HEAD
}
tag=$(../../scripts/app-tag.sh "$1" ios "v*-bwpm")
echo "$tag"
fetch app ios "refs/tags/$tag"
fetch sdk sdk-swift "$(sed -n '/bitwarden\/sdk-swift$/{n;s/.*revision: \([0-9a-f]*\).*/\1/p;}' app/project-common.yml)"

python3 pick.py app sdk/Sources/BitwardenSdk build phone system
swift build
# app reads its name and version here
version=${tag#v}
sed "s/VERSION/${version%-bwpm}/" Info.plist > .build/debug/Info.plist
