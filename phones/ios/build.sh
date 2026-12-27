#!/bin/sh
# Makes .build/debug/phone, with swift. Other release of app = other commit here.
set -eu
cd "$(dirname "$0")"

fetch() {
    git init -q "$1"
    git -C "$1" fetch -q --depth 1 "https://github.com/bitwarden/$2" "$3"
    git -C "$1" checkout -q FETCH_HEAD
}
fetch app ios 081eafd8886c4a8b252cf8d306ce7784e5ebd940 # v2026.12.0-bwpm
fetch sdk sdk-swift "$(sed -n '/bitwarden\/sdk-swift$/{n;s/.*revision: \([0-9a-f]*\).*/\1/p;}' app/project-common.yml)"

python3 pick.py app sdk/Sources/BitwardenSdk build phone system
swift build
# iOS knows name and version of app from here
cp Info.plist .build/debug
