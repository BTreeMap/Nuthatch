#!/bin/sh
# Makes .build/debug/phone, with Swift and Rust: build.sh oldest|newest. Which releases these are: scripts/app-tag.sh.
#
# App gets its SDK as a library for iPhones. Library for this machine comes from same commit of SDK's source, into lib/,
# which takes minutes and stays good until app has another SDK.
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

commit=$(git -C sdk log -1 --format=%s | sed -n 's|^bitwarden/sdk-internal@\([0-9a-f]*\).*|\1|p')
if [ "$(cat lib/commit 2> /dev/null)" != "$commit" ]; then
    rm -rf lib
    mkdir -p lib/include
    fetch source sdk-internal "$commit"
    (
        cd source
        CARGO_PROFILE_DEV_DEBUG=0 cargo build -q -p bitwarden-uniffi -p uniffi-bindgen
        cp target/debug/libbitwarden_uniffi.so ../lib
        target/debug/uniffi-bindgen generate ../lib/libbitwarden_uniffi.so --language swift --no-format --out-dir ../lib/include
    )
    # it is the same if its Swift side is
    for swift in lib/include/*.swift; do
        cmp "$swift" "sdk/Sources/BitwardenSdk/${swift##*/}"
        rm "$swift"
    done
    # less modules that only Apple has
    for map in lib/include/*.modulemap; do
        sed '/ use "/d' "$map"
        echo
        rm "$map"
    done > lib/module.modulemap
    mv lib/module.modulemap lib/include
    rm -rf source
    echo "$commit" > lib/commit
fi

python3 pick.py app sdk/Sources/BitwardenSdk build phone system
swift build
# app reads its name and version here
version=${tag#v}
sed "s/VERSION/${version%-bwpm}/" Info.plist > .build/debug/Info.plist
