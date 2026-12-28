#!/bin/sh
# Makes build/install/phone/bin/phone, with Java: build.sh oldest|newest. Which releases these are: scripts/app-tag.sh.
# GITHUB_TOKEN = any token that reads packages: SDK is one.
set -eu
cd "$(dirname "$0")"

tag=$(../../scripts/app-tag.sh "$1" android "v*-bwpm")
echo "$tag"
rm -rf app
git init -q app
git -C app fetch -q --depth 1 https://github.com/bitwarden/android "refs/tags/$tag"
git -C app checkout -q FETCH_HEAD

# download that fails says why only in stack trace
app/gradlew -p . -q --stacktrace installDist
