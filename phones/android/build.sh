#!/bin/sh
# Makes build/install/phone/bin/phone, with Java. GITHUB_TOKEN = any token that reads packages: SDK is one.
# Other release of app = other commit here.
set -eu
cd "$(dirname "$0")"

git init -q app
git -C app fetch -q --depth 1 https://github.com/bitwarden/android ea356b94ff090bde8329fd0a73589deeff7b8d0e # v2026.12.0-bwpm
git -C app checkout -q FETCH_HEAD

app/gradlew -p . -q installDist
