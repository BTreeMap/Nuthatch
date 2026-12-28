#!/bin/sh
# Tag of a Bitwarden app's release on GitHub: app-tag.sh oldest|newest <repository> <tag, * for its version>
#
# Apps have a new monthly version every 3 to 5 weeks and update unasked. Newest = latest release, stores have it within
# days. Oldest = oldest we support: last release of monthly version before, which people have until then. Nothing is
# pinned: a pin goes on passing with apps that nobody has any more.
set -eu
tags=$(git ls-remote --refs --tags --sort=-v:refname "https://github.com/bitwarden/$2" "$3" |
    sed "s|.*/||" | grep -x "${3%\**}[0-9.]*${3#*\*}")
newest=$(echo "$tags" | head -1)
case $1 in
newest) echo "$newest" ;;
oldest) echo "$tags" | grep -v "^${newest%.*}\." | head -1 ;;
esac
