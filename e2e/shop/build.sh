#!/bin/sh
# Makes shop.apk, with Java and Android's SDK in $ANDROID_HOME.
set -eu
cd "$(dirname "$0")"
android=$ANDROID_HOME/platforms/android-36/android.jar
PATH=$(printf '%s\n' "$ANDROID_HOME"/build-tools/* | sort -V | tail -1):$PATH
rm -rf build
mkdir build
aapt2 link -o build/shop.apk -I "$android" --manifest AndroidManifest.xml
javac --release 17 -cp "$android" -d build Shop.java
d8 --lib "$android" --min-api 34 --output build build/org/example/shop/*.class
zip -qj build/shop.apk build/classes.dex
keytool -genkeypair -keystore build/key -storepass android -alias shop -keyalg RSA -dname CN=Shop
zipalign 4 build/shop.apk shop.apk
apksigner sign --ks build/key --ks-pass pass:android shop.apk
