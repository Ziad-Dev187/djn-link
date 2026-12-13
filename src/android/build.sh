#!/usr/bin/env bash
# Djn Link Android manual build (no Gradle):
# aapt2 -> javac -> R8 (obfuscate/shrink; fail-closed) -> zipalign -> apksigner.
# Signing key lives ONLY in ~/workspace/djn-link-signing (700/600), never in src/.
set -euo pipefail
cd "$(dirname "$0")"
TC="${DJN_ANDROID_TOOLCHAIN:-$HOME/workspace/android-toolchain}"
export JAVA_HOME="${JAVA_HOME:-$TC/jdk17}"
export PATH="$JAVA_HOME/bin:$PATH"
BT="${ANDROID_BUILD_TOOLS:-$TC/sdk/build-tools/34.0.0}"
ANDROID_JAR="${ANDROID_JAR:-$TC/sdk/platforms/android-34/android.jar}"
SIGN_DIR="${DJN_SIGNING_DIR:-$HOME/workspace/djn-link-signing}"
OUT_DIR="${DJN_OUT_DIR:-$(cd ../.. && pwd)/publish/android}"
mkdir -p "$OUT_DIR"

# --- signing key (generate once, never printed) -----------------------------
mkdir -p "$SIGN_DIR"
chmod 700 "$SIGN_DIR"
if [ ! -f "$SIGN_DIR/signing.env" ]; then
  # PKCS12 keystores effectively require key password == store password.
  KS_PASS="$(head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  KEY_PASS="$KS_PASS"
  umask 077
  cat > "$SIGN_DIR/signing.env" <<EOF
KEYSTORE_PASSWORD=$KS_PASS
KEY_PASSWORD=$KEY_PASS
KEY_ALIAS=djnlink
EOF
  chmod 600 "$SIGN_DIR/signing.env"
fi
# Parse signing.env as data, never execute it: a tampered file in the
# signing dir must not run code in the build shell.
KEYSTORE_PASSWORD=""; KEY_PASSWORD=""; KEY_ALIAS=""
while IFS='=' read -r k v || [ -n "$k" ]; do
  case "$k" in
    KEYSTORE_PASSWORD) KEYSTORE_PASSWORD="$v" ;;
    KEY_PASSWORD) KEY_PASSWORD="$v" ;;
    KEY_ALIAS) KEY_ALIAS="$v" ;;
  esac
done < "$SIGN_DIR/signing.env"
if [ -z "$KEYSTORE_PASSWORD" ] || [ -z "$KEY_PASSWORD" ] || [ -z "$KEY_ALIAS" ]; then
  echo "signing.env is incomplete" >&2; exit 1
fi
export KEYSTORE_PASSWORD KEY_PASSWORD
if [ ! -f "$SIGN_DIR/djn-link-release.keystore" ]; then
  "$JAVA_HOME/bin/keytool" -genkeypair -v \
    -keystore "$SIGN_DIR/djn-link-release.keystore" \
    -storepass:env KEYSTORE_PASSWORD -keypass:env KEY_PASSWORD \
    -alias "$KEY_ALIAS" -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Djn Link, O=Ziad, C=EG" >/dev/null 2>&1
  chmod 600 "$SIGN_DIR/djn-link-release.keystore"
  echo "generated new release keystore in $SIGN_DIR (passwords stored there only)"
fi
chmod 600 "$SIGN_DIR/signing.env" "$SIGN_DIR/djn-link-release.keystore"

# --- resources + manifest -----------------------------------------------------
rm -rf build && mkdir -p build/compiled build/classes build/dex build/gen
"$BT/aapt2" compile --dir res -o build/compiled/app.zip
"$BT/aapt2" link -o build/unsigned.apk \
  -I "$ANDROID_JAR" \
  --manifest AndroidManifest.xml \
  --java build/gen \
  -c ar,en \
  build/compiled/app.zip

# --- vendored dependency: exact list + pinned hash ---------------------------
# A jar dropped into libs/ must never silently enter the APK.
ZXING_JAR="libs/core-3.5.3.jar"
ZXING_SHA256="8d8064c1636fdaef7189dd9055c7d59950a8940a12f2293956446ec3c109fd82"
EXTRA_JARS=$(find libs -maxdepth 1 -name '*.jar' ! -name 'core-3.5.3.jar' -print)
if [ -n "$EXTRA_JARS" ]; then
  echo "unexpected jar(s) in libs/: $EXTRA_JARS" >&2; exit 1
fi
echo "$ZXING_SHA256  $ZXING_JAR" | sha256sum -c - >/dev/null || {
  echo "ZXing jar hash mismatch — refusing to build" >&2; exit 1; }

# --- compile Java ---------------------------------------------------------------
find java build/gen -name '*.java' > build/sources.txt
# --release 8 + android.jar on classpath: -bootclasspath with JDK17 breaks
# lambda metafactory resolution against android.jar's java.* stubs.
LIB_JARS="$ZXING_JAR"
"$JAVA_HOME/bin/javac" -encoding UTF-8 --release 8 \
  -cp "$ANDROID_JAR${LIB_JARS:+:$LIB_JARS}" \
  -d build/classes @build/sources.txt
(cd build/classes && zip -qr ../classes.jar .)

# --- dex: R8 obfuscation, fail-closed (d8 only behind explicit flag) -------------
DEX_MODE="r8"
if ! "$JAVA_HOME/bin/java" -cp "$TC/r8-8.5.35.jar" com.android.tools.r8.R8 \
      --release --min-api 26 \
      --lib "$ANDROID_JAR" \
      --pg-conf proguard-rules.pro \
      --output build/dex \
      build/classes.jar "$ZXING_JAR" 2>build/r8.log; then
  if [ "${DJN_ALLOW_D8:-0}" != "1" ]; then
    echo "R8 failed — refusing silent d8 downgrade (see build/r8.log). Set DJN_ALLOW_D8=1 only for a debug build." >&2
    tail -20 build/r8.log || true
    exit 1
  fi
  echo "R8 failed, DJN_ALLOW_D8=1: falling back to d8 (see build/r8.log)"
  tail -20 build/r8.log || true
  DEX_MODE="d8-fallback"
  rm -rf build/dex && mkdir -p build/dex
  "$BT/d8" --release --min-api 26 --lib "$ANDROID_JAR" \
    --output build/dex build/classes.jar "$ZXING_JAR"
fi
echo "dex mode: $DEX_MODE"
(cd build/dex && zip -q ../unsigned.apk classes*.dex)

# --- align + sign -----------------------------------------------------------------
"$BT/zipalign" -f -p 4 build/unsigned.apk build/aligned.apk
"$BT/apksigner" sign \
  --ks "$SIGN_DIR/djn-link-release.keystore" \
  --ks-pass env:KEYSTORE_PASSWORD \
  --key-pass env:KEY_PASSWORD \
  --ks-key-alias "$KEY_ALIAS" \
  --out "$OUT_DIR/djn-link.apk" build/aligned.apk

echo "--- verify ---"
"$BT/apksigner" verify --verbose --print-certs "$OUT_DIR/djn-link.apk"
"$BT/aapt2" dump badging "$OUT_DIR/djn-link.apk" | awk "NR<=6"
ls -lh "$OUT_DIR/djn-link.apk"
sha256sum "$OUT_DIR/djn-link.apk"
