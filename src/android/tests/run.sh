#!/bin/sh
# JVM regression tests for audit fixes (no device needed).
set -e
cd "$(dirname "$0")/.."
TC="${DJN_ANDROID_TOOLCHAIN:-$HOME/workspace/android-toolchain}"
ANDROID_JAR="${ANDROID_JAR:-$TC/sdk/platforms/android-34/android.jar}"
export JAVA_HOME="${JAVA_HOME:-$TC/jdk17}"
export PATH="$JAVA_HOME/bin:$PATH"
OUT="$(mktemp -d)"
javac -encoding UTF-8 --release 8 -cp "$ANDROID_JAR:libs/core-3.5.3.jar" -d "$OUT" \
  java/com/ziad/djnlink/Crypto.java java/com/ziad/djnlink/Protocol.java java/com/ziad/djnlink/Store.java java/com/ziad/djnlink/Ui.java java/com/ziad/djnlink/UpdateManager.java java/com/ziad/djnlink/UpdateProvider.java tests/com/ziad/djnlink/AuditRegressionTest.java
java -cp "$OUT:$ANDROID_JAR:libs/core-3.5.3.jar" com.ziad.djnlink.AuditRegressionTest
