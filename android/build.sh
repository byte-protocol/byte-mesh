#!/bin/sh
# Builds the test APK without Gradle (like byte-fieldtest): aapt2 + javac + d8 + zipalign + apksigner, debug key, test only.
set -e
cd "$(dirname "$0")"
W=${ANDROID_TOOLS:?set ANDROID_TOOLS to the folder that contains jdk-17 and sdk}
BT=$W/sdk/build-tools/35.0.0
JAR=$W/sdk/platforms/android-34/android.jar
JDK=$W/jdk-17.0.20.1+1/bin
export JAVA_HOME=$W/jdk-17.0.20.1+1 PATH="$JDK:$PATH"
rm -rf build && mkdir -p build/classes build/dex
$BT/aapt2.exe compile --dir res -o build/res.zip
$BT/aapt2.exe link -I $JAR --manifest AndroidManifest.xml -o build/raw.apk build/res.zip --java build/gen
$JDK/javac.exe -encoding UTF-8 -source 8 -target 8 -bootclasspath $JAR -d build/classes $(find src build/gen -name '*.java') 2>&1 | grep -v "warning: \[options\]" || true
$BT/d8.bat --lib $JAR --min-api 31 --output build/dex $(find build/classes -name '*.class')
cp build/raw.apk build/unsigned.apk
(cd build/dex && "$JDK/jar.exe" uf ../unsigned.apk classes.dex)
$BT/zipalign.exe -f 4 build/unsigned.apk build/aligned.apk
[ -f test.keystore ] || $JDK/keytool.exe -genkeypair -keystore test.keystore -storepass bytetest -keypass bytetest -alias test -keyalg RSA -keysize 2048 -validity 3650 -dname "CN=BYTE Mesh (test only)"
$BT/apksigner.bat sign --ks test.keystore --ks-pass pass:bytetest --out build/byte-mesh-test.apk build/aligned.apk
ls -la build/byte-mesh-test.apk
