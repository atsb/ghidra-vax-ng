#!/usr/bin/env bash
# Self-Contained Build, Test & Package Script for ghidra-vax-ng (Linux / BSD / macOS)
# Zero external dependencies beyond JDK + stock Ghidra (no operand_offset patch, no sleigh-lift, no Gradle required).
set -euo pipefail

ACTION="${1:-all}"
REPO="$(cd "$(dirname "$0")" && pwd)"

if [ "$ACTION" = "clean" ]; then
    rm -rf "$REPO/build" "$REPO/dist" "$REPO/lib" "$REPO/data/languages/vax.sla"
    echo "Cleaned build outputs."
    exit 0
fi

if [ -z "${GHIDRA_INSTALL_DIR:-}" ]; then
    echo "ERROR: Set GHIDRA_INSTALL_DIR to your stock Ghidra installation directory." >&2
    exit 1
fi

G="$GHIDRA_INSTALL_DIR"
PKGVER="${VAX_NG_VERSION:-$(cat "$REPO/VERSION" 2>/dev/null || echo 2.0.0)}"
PKGVER="${PKGVER#v}"
GVER="$(grep '^application.version=' "$G/Ghidra/application.properties" | cut -d= -f2 | tr -d '\r')"
JCOMP="$(grep '^application.java.compiler=' "$G/Ghidra/application.properties" | cut -d= -f2 | tr -d '\r')"
JCOMP="${JCOMP:-21}"
JARS="$(find "$G/Ghidra" -name '*.jar' | tr '\n' ':')"

echo "[ghidra-vax-ng v$PKGVER] Target Ghidra: $GVER (Java --release $JCOMP) @ $G"

echo "[1/4] Compiling SLEIGH (vax.slaspec -> vax.sla)..."
java -cp "$JARS" ghidra.pcodeCPort.slgh_compile.SleighCompile -u -y "$REPO/data/languages/vax.slaspec"

echo "[2/4] Compiling Java Loaders, Analyzers & Exporters (--release $JCOMP)..."
rm -rf "$REPO/build/classes"
mkdir -p "$REPO/build/classes" "$REPO/lib"
javac --release "$JCOMP" -encoding UTF-8 -d "$REPO/build/classes" -cp "$JARS" "$REPO"/src/main/java/ghidravax/*.java
jar cf "$REPO/lib/ghidra-vax-ng.jar" -C "$REPO/build/classes" .

echo "[3/4] Packaging installable Ghidra extension ZIP..."
STAGE="$REPO/build/stage/ghidra-vax-ng"
rm -rf "$STAGE"
mkdir -p "$STAGE/lib" "$STAGE/data/languages" "$STAGE/data/manuals" "$STAGE/ghidra_scripts" "$STAGE/tools" "$REPO/dist"
cp "$REPO/lib/ghidra-vax-ng.jar" "$STAGE/lib/"
cp "$REPO"/data/languages/* "$STAGE/data/languages/"
cp "$REPO"/data/manuals/* "$STAGE/data/manuals/"
cp "$REPO"/ghidra_scripts/* "$STAGE/ghidra_scripts/"
cp "$REPO"/tools/* "$STAGE/tools/"
cp "$REPO/Module.manifest" "$REPO/README.md" "$REPO/LICENSE" "$REPO/VERSION" "$STAGE/"
sed -e "s/@extname@/ghidra-vax-ng/g" -e "s/@extversion@/$GVER/g" -e "s/@pkgversion@/$PKGVER/g" \
    "$REPO/extension.properties" > "$STAGE/extension.properties"

ZIP="$REPO/dist/ghidra-vax-ng-v${PKGVER}-ghidra-${GVER}.zip"
rm -f "$ZIP"
(cd "$REPO/build/stage" && zip -qr "$ZIP" ghidra-vax-ng)
(cd "$REPO/dist" && sha256sum "$(basename "$ZIP")" > SHA256SUMS.txt)
echo "Packaged: $ZIP"

if [ "$ACTION" = "install" ]; then
    EXTDIR="$G/Ghidra/Extensions/ghidra-vax-ng"
    rm -rf "$EXTDIR"
    cp -r "$STAGE" "$EXTDIR"
    echo "Installed to: $EXTDIR"
fi

echo "[4/4] Running self-contained VAX unit tests..."
rm -rf "$REPO/build/test-classes"
mkdir -p "$REPO/build/test-classes"
javac --release "$JCOMP" -encoding UTF-8 -d "$REPO/build/test-classes" -cp "$REPO/lib/ghidra-vax-ng.jar:$JARS" "$REPO/tests/VaxSelfContainedTest.java"
java -cp "$REPO/build/test-classes:$REPO/lib/ghidra-vax-ng.jar:$JARS" VaxSelfContainedTest "$REPO/data/languages/VAX.ldefs"
