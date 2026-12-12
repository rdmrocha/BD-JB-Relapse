#!/usr/bin/env bash
# Build Relapse.jar and a bootable BD-JB5 disc image with it bundled as
# /disc/payload.jar. Linux only (makefs_termux needs libbsd + gcc <= 11).
#
# On macOS run it through OrbStack instead:  scripts/build-iso-orb.sh
#
# Environment (all optional):
#   JAVA8_HOME   JDK 8 root            (default: autodetect)
#   DEPS_DIR     where bdj-sdk/BD-JB5 live (default: <repo>/.deps)
#   OUT_DIR      output directory      (default: <repo>/build)
#   VERSION      ISO name suffix       (default: git describe)
#   AUTOLOAD_ELF path to an ELF to bundle as the autoload payload (see README)
#   DISC_NAME    disc title shown in the Disc Player (bdmt_eng.xml di:name)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPS_DIR="${DEPS_DIR:-$ROOT/.deps}"
OUT_DIR="${OUT_DIR:-$ROOT/build}"
VERSION="${VERSION:-$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)}"
BDJB5_REF="${BDJB5_REF:-2.0}"

if [ -z "${JAVA8_HOME:-}" ]; then
    for c in /usr/lib/jvm/java-8-openjdk-* /usr/lib/jvm/temurin-8-* "${JAVA_HOME:-}"; do
        [ -x "$c/bin/javac" ] && JAVA8_HOME="$c" && break
    done
fi
[ -x "${JAVA8_HOME:-}/bin/javac" ] || { echo "JDK 8 not found; set JAVA8_HOME" >&2; exit 1; }
export JAVA8_HOME
JAVAC="$JAVA8_HOME/bin/javac"
JAR="$JAVA8_HOME/bin/jar"

SDK="$DEPS_DIR/bdj-sdk"
BJ="$DEPS_DIR/BD-JB5"
mkdir -p "$DEPS_DIR" "$OUT_DIR"

# --- dependencies -----------------------------------------------------------
[ -d "$SDK/.git" ] || git clone --recursive https://github.com/john-tornblom/bdj-sdk "$SDK"
[ -d "$BJ/.git" ]  || git clone -b "$BDJB5_REF" https://github.com/Gezine/BD-JB5 "$BJ"

if [ ! -x "$SDK/host/bin/makefs" ]; then
    ln -sfn "$JAVA8_HOME" "$SDK/host/jdk8"
    make -C "$SDK/host/src/makefs_termux"
    make -C "$SDK/host/src/makefs_termux" install DESTDIR="$SDK/host"
fi
ES="$SDK/target/lib/enhanced-stubs.zip"
SONY="$SDK/target/lib/sony-stubs.jar"
[ -f "$SONY" ] || make -C "$SDK/target" JAVA8_HOME="$JAVA8_HOME"

# --- Relapse.jar ------------------------------------------------------------
make -C "$ROOT" clean >/dev/null
make -C "$ROOT" BDJSDK_HOME="$SDK" JAVA8_HOME="$JAVA8_HOME" ${AUTOLOAD_ELF:+AUTOLOAD_ELF="$AUTOLOAD_ELF"}
cp "$ROOT/Relapse.jar" "$OUT_DIR/Relapse.jar"

# --- BD-JB5 loader (patched copy; the checkout stays pristine) --------------
WORK="$OUT_DIR/work"
rm -rf "$WORK"; mkdir -p "$WORK"
cp -r "$BJ/src" "$BJ/BDMV" "$BJ/00001" "$WORK/"
sed -i.bak 's/UseInternalJar = false/UseInternalJar = true/' "$WORK/src/org/bdj/InitXlet.java"
grep -q 'UseInternalJar = true' "$WORK/src/org/bdj/InitXlet.java"
rm -f "$WORK/src/org/bdj/InitXlet.java.bak"

(
    cd "$WORK"
    SRC=$(find src/jdk/internal/misc src/org/bdj src/org/bdj/api src/org/bdj/sandbox -maxdepth 1 -name '*.java')
    # -XDignore.symbol.file lets the loader import sun.launcher / jdk.internal
    "$JAVAC" -XDignore.symbol.file=true -Xlint:-options \
        -source 1.4 -target 1.4 -cp "$ES:$SONY" $SRC
)

# --- disc -------------------------------------------------------------------
D="$WORK/disc"; mkdir -p "$D/BDMV/JAR"
cp -r "$SDK/resources/AVCHD/." "$D/"
cp -r "$WORK/BDMV/META" "$WORK/BDMV/BDJO" "$D/BDMV/"

# Optional disc title shown by the Disc Player (<di:name> in bdmt_eng.xml).
if [ -n "${DISC_NAME:-}" ]; then
    META="$D/BDMV/META/DL/bdmt_eng.xml"
    name="$DISC_NAME"
    name="${name//&/&amp;}"; name="${name//</&lt;}"; name="${name//>/&gt;}"
    rep=$(printf '%s' "$name" | sed -e 's/[\\|&]/\\&/g')
    sed -i.bak "s|<di:name>[^<]*</di:name>|<di:name>$rep</di:name>|" "$META"
    rm -f "$META.bak"
    grep -F "<di:name>$name</di:name>" "$META" >/dev/null
    echo "disc name: $DISC_NAME"
fi
"$JAR" cf "$D/BDMV/JAR/00000.jar" -C "$WORK/src" .
# bdsigner leaves its META-INF scratch in the cwd; keep that inside $WORK
( cd "$WORK" && "$SDK/host/bin/bdsigner" -keystore "$SDK/resources/sig.ks" "$D/BDMV/JAR/00000.jar" )
"$JAR" cfM "$D/BDMV/JAR/00001.jar" -C "$WORK/00001" .
cp "$ROOT/Relapse.jar" "$D/payload.jar"

ISO="$OUT_DIR/BD-JB-Relapse-$VERSION.iso"
rm -f "$ISO"
"$SDK/host/bin/makefs" -m 16m -t udf -o T=bdre,v=2.50,L=BD-JB-Relapse "$ISO" "$D"

# --- sanity -----------------------------------------------------------------
# (grep without -q: under pipefail an early-exiting grep SIGPIPEs the producer)
"$JAR" tf "$OUT_DIR/Relapse.jar" | grep 'org/bdj/external/Relapse.class' >/dev/null
"$JAR" tf "$OUT_DIR/Relapse.jar" | grep 'org/bdj/external/Autoloader.class' >/dev/null
unzip -l "$D/BDMV/JAR/00000.jar" | grep 'SIG-BD00' >/dev/null
if [ -n "${AUTOLOAD_ELF:-}" ]; then
    "$JAR" tf "$OUT_DIR/Relapse.jar" | grep -x 'autoload.elf' >/dev/null
    echo "autoload ELF bundled: $AUTOLOAD_ELF"
fi
ls -la "$OUT_DIR/Relapse.jar" "$ISO"
echo "ISO: $ISO"
