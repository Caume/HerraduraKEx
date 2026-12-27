#!/usr/bin/env bash
# HerraduraKEx — Java build script (TODO #192, #472)
# Compiles the herradurakex package (src/java/herradurakex/) into bin/java/,
# the class directory every Java entry point runs from:
#
#   java -cp bin/java herradurakex.SelfTest
#   bin/herradura_java --help            # the CLI; the launcher builds first if stale
#
# Dependencies:
#   javac  — sudo apt-get install -y default-jdk-headless
#
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # the repo root: scripts/ is one level down

OUT="bin/java"
mkdir -p "${OUT}"   # every build output goes under bin/ and nowhere else (TODO #472)
"${JAVAC:-javac}" -d "${OUT}" src/java/herradurakex/*.java   # TODO #482: JAVAC overridable
echo "Compiled src/java/herradurakex/*.java -> ${OUT}/herradurakex/*.class"
