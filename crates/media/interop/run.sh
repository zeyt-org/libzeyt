#!/bin/sh
# Google Tink's own Java library against zeyt-media, both ways:
#   - Tink opens files this code encrypted, of sizes around every segment boundary;
#   - with --vectors, Tink writes tests/tink/*.bin again (the other direction, run by `cargo test`).
# Needs a JDK (JAVA_HOME) and Tink's jar: TINK_JAR, or the one Gradle keeps for the Android app.
set -eu
cd "$(dirname "$0")/.."
: "${JAVA_HOME:?set JAVA_HOME to a JDK 17+}"
TINK_JAR=${TINK_JAR:-$(ls "$HOME"/.gradle/caches/modules-2/files-2.1/com.google.crypto.tink/tink/1.7.0/*/tink-1.7.0.jar 2>/dev/null | head -1)}
[ -f "$TINK_JAR" ] || { echo "no Tink jar: set TINK_JAR" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"$JAVA_HOME/bin/javac" -d "$work/classes" -cp "$TINK_JAR" interop/TinkMedia.java
tink() { "$JAVA_HOME/bin/java" -cp "$work/classes:$TINK_JAR" TinkMedia "$@"; }

if [ "${1:-}" = "--vectors" ]; then
  tink vectors tests/tink
  echo "tests/tink written by Tink"
  exit 0
fi

cargo build -q --example seal
seal=../../target/debug/examples/seal
for size in 0 1 540 541 542 65479 65480 65481 130999 131000 131001 1000000 3145745; do
  : > "$work/plain"
  [ "$size" -eq 0 ] || head -c "$size" /dev/urandom > "$work/plain"
  key=$("$seal" "$work/plain" "$work/sealed")
  tink decrypt "$key" "$work/sealed" "$work/opened"
  # Tink gives the padded content: the file, then zeros.
  python3 -c 'import sys; o, p = (open(f, "rb").read() for f in sys.argv[1:]); sys.exit(not (o[:len(p)] == p and not o[len(p):].strip(b"\0")))' \
    "$work/opened" "$work/plain" || { echo "size $size: Tink gave other content" >&2; exit 1; }
  echo "size $size: Tink opened it ($(wc -c < "$work/sealed" | tr -d ' ') bytes)"
done
