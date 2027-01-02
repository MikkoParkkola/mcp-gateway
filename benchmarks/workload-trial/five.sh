#!/usr/bin/env bash
# Throwaway branch only. Publishes nothing and measures no speed of calls.
#   five.sh <target> <out>    a profiled release program for one target
# Questions: can this runner build, train and check it, and how long does it take?
# The times count from the first build to the last check.
set -euo pipefail

TARGET="${1:?target}"; OUT="${2:?output dir}"
HERE="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE/../.."
mkdir "$OUT" "$OUT/raw"

# The pinned compiler with its own profile tool, for this shell alone.
export RUSTUP_TOOLCHAIN=1.99.1
rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --component llvm-tools --target "$TARGET"
command -v cargo-auditable > /dev/null || cargo install --locked cargo-auditable@0.7.6

native() { if command -v cygpath > /dev/null; then cygpath -m "$1"; else printf '%s\n' "$1"; fi; }
OUT="$(native "$OUT")"
EXE=""; case "$TARGET" in *windows*) EXE=.exe ;; esac
HOST="$(rustc -vV | sed -n 's/^host: //p')"
PROFDATA="$(native "$(rustc --print sysroot)")/lib/rustlib/$HOST/bin/llvm-profdata$EXE"
PROGRAM="target/$TARGET/release/mcp-gateway$EXE"

# Everything the last step needs is there before the first build.
"$PROFDATA" --version
python3 --version
command -v cargo-auditable
echo "MACHINE host $HOST, target $TARGET"

phase() { echo "TIME $1: $((SECONDS - AT)) s, $SECONDS s in all"; AT=$SECONDS; }
AT=$SECONDS
RUSTFLAGS="-Cprofile-generate=$OUT/raw" CARGO_TARGET_DIR=target-gen \
  cargo build --release --locked --target "$TARGET"
phase "instrumented build"

# The first start alone: under Rosetta it may take longer than the training waits.
LLVM_PROFILE_FILE="$OUT/first.profraw" "target-gen/$TARGET/release/mcp-gateway$EXE" --version
phase "first start"
python3 "$HERE/train.py" "target-gen/$TARGET/release/mcp-gateway$EXE" "$OUT/train" || {
  for log in "$OUT"/train/*/log; do echo "GATEWAY LOG $log"; tail -n 40 "$log"; done
  exit 1
}
ls "$OUT/raw" | sed 's/^/PROFILE file /'
phase "training"

"$PROFDATA" merge -o "$OUT/one.profdata" "$OUT/raw" 2> "$OUT/merge.log"
test ! -s "$OUT/merge.log" || { cat "$OUT/merge.log"; echo "void: merge complained"; exit 1; }
"$PROFDATA" show --value-cutoff=1 "$OUT/one.profdata" > "$OUT/show.log"
tail -12 "$OUT/show.log"
phase "merge"

RUSTFLAGS="-Cprofile-use=$OUT/one.profdata" \
  cargo auditable build -vv --release --locked --target "$TARGET" > "$OUT/build.log" 2>&1 \
  || { tail -40 "$OUT/build.log"; exit 1; }
phase "final build"

echo "WARNINGS in the final build: $(grep -c '^warning' "$OUT/build.log" || true)"
grep -iE 'hash mismatch|control flow change|profile data may be out of date' "$OUT/build.log" \
  && { echo "void: the profile does not fit"; exit 1; }
python3 - "$PROGRAM" "target-gen/$TARGET/release/mcp-gateway$EXE" <<'EOF'
import hashlib, pathlib, sys
final, recorder = (pathlib.Path(p).read_bytes() for p in sys.argv[1:])
assert b"LLVM Profile" in recorder, "the check for the recorder sees nothing in the recording program"
assert b"LLVM Profile" not in final, "the recorder is still in the final program"
assert b".dep-v0" in final, "no crate list in the final program"
print("PROGRAM", len(final), "bytes, sha256", hashlib.sha256(final).hexdigest())
EOF
"./$PROGRAM" --version
python3 "$HERE/train.py" "$PROGRAM" "$OUT/check"
phase "checks"
echo "DONE $TARGET"
