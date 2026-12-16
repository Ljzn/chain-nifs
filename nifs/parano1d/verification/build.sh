#!/bin/sh
set -eu
cd "$(dirname "$0")/../peer"
export CARGO_TARGET_DIR="$PWD/target"
cargo +1.96.0 build --release --locked --manifest-path ../verification/Cargo.toml -j 3
case $(uname -s) in
  Darwin) suffix=dylib ;;
  Linux) suffix=so ;;
  *) echo "unsupported verifier target" >&2; exit 1 ;;
esac
mkdir -p ../priv/native
install -m 755 "$CARGO_TARGET_DIR/release/libparano1d_verify.$suffix" ../priv/native/libparano1d_verify.so
