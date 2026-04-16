#!/bin/bash

set -ev

cargo fmt --all -- --check

cargo clippy --no-deps \
  --target x86_64-unknown-linux-gnu \
  --target x86_64-unknown-linux-musl \
  --target aarch64-unknown-linux-musl \
  --target aarch64-linux-android \
  -- -D warnings

cargo check --workspace \
  --target x86_64-unknown-linux-gnu \
  --target x86_64-unknown-linux-musl \
  --target aarch64-unknown-linux-musl \
  --target aarch64-linux-android

cargo build --workspace \
    --target x86_64-unknown-linux-gnu \
    --target x86_64-unknown-linux-musl \
    --target aarch64-unknown-linux-musl \
    --target aarch64-linux-android

cargo test --workspace --timings --quiet --lib \
    --target x86_64-unknown-linux-gnu \
    --target x86_64-unknown-linux-musl \
    --target aarch64-unknown-linux-musl

cargo test --workspace --timings --quiet --lib --no-run --target aarch64-linux-android

cargo test --workspace --timings --quiet --target x86_64-unknown-linux-gnu --target x86_64-unknown-linux-musl
