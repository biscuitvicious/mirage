#!/bin/bash
# Build the mirage-test-helper with musl libc for Alpine guest compatibility.
# This must be run before cargo test/nextest if you want to run Alpine variant tests.

set -e

echo "Building mirage-test-helper with musl libc..."
cargo build -p mirage-test-helper --target x86_64-unknown-linux-musl

echo "Copying musl binary to target/debug/mirage_test_helper..."
cp target/x86_64-unknown-linux-musl/debug/mirage-test-helper target/debug/mirage_test_helper

echo "Done! You can now run: cargo nextest run"
