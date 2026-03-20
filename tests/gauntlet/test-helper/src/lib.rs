// This crate provides the mirage_test_helper binary for gauntlet tests.
// It's a separate crate from gauntlet so it can be statically linked with musl libc
// to work inside Alpine Linux (musl-based) guests.
//
// See Cargo.toml for more details on why this is separate.
