use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    // 1. Determine the correct musl target based on current architecture.
    // This ensures we build a static binary that works on any guest (Android or Linux).
    let musl_target = match arch.as_str() {
        "x86_64" => "x86_64-unknown-linux-musl",
        "aarch64" => "aarch64-unknown-linux-musl",
        other => panic!(
            "Unsupported architecture for test-helper payload: {}",
            other
        ),
    };

    // 2. Build test-helper for the musl target in RELEASE mode.
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(cargo);
    cmd.arg("build")
        .arg("-p")
        .arg("test-helper")
        .arg("--bin")
        .arg("test-helper")
        .arg("--release") // Always release for the payload
        .arg("--target")
        .arg(musl_target);

    // To avoid Cargo lock deadlocks, we use a different target directory for this sub-build.
    let sub_target_dir = out_dir.join("test-helper-build");
    cmd.env("CARGO_TARGET_DIR", &sub_target_dir);

    println!("cargo:rerun-if-changed=../test-helper/src");

    let status = cmd
        .status()
        .expect("Failed to run cargo build for test-helper");
    if !status.success() {
        panic!(
            "Failed to build test-helper binary payload for target: {}",
            musl_target
        );
    }

    // 3. Find the binary.
    // Path: sub_target_dir / <target> / release / test-helper
    let bin_path = sub_target_dir
        .join(musl_target)
        .join("release")
        .join("test-helper");

    if !bin_path.exists() {
        // Fallback for cases where target might be omitted (unlikely with explicit --target)
        let fallback = sub_target_dir.join("release").join("test-helper");
        if fallback.exists() {
            copy_binary(&fallback, &out_dir);
        } else {
            let debug_cmd = Command::new("find").arg(&sub_target_dir).output().unwrap();
            panic!(
                "test-helper binary not found at {:?}\nFind output: {}",
                bin_path,
                String::from_utf8_lossy(&debug_cmd.stdout)
            );
        }
    } else {
        copy_binary(&bin_path, &out_dir);
    }
}

fn copy_binary(bin_path: &std::path::Path, out_dir: &std::path::Path) {
    let final_path = out_dir.join("test-helper.bin");
    std::fs::copy(bin_path, &final_path).expect("Failed to copy test-helper binary to OUT_DIR");
    println!(
        "cargo:rustc-env=TEST_HELPER_BIN_PATH={}",
        final_path.display()
    );
}
