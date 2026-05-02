use std::{env, path::PathBuf, process::Command};

fn main() {
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    // 1. Determine the correct musl target based on current architecture.
    // This ensures we build a static binary that works on any guest (Android or
    // Linux).
    let musl_target = match arch.as_str() {
        "x86_64" => "x86_64-unknown-linux-musl",
        "aarch64" => "aarch64-unknown-linux-musl",
        other => panic!("Unsupported architecture for scout payload: {}", other),
    };

    // 2. Build scout for the musl target in RELEASE mode.
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(cargo);
    cmd.arg("build")
        .arg("-p")
        .arg("scout")
        .arg("--bin")
        .arg("scout")
        .arg("--release") // Always release for the payload
        .arg("--target")
        .arg(musl_target);

    // To avoid Cargo lock deadlocks, we use a different target directory for this
    // sub-build.
    let sub_target_dir = out_dir.join("scout-build");
    cmd.env("CARGO_TARGET_DIR", &sub_target_dir);

    println!("cargo:rerun-if-changed=../scout/src");

    let status = cmd.status().expect("Failed to run cargo build for scout");
    if !status.success() {
        panic!(
            "Failed to build scout binary payload for target: {}",
            musl_target
        );
    }

    // 3. Find the binary.
    // Path: sub_target_dir / <target> / release / scout
    let bin_path = sub_target_dir
        .join(musl_target)
        .join("release")
        .join("scout");

    if !bin_path.exists() {
        // Fallback for cases where target might be omitted (unlikely with explicit
        // --target)
        let fallback = sub_target_dir.join("release").join("scout");
        if fallback.exists() {
            copy_binary(&fallback, &out_dir);
        } else {
            let debug_cmd = Command::new("find").arg(&sub_target_dir).output().unwrap();
            panic!(
                "scout binary not found at {:?}\nFind output: {}",
                bin_path,
                String::from_utf8_lossy(&debug_cmd.stdout)
            );
        }
    } else {
        copy_binary(&bin_path, &out_dir);
    }
}

fn copy_binary(bin_path: &std::path::Path, out_dir: &std::path::Path) {
    let final_path = out_dir.join("scout.bin");
    std::fs::copy(bin_path, &final_path).expect("Failed to copy scout binary to OUT_DIR");
    println!("cargo:rustc-env=SCOUT_BIN_PATH={}", final_path.display());
}
