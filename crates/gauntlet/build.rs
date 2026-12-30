use std::{env, path::PathBuf, process::Command};

fn main() {
    // Declare the `remote_exec` cfg consumed by the test templates in
    // `fixtures.rs`. Valued form (`--cfg 'remote_exec="adb"'`, set via
    // `.cargo/config.toml` for the Android targets) must be matched with
    // `cfg(remote_exec = "adb")`; declaring it here silences
    // `unexpected_cfgs` for both host and Android builds.
    println!("cargo::rustc-check-cfg=cfg(remote_exec, values(\"adb\"))");

    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();

    // 1. Determine the correct musl target based on current architecture.
    // This ensures we build a static binary that works on any guest (Android or
    // Linux).
    let musl_target = match arch.as_str() {
        "x86_64" => "x86_64-unknown-linux-musl",
        "aarch64" => "aarch64-unknown-linux-musl",
        other => panic!("Unsupported architecture for scout payload: {}", other),
    };

    // 2. Build scout for the musl target in RELEASE mode.
    // Use a predictable workspace-relative target directory so the binary path
    // is discoverable by both the gauntlet harness and the bootstrap script.
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let workspace_dir =
        env::var("CARGO_WORKSPACE_DIR").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").to_string());
    let sub_target_dir = PathBuf::from(&workspace_dir)
        .join("target")
        .join("scout-release");
    let bin_path = sub_target_dir
        .join(musl_target)
        .join("release")
        .join("scout");

    let mut cmd = Command::new(cargo);
    cmd.arg("build")
        .arg("-p")
        .arg("scout")
        .arg("--bin")
        .arg("scout")
        .arg("--release")
        .arg("--target")
        .arg(musl_target)
        .env("CARGO_TARGET_DIR", &sub_target_dir);

    println!("cargo:rerun-if-changed=../scout/src");

    let status = cmd.status().expect("Failed to run cargo build for scout");
    if !status.success() {
        panic!(
            "Failed to build scout binary payload for target: {}",
            musl_target
        );
    }

    // 3. Verify the binary exists and expose its path.
    if !bin_path.exists() {
        let debug_cmd = Command::new("find").arg(&sub_target_dir).output().unwrap();
        panic!(
            "scout binary not found at {:?}\nFind output: {}",
            bin_path,
            String::from_utf8_lossy(&debug_cmd.stdout)
        );
    }

    println!("cargo:rustc-env=SCOUT_BIN_PATH={}", bin_path.display());
}
