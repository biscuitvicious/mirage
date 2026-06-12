/// Defines the `GAUNTLET_ENV` `LazyLock` static with `atexit` cleanup.
///
/// Expands to a `static GAUNTLET_ENV: LazyLock<GauntletEnv>` that:
/// - Registers an `atexit` handler to release alpine resources
/// - Reads `CARGO_WORKSPACE_DIR`, `CARGO_TARGET_TMPDIR`,
///   `CARGO_BIN_EXE_mirage`, and `SCOUT_BIN_PATH` from build env
/// - Creates `Scout` and `Alpine` instances
///
/// # Usage
///
/// ```ignore
/// define_gauntlet_env!();
/// ```
#[macro_export]
macro_rules! define_gauntlet_env {
    () => {
        static GAUNTLET_ENV: ::std::sync::LazyLock<::gauntlet::GauntletEnv> =
            ::std::sync::LazyLock::new(|| {
                extern "C" fn cleanup_gauntlet() {
                    GAUNTLET_ENV.cleanup();
                }

                unsafe {
                    ::libc::atexit(cleanup_gauntlet);
                }

                let base_dir: ::std::path::PathBuf = ::std::env::var("MIRAGE_BASE_DIR")
                    .unwrap_or_else(|_| env!("CARGO_WORKSPACE_DIR").into())
                    .into();
                let tmp_dir: ::std::path::PathBuf = ::std::env::var("MIRAGE_TMP_DIR")
                    .unwrap_or_else(|_| env!("CARGO_TARGET_TMPDIR").into())
                    .into();
                let mirage_cmd: ::std::path::PathBuf = ::std::env::var("MIRAGE_BIN_PATH")
                    .unwrap_or_else(|_| env!("CARGO_BIN_EXE_mirage").into())
                    .into();
                let scout_path: ::std::path::PathBuf = ::std::env::var("MIRAGE_SCOUT_PATH")
                    .unwrap_or_else(|_| {
                        let arch = ::std::env::consts::ARCH;
                        let musl_target = match arch {
                            "x86_64" => "x86_64-unknown-linux-musl",
                            "aarch64" => "aarch64-unknown-linux-musl",
                            other => panic!("Unsupported architecture: {}", other),
                        };
                        format!(
                            "{}/target/scout-release/{}/release/scout",
                            base_dir.display(),
                            musl_target
                        )
                    })
                    .into();
                let alpine_tar: ::std::path::PathBuf = ::std::env::var("MIRAGE_ALPINE_TAR_PATH")
                    .unwrap_or_else(|_| {
                        let arch = ::std::env::consts::ARCH;
                        format!(
                            "{}/test-harness/gauntlet/assets/alpine-minirootfs-3.23.4-{}.tar.gz",
                            base_dir.display(),
                            arch
                        )
                    })
                    .into();

                let alpine_tmp = tmp_dir.clone();

                let source_filename = ::std::path::Path::new(file!())
                    .file_stem()
                    .unwrap_or(::std::ffi::OsStr::new("e2e_test"))
                    .to_string_lossy()
                    .into_owned();

                let created_datetime = ::gauntlet::time_format::strftime_ms_local(
                    "%y%m%d-%H%M%S",
                    ::gauntlet::time_format::now_ms().unwrap(),
                )
                .unwrap();

                let env = ::gauntlet::GauntletEnv {
                    base_dir: ::gauntlet::BaseDir::new(base_dir),
                    tmp_dir,
                    mirage_cmd_path: mirage_cmd,
                    scout: ::gauntlet::Scout::new(scout_path),
                    alpine: ::gauntlet::Alpine::new(alpine_tar, alpine_tmp),
                    source_filename,
                    created_datetime,
                    stats_registry: ::std::sync::Arc::new(::std::sync::Mutex::new(
                        ::std::vec::Vec::new(),
                    )),
                };
                env.clean_old_temp_dirs();
                env
            });
    };
}

/// Defines the `gauntlet_test` rstest template.
///
/// Local builds (default): generates 10 variants (5 mount strategies × 2
/// seccomp modes) including host passthrough, bind, overlay, and alpine.
///
/// Remote builds (`cfg(remote_exec)`): generates 4 alpine-only variants
/// since host mounts are not available on Android.
///
/// # Usage
///
/// ```ignore
/// define_gauntlet_env!();
/// define_gauntlet_test_template!();
///
/// #[apply(gauntlet_test)]
/// fn test_foo(#[case] gauntlet: Gauntlet) { ... }
/// ```
#[cfg(not(remote_exec))]
#[macro_export]
macro_rules! define_gauntlet_test_template {
    () => {
        #[template]
        #[rstest]
        #[case::host_passthru_bpf_on(::gauntlet::Gauntlet::host_passthru(&GAUNTLET_ENV))]
        #[case::host_bind_bpf_on(::gauntlet::Gauntlet::host_bind(&GAUNTLET_ENV))]
        #[case::host_overlay_bpf_on(::gauntlet::Gauntlet::host_overlay(&GAUNTLET_ENV))]
        #[case::alpine_bind_bpf_on(::gauntlet::Gauntlet::alpine_bind(&GAUNTLET_ENV))]
        #[case::alpine_overlay_bpf_on(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
        #[case::host_passthru_bpf_off(::gauntlet::Gauntlet::host_passthru(&GAUNTLET_ENV).bpf_off())]
        #[case::host_bind_bpf_off(::gauntlet::Gauntlet::host_bind(&GAUNTLET_ENV).bpf_off())]
        #[case::host_overlay_bpf_off(::gauntlet::Gauntlet::host_overlay(&GAUNTLET_ENV).bpf_off())]
        #[case::alpine_bind_bpf_off(::gauntlet::Gauntlet::alpine_bind(&GAUNTLET_ENV).bpf_off())]
        #[case::alpine_overlay_bpf_off(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV).bpf_off())]
        fn gauntlet_test(#[case] gauntlet: ::gauntlet::Gauntlet) {}
    };
}

#[cfg(remote_exec)]
#[macro_export]
macro_rules! define_gauntlet_test_template {
    () => {
        #[template]
        #[rstest]
        #[case::alpine_bind_bpf_on(::gauntlet::Gauntlet::alpine_bind(&GAUNTLET_ENV))]
        #[case::alpine_overlay_bpf_on(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
        #[case::alpine_bind_bpf_off(::gauntlet::Gauntlet::alpine_bind(&GAUNTLET_ENV).bpf_off())]
        #[case::alpine_overlay_bpf_off(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV).bpf_off())]
        fn gauntlet_test(#[case] gauntlet: ::gauntlet::Gauntlet) {}
    };
}

/// Defines the 4-variant `alpine_test` rstest template.
///
/// Generates 2 Alpine mount strategies × 2 seccomp modes:
/// - `alpine_bind_rw`, `alpine_overlay`
/// - Each with and without seccomp (`_bpf_on` / `_bpf_off`)
///
/// # Usage
///
/// ```ignore
/// define_gauntlet_env!();
/// define_alpine_test_template!();
///
/// #[apply(alpine_test)]
/// fn test_foo(#[case] gauntlet: Gauntlet) { ... }
/// ```
#[macro_export]
macro_rules! define_alpine_test_template {
    () => {
        #[template]
        #[rstest]
        #[case::alpine_bind_rw_bpf_on(::gauntlet::Gauntlet::alpine_bind_rw(&GAUNTLET_ENV))]
        #[case::alpine_overlay_bpf_on(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
        #[case::alpine_bind_rw_bpf_off(::gauntlet::Gauntlet::alpine_bind_rw(&GAUNTLET_ENV).bpf_off())]
        #[case::alpine_overlay_bpf_off(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV).bpf_off())]
        fn alpine_test(#[case] gauntlet: ::gauntlet::Gauntlet) {}
    };
}
