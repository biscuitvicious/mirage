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

                const BASE_DIR: &str = env!("CARGO_WORKSPACE_DIR");
                const TMP_DIR: &str = env!("CARGO_TARGET_TMPDIR");
                const MIRAGE_CMD_PATH: &str = env!("CARGO_BIN_EXE_mirage");
                const SCOUT_BIN_PATH: &str = env!("SCOUT_BIN_PATH");
                const ALPINE_ROOTFS_TMP_DIR: &str = "/dev/shm";

                ::gauntlet::GauntletEnv {
                    base_dir: ::gauntlet::BaseDir::new(BASE_DIR),
                    tmp_dir: TMP_DIR.into(),
                    mirage_cmd_path: MIRAGE_CMD_PATH.into(),
                    scout: ::gauntlet::Scout::new(SCOUT_BIN_PATH),
                    alpine: ::gauntlet::Alpine::new(ALPINE_ROOTFS_TMP_DIR),
                }
            });
    };
}

/// Defines the 10-variant `gauntlet_test` rstest template.
///
/// Generates 5 mount strategies × 2 seccomp modes:
/// - `host_passthru`, `host_bind`, `host_overlay`, `alpine_bind`,
///   `alpine_overlay`
/// - Each with and without seccomp (`_bpf_on` / `_bpf_off`)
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
