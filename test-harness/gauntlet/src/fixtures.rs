/// Defines the `GAUNTLET_ENV` `LazyLock` static with `atexit` cleanup.
///
/// Expands to a `static GAUNTLET_ENV: LazyLock<GauntletEnv>` that:
/// - Registers an `atexit` handler to release scout and alpine resources
/// - Reads `CARGO_WORKSPACE_DIR`, `CARGO_TARGET_TMPDIR`, `CARGO_BIN_EXE_mirage` from build env
/// - Creates `Scout` and `Alpine` instances in `/dev/shm`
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
                const SCOUT_TMP_DIR: &str = "/dev/shm";
                const ALPINE_ROOTFS_TMP_DIR: &str = "/dev/shm";

                ::gauntlet::GauntletEnv {
                    base_dir: ::gauntlet::BaseDir::new(BASE_DIR),
                    tmp_dir: TMP_DIR.into(),
                    mirage_cmd_path: MIRAGE_CMD_PATH.into(),
                    scout: ::gauntlet::Scout::new(SCOUT_TMP_DIR),
                    alpine: ::gauntlet::Alpine::new(ALPINE_ROOTFS_TMP_DIR),
                }
            });
    };
}

/// Defines the 10-variant `gauntlet_test` rstest template.
///
/// Generates 5 mount strategies × 2 seccomp modes:
/// - `host_passthru`, `host_bind`, `host_overlay`, `alpine_bind`, `alpine_overlay`
/// - Each with and without seccomp (`_w_sc` / `_wo_sc`)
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
        #[case::host_passthru_w_sc(::gauntlet::Gauntlet::host_passthru(&GAUNTLET_ENV))]
        #[case::host_bind_w_sc(::gauntlet::Gauntlet::host_bind(&GAUNTLET_ENV))]
        #[case::host_overlay_w_sc(::gauntlet::Gauntlet::host_overlay(&GAUNTLET_ENV))]
        #[case::alpine_bind_w_sc(::gauntlet::Gauntlet::alpine_bind(&GAUNTLET_ENV))]
        #[case::alpine_overlay_w_sc(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
        #[case::host_passthru_wo_sc(::gauntlet::Gauntlet::host_passthru(&GAUNTLET_ENV).without_seccomp())]
        #[case::host_bind_wo_sc(::gauntlet::Gauntlet::host_bind(&GAUNTLET_ENV).without_seccomp())]
        #[case::host_overlay_wo_sc(::gauntlet::Gauntlet::host_overlay(&GAUNTLET_ENV).without_seccomp())]
        #[case::alpine_bind_wo_sc(::gauntlet::Gauntlet::alpine_bind(&GAUNTLET_ENV).without_seccomp())]
        #[case::alpine_overlay_wo_sc(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV).without_seccomp())]
        fn gauntlet_test(#[case] gauntlet: ::gauntlet::Gauntlet) {}
    };
}

/// Defines the 4-variant `alpine_test` rstest template.
///
/// Generates 2 Alpine mount strategies × 2 seccomp modes:
/// - `alpine_bind_rw`, `alpine_overlay`
/// - Each with and without seccomp (`_w_sc` / `_wo_sc`)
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
        #[case::alpine_bind_rw_w_sc(::gauntlet::Gauntlet::alpine_bind_rw(&GAUNTLET_ENV))]
        #[case::alpine_overlay_w_sc(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
        #[case::alpine_bind_rw_wo_sc(::gauntlet::Gauntlet::alpine_bind_rw(&GAUNTLET_ENV).without_seccomp())]
        #[case::alpine_overlay_wo_sc(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV).without_seccomp())]
        fn alpine_test(#[case] gauntlet: ::gauntlet::Gauntlet) {}
    };
}
