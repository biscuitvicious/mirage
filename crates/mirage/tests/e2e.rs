use gauntlet::*;
use rstest_reuse::template;

define_gauntlet_env!();
define_gauntlet_test_template!();
define_gauntlet_lib_test_template!();
define_gauntlet_bin_test_template!();
define_alpine_test_template!();

#[path = "e2e/bench.rs"]
mod bench;
#[path = "e2e/boot.rs"]
mod boot;
#[path = "e2e/bootstrap.rs"]
mod bootstrap;
#[path = "e2e/console.rs"]
mod console;
#[path = "e2e/fds_and_ipc.rs"]
mod fds_and_ipc;
#[path = "e2e/fs_metadata.rs"]
mod fs_metadata;
#[path = "e2e/fs_paths.rs"]
mod fs_paths;
#[path = "e2e/identity.rs"]
mod identity;
#[path = "e2e/mount.rs"]
mod mount;
#[path = "e2e/mounts.rs"]
mod mounts;
#[path = "e2e/overlay.rs"]
mod overlay;
#[path = "e2e/pid_namespace.rs"]
mod pid_namespace;
#[path = "e2e/process.rs"]
mod process;
#[path = "e2e/real_world.rs"]
mod real_world;
#[path = "e2e/reboot.rs"]
mod reboot;
#[path = "e2e/stress.rs"]
mod stress;
#[path = "e2e/threading.rs"]
mod threading;
