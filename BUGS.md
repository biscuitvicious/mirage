# Known Bugs

## ~~MMAP injection race~~ (FIXED)

- [x] Fixed in `process_env.rs:154` + `thread.rs:257-275`

Under high threading stress, a forked child could inherit the parent's `pending_scratch_area` PID, causing mmap injection to fail. Also, late parent events were replacing the child env entirely instead of merging fd/cwd.

**Fixes:**
1. `process_env.rs:154`: Force `pending_scratch_area: None` for forked children
2. `thread.rs:257-275`: Merge parent fd/cwd into existing thread env

**Test:** Stress test runs 15×15 = 225 workers (unique file accesses + fork+exec), verified stable at up to 500 threads.

## ~~Overlay directory merge not triggered by getdents64 on aarch64~~ (FIXED)

**Status:** Fixed  
**Affects:** aarch64 only (x86_64 is unaffected)  
**Symptom:** When a directory exists in both the upper (RW) and lower (RO) overlay layers, files that only exist in the lower layer become invisible to the tracee after anything causes the upper-layer directory to be created (e.g. a package manager writing a new file into the directory, triggering CoW of the parent directory).

**Root cause (two-part):**

1. `getdents64` handler (`src/tracer/handle/getdents64.rs`) re-reads registers with `load::<ExitStop>()` at exit stop to obtain the fd. On aarch64, `args[0]` at exit stop comes from `orig_x0` in `NativeRegisters`, which is populated from `NT_ARM_SYSTEM_CALL` (regset 0x404). That regset contains the **syscall number** (61 for getdents64), not the original first argument. So the fd lookup `fd_paths.get(&61)` always misses, and the VFS merge is bypassed entirely with "FD not tracked, bypassing VFS".

2. The VFS `readdir()` function (`src/tracer/vfs/readdir.rs`) correctly merges upper and lower layers — the overlay merge logic itself is sound. The bug is purely that the handler never invokes it.

**Fix direction:** Change `getdents64::try_getdents64_merge` to read the fd from the `CurrentSyscall` (captured correctly at entry stop) rather than re-reading registers at exit stop. This requires threading `CurrentSyscall` through to the handler, or storing the relevant args in `WorkState` at entry stop.

**Reproduce:** See `#[ignore]` test `test_overlay_dir_merge_bypassed_by_getdents64` in `src/tracer/vfs/tests/overlay.rs`. Run the e2e test `test_apk_add_package::case_2_alpine_overlay_bpf_on` on aarch64-android to observe the failure.
