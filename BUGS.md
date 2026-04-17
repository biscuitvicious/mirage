# Known Bugs

## ~~MMAP injection race~~ (FIXED)

- [x] Fixed in `process_env.rs:154` + `thread.rs:257-275`

Under high threading stress, a forked child could inherit the parent's `pending_scratch_area` PID, causing mmap injection to fail. Also, late parent events were replacing the child env entirely instead of merging fd/cwd.

**Fixes:**
1. `process_env.rs:154`: Force `pending_scratch_area: None` for forked children
2. `thread.rs:257-275`: Merge parent fd/cwd into existing thread env

**Test:** Stress test runs 15×15 = 225 workers (unique file accesses + fork+exec), verified stable at up to 500 threads.
