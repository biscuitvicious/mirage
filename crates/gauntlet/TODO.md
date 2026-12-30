# Gauntlet TODO

## Panic context reporting for `Err` returns

The panic context reporting feature (`GauntletTempInner::drop` prints the last stored `Report`) currently only triggers on panics (`panicking() == true`). When a test returns `Err(...)?`, the function returns normally — `panicking()` is `false`, the report is not printed, and the temp dir is cleaned up.

**Investigation done:** Inspected the backtrace during drop after an `Err` return. The stack shows normal return flow through `test::run_test_in_process` with no distinguishable signal from a successful `Ok(())` return. `Backtrace::capture()` also requires `RUST_BACKTRACE=1` to produce anything useful.

**Possible approaches to explore:**

- Test wrapper attribute/macro that catches `Err` and re-raises as panic (so the existing panic path fires)
- A "report consumed" flag: passing tests explicitly clear the stored report; anything remaining at drop time is printed
- Integrate with the `Report` chain — `.ok()` / `.err()` / `.exit()` terminators clear the stored report on success, so only un-consumed reports appear on drop

**Impact:** Low — `Err` returns are rare in gauntlet e2e tests and almost always happen during setup (before any command runs, so no report exists anyway).
