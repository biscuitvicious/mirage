# VFS Side-Effect Free Resolution Plan (COMPLETE)

Refactor the Mirage VFS resolution engine to decouple path discovery from filesystem mutation.

## TODO List

- [x] **Step 1: Data Structure Definitions**
    - [x] Define `VfsMutation` enum in `src/tracer/vfs/mod.rs`.
    - [x] Add `mutations: Vec<VfsMutation>` to `ResolutionResult`.
    - [x] Add `virtual_upper: HashMap<PathBuf, bool>` to `ResolveContext` in `src/tracer/vfs/resolve.rs`.
- [x] **Step 2: Refactor `resolve_stack` (Planning Phase)**
    - [x] Update traversal logic to append mutations instead of calling `create_dir`, `atomic_install`, etc.
    - [x] Implement "Virtual State" check: any check for file existence or directory opaqueness in the upper layer must first check `ResolveContext::virtual_upper`.
    - [x] **BUGFIX:** Handle symlink targets by reading from source if `CopyUp` is planned.
    - [x] **BUGFIX:** Use `symlink_metadata` instead of `exists()` to avoid following unresolved symlinks.
- [x] **Step 3: Implement `VFS::commit` (Execution Phase)**
    - [x] Create `VFS::commit(&self, mutations: &[VfsMutation])` in `src/tracer/vfs/ops.rs`.
    - [x] Implement the atomic application of each mutation using the "Plant-then-Reveal" staging pattern.
- [x] **Step 4: Handler Integration**
    - [x] Update `src/tracer/handle/path.rs`, `src/tracer/handle/fd.rs`, and `src/tracer/handle/execve.rs`.
    - [x] Ensure `vfs.commit()` is called immediately before the host syscall is executed.
- [x] **Step 5: Validation**
    - [x] Run full E2E gauntlet to ensure no regressions in CoW behavior.
    - [x] Verified 1200+ gauntlet tests are green.
