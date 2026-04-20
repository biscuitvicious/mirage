# Mirage: Rootless Container Runtime

## Core Directives for LLM Agents
This project uses Rust and ptrace/seccomp to build a CoW virtual filesystem jail. You are assumed to know Rust, ptrace, and general VFS concepts. Adhere strictly to the following project-specific constraints:

1. **Seccomp-BPF Driven:** Syscalls are intercepted via `PTRACE_EVENT_SECCOMP`, not just pure `PTRACE_SYSCALL` stepping. Entry handling occurs primarily in `handle_seccomp_event_stop`.
2. **State Management (`CurrentSyscall`):** State passed between syscall entry and exit must be stored in `CurrentSyscall`. 
   - **Do not** shadow original register arguments (e.g., buffer pointers) into this struct; read them directly from `syscall.args` in the exit handler.
   - Ensure you use `syscall.reset()` to clear state when the process image changes (e.g., during `PTRACE_EVENT_EXEC`).
3. **Data Injection:** Do not modify the tracee's stack (`sp - 1024`) to inject strings/data. Use the established `TracerScratchArea` which automatically injects an `mmap` syscall to allocate remote memory.
4. **Syscall Suppression:** To block or mock a syscall (e.g., `setuid`), use `syscall.suppress()`. This rewrites the tracee's syscall number to `-1` and injects the specified return value during the exit stop.
5. **VFS Resilience constraints:**
   - **Readdir:** Always return `EINVAL` if the user buffer is too small for a single entry to prevent infinite loops in standard tools.
   - **Symlinks:** Resolve iteratively (hard limit: 40) to prevent escape and circular hangs.
   - **Atomic State:** Use "Plant-then-Reveal" (staging/renaming) for all VFS mutations (Copy-up, Resurrection) and maintain strict `EXDEV` boundaries across layers.
