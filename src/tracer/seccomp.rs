// BPF Design Philosophy
// =====================
// - BPF is a filter, not a logic layer. It optimizes which syscalls cause ptrace
//   stops — it does not dictate handler behavior.
// - Program behavior is identical with or without the BPF filter. If the filter
//   is removed, every syscall triggers a ptrace stop and the handler processes
//   them exactly as before.
// - Trust but verify. Handlers never rely on filtering for correctness. If fcntl
//   reaches the handler, it still checks the command argument.
// - No BPF-sourced flags. All six syscall arguments are already available from
//   PTRACE_GET_SYSCALL_INFO at the seccomp stop.
// - The only BPF-side behavior modification is SECCOMP_RET_ERRNO(0) for mock
//   syscalls (setuid/setgid) — a pure optimization with no behavioral impact
//   (the handler was already suppressing these with Ok(0)).

use libc::{PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, sock_filter};

#[cfg(not(target_os = "android"))]
use libc::{
    BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_TRACE,
};

#[cfg(target_os = "android")]
const BPF_ABS: u32 = 0x20;
#[cfg(target_os = "android")]
const BPF_JEQ: u32 = 0x10;
#[cfg(target_os = "android")]
const BPF_JMP: u32 = 0x05;
#[cfg(target_os = "android")]
const BPF_K: u32 = 0x00;
#[cfg(target_os = "android")]
const BPF_LD: u32 = 0x00;
#[cfg(target_os = "android")]
const BPF_RET: u32 = 0x06;
#[cfg(target_os = "android")]
const BPF_W: u32 = 0x00;
#[cfg(target_os = "android")]
const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;
#[cfg(target_os = "android")]
const SECCOMP_RET_TRACE: u32 = 0x7ff00000;
#[cfg(target_os = "android")]
const SECCOMP_RET_ERRNO: u32 = 0x00050000;

// Architecture constants.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;

#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

// seccomp_data field offsets.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;

const fn insn(code: u32, jt: u8, jf: u8, k: u32) -> sock_filter {
    sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    }
}

const fn ret_val(v: u32) -> sock_filter {
    insn(BPF_RET | BPF_K, 0, 0, v)
}

const fn jeq(val: u32, jt: u8, jf: u8) -> sock_filter {
    insn(BPF_JMP | BPF_JEQ | BPF_K, jt, jf, val)
}

const fn ld_abs(offset: u32) -> sock_filter {
    insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, offset)
}

/// Build the BPF filter program for the current architecture.
///
/// Pattern for each traced syscall: `JEQ nr, 0, 1; RET_TRACE`
/// - If match: jt=0, fall through to RET_TRACE
/// - If no match: jf=1, skip RET_TRACE, fall through to next check
#[cfg(target_arch = "x86_64")]
pub fn bpf_program() -> Vec<sock_filter> {
    use syscalls::Sysno::*;

    let mut prog = vec![
        // Prologue: arch check + load syscall number.
        ld_abs(OFF_ARCH),
        jeq(AUDIT_ARCH, 1, 0),
        ret_val(SECCOMP_RET_ALLOW),
        ld_abs(OFF_NR),
        // Mock syscalls: setuid/setgid → ERRNO(0).
        jeq(setuid as u32, 0, 1),
        ret_val(SECCOMP_RET_ERRNO),
        jeq(setgid as u32, 0, 1),
        ret_val(SECCOMP_RET_ERRNO),
    ];

    // Traced syscalls.
    for &nr in &[
        access as u32,
        chdir as u32,
        chmod as u32,
        chown as u32,
        clone as u32,
        close as u32,
        close_range as u32,
        dup as u32,
        dup2 as u32,
        dup3 as u32,
        execve as u32,
        execveat as u32,
        exit_group as u32,
        faccessat as u32,
        faccessat2 as u32,
        fchdir as u32,
        fchmodat as u32,
        fchownat as u32,
        fcntl as u32,
        fstat as u32,
        getcwd as u32,
        getdents64 as u32,
        lstat as u32,
        mkdir as u32,
        mkdirat as u32,
        newfstatat as u32,
        open as u32,
        openat as u32,
        openat2 as u32,
        readlink as u32,
        readlinkat as u32,
        rename as u32,
        renameat as u32,
        renameat2 as u32,
        rmdir as u32,
        stat as u32,
        statfs as u32,
        statx as u32,
        symlink as u32,
        symlinkat as u32,
        unlink as u32,
        unlinkat as u32,
        utimensat as u32,
    ] {
        prog.push(jeq(nr, 0, 1));
        prog.push(ret_val(SECCOMP_RET_TRACE));
    }

    prog.push(ret_val(SECCOMP_RET_ALLOW));
    prog
}

#[cfg(target_arch = "aarch64")]
pub fn bpf_program() -> Vec<sock_filter> {
    use syscalls::Sysno::*;

    let mut prog = vec![
        ld_abs(OFF_ARCH),
        jeq(AUDIT_ARCH, 1, 0),
        ret_val(SECCOMP_RET_ALLOW),
        ld_abs(OFF_NR),
        jeq(setuid as u32, 0, 1),
        ret_val(SECCOMP_RET_ERRNO),
        jeq(setgid as u32, 0, 1),
        ret_val(SECCOMP_RET_ERRNO),
    ];

    for &nr in &[
        chdir as u32,
        clone as u32,
        close as u32,
        close_range as u32,
        dup as u32,
        dup3 as u32,
        execve as u32,
        execveat as u32,
        exit_group as u32,
        faccessat as u32,
        faccessat2 as u32,
        fchdir as u32,
        fchmodat as u32,
        fchownat as u32,
        fcntl as u32,
        fstatat as u32,
        getcwd as u32,
        getdents64 as u32,
        mkdirat as u32,
        openat as u32,
        openat2 as u32,
        readlinkat as u32,
        renameat as u32,
        renameat2 as u32,
        statfs as u32,
        statx as u32,
        symlinkat as u32,
        unlinkat as u32,
        utimensat as u32,
        write as u32,
        writev as u32,
        pwrite64 as u32,
        pwritev2 as u32,
    ] {
        prog.push(jeq(nr, 0, 1));
        prog.push(ret_val(SECCOMP_RET_TRACE));
    }

    prog.push(ret_val(SECCOMP_RET_ALLOW));
    prog
}

/// Install the seccomp-bpf filter for the current process.
pub fn install_filter() -> std::result::Result<(), nix::errno::Errno> {
    let prog = bpf_program();
    let filter = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr() as *mut _,
    };

    let ret = unsafe {
        libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER as libc::c_ulong,
            &filter as *const libc::sock_fprog as libc::c_ulong,
            0,
            0,
        )
    };

    if ret == 0 {
        Ok(())
    } else {
        Err(nix::errno::Errno::last())
    }
}

/// Set PR_SET_NO_NEW_PRIVS on the current process.
pub fn set_no_new_privs() -> std::result::Result<(), nix::errno::Errno> {
    let ret = unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if ret == 0 {
        Ok(())
    } else {
        Err(nix::errno::Errno::last())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bpf_program_not_empty() {
        let prog = bpf_program();
        assert!(!prog.is_empty(), "BPF program should not be empty");
        assert!(
            prog.len() < 4096,
            "BPF program should be under 4096 instructions (got {})",
            prog.len()
        );
    }

    #[test]
    fn test_bpf_program_starts_with_arch_check() {
        let prog = bpf_program();
        assert_eq!(
            prog[0].code,
            (BPF_LD | BPF_W | BPF_ABS) as u16,
            "First instruction should be LD [arch]"
        );
        assert_eq!(prog[0].k, OFF_ARCH, "First load should be at arch offset");
    }

    #[test]
    fn test_bpf_program_ends_with_ret() {
        let prog = bpf_program();
        let last = prog.last().expect("BPF program should not be empty");
        assert_eq!(
            last.code & (BPF_RET as u16),
            BPF_RET as u16,
            "Last instruction should be a RET"
        );
    }

    #[test]
    fn test_bpf_program_has_trace_and_allow() {
        let prog = bpf_program();
        let trace_count = prog
            .iter()
            .filter(|i| i.code == (BPF_RET | BPF_K) as u16 && i.k == SECCOMP_RET_TRACE)
            .count();
        let allow_count = prog
            .iter()
            .filter(|i| i.code == (BPF_RET | BPF_K) as u16 && i.k == SECCOMP_RET_ALLOW)
            .count();
        let errno_count = prog
            .iter()
            .filter(|i| i.code == (BPF_RET | BPF_K) as u16 && i.k == SECCOMP_RET_ERRNO)
            .count();
        assert!(
            trace_count > 10,
            "BPF program should have many TRACE instructions (got {})",
            trace_count
        );
        assert!(
            allow_count >= 1,
            "BPF program should have at least one ALLOW instruction"
        );
        assert!(
            errno_count >= 1,
            "BPF program should have at least one ERRNO instruction"
        );
    }

    /// Simulate the BPF program for a given syscall number.
    fn simulate(syscall_nr: u32) -> u32 {
        let prog = bpf_program();
        let mut acc = 0u32;
        let mut pc = 0usize;

        loop {
            if pc >= prog.len() {
                return SECCOMP_RET_ALLOW;
            }
            let inst = &prog[pc];
            let code = inst.code as u32;

            if code & (BPF_RET | BPF_K) == (BPF_RET | BPF_K) {
                return inst.k;
            }

            if code & (BPF_JMP | BPF_JEQ | BPF_K) == (BPF_JMP | BPF_JEQ | BPF_K) {
                if acc == inst.k {
                    pc += 1 + inst.jt as usize;
                } else {
                    pc += 1 + inst.jf as usize;
                }
                continue;
            }

            if code & (BPF_LD | BPF_W | BPF_ABS) == (BPF_LD | BPF_W | BPF_ABS) {
                if inst.k == OFF_NR {
                    acc = syscall_nr;
                } else if inst.k == OFF_ARCH {
                    acc = AUDIT_ARCH;
                }
                pc += 1;
                continue;
            }

            pc += 1;
        }
    }

    #[test]
    fn test_simulate_mock_syscall_returns_errno() {
        use syscalls::Sysno::*;
        assert_eq!(simulate(setuid as u32), SECCOMP_RET_ERRNO);
        assert_eq!(simulate(setgid as u32), SECCOMP_RET_ERRNO);
    }

    #[test]
    fn test_simulate_traced_syscall_returns_trace() {
        use syscalls::Sysno::*;
        assert_eq!(simulate(openat as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(execve as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(close as u32), SECCOMP_RET_TRACE);

        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(simulate(newfstatat as u32), SECCOMP_RET_TRACE);
            assert_eq!(simulate(access as u32), SECCOMP_RET_TRACE);
        }

        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(simulate(fstatat as u32), SECCOMP_RET_TRACE);
            assert_eq!(simulate(faccessat as u32), SECCOMP_RET_TRACE);
        }
    }

    #[test]
    fn test_simulate_unknown_syscall_returns_allow() {
        assert_eq!(simulate(99999), SECCOMP_RET_ALLOW);
    }
}
