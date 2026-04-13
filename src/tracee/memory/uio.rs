#[cfg(test)]
pub(super) mod test_shim;

pub(crate) use nix::sys::uio::RemoteIoVec;
pub(crate) use nix::unistd::Pid;
pub(crate) use std::io::{IoSlice, IoSliceMut};

mod ptrace_fallback {
    use nix::{errno::Errno, unistd::Pid};

    #[cfg(any(target_os = "android", target_env = "musl"))]
    type PtraceRequest = i32;
    #[cfg(all(not(target_os = "android"), not(target_env = "musl")))]
    type PtraceRequest = u32;

    const PTRACE_PEEKDATA: PtraceRequest = 2;
    const PTRACE_POKEDATA: PtraceRequest = 5;

    pub fn ptrace_peek(pid: Pid, addr: usize) -> nix::Result<usize> {
        let ret = unsafe { libc::ptrace(PTRACE_PEEKDATA, pid, addr as *mut libc::c_void, 0) };
        if ret == -1 && std::io::Error::last_os_error().raw_os_error() != Some(0) {
            Err(Errno::last())
        } else {
            Ok(ret as usize)
        }
    }

    pub fn ptrace_poke(pid: Pid, addr: usize, word: usize) -> nix::Result<()> {
        let ret = unsafe {
            libc::ptrace(
                PTRACE_POKEDATA,
                pid,
                addr as *mut libc::c_void,
                word as *mut libc::c_void,
            )
        };
        if ret == -1 && std::io::Error::last_os_error().raw_os_error() != Some(0) {
            Err(Errno::last())
        } else {
            Ok(())
        }
    }
}

fn ptrace_read(pid: Pid, remote_addr: usize, buf: &mut [u8]) -> nix::Result<usize> {
    let word_size = std::mem::size_of::<usize>();
    let mut offset = 0;

    while offset < buf.len() {
        let aligned = (remote_addr + offset) & !(word_size - 1);
        let pos_in_word = (remote_addr + offset) - aligned;

        let word = ptrace_fallback::ptrace_peek(pid, aligned)?;
        let src = word.to_ne_bytes();
        let avail = word_size - pos_in_word;
        let to_copy = avail.min(buf.len() - offset);
        buf[offset..offset + to_copy].copy_from_slice(&src[pos_in_word..pos_in_word + to_copy]);
        offset += to_copy;
    }

    Ok(offset)
}

fn ptrace_write(pid: Pid, remote_addr: usize, data: &[u8]) -> nix::Result<usize> {
    let word_size = std::mem::size_of::<usize>();
    let mut offset = 0;

    while offset < data.len() {
        let aligned = (remote_addr + offset) & !(word_size - 1);
        let pos_in_word = (remote_addr + offset) - aligned;

        let mut word_bytes = if pos_in_word > 0 || offset + word_size > data.len() {
            let mut w = [0u8; std::mem::size_of::<usize>()];
            let peek = ptrace_fallback::ptrace_peek(pid, aligned)?;
            w.copy_from_slice(&peek.to_ne_bytes());
            w
        } else {
            [0u8; std::mem::size_of::<usize>()]
        };

        let avail = word_size - pos_in_word;
        let to_copy = avail.min(data.len() - offset);
        word_bytes[pos_in_word..pos_in_word + to_copy]
            .copy_from_slice(&data[offset..offset + to_copy]);

        let word = usize::from_ne_bytes(word_bytes);
        ptrace_fallback::ptrace_poke(pid, aligned, word)?;
        offset += to_copy;
    }

    Ok(offset)
}

pub fn process_vm_readv(
    pid: Pid,
    local_iov: &mut [IoSliceMut<'_>],
    remote_iov: &[RemoteIoVec],
) -> nix::Result<usize> {
    match nix::sys::uio::process_vm_readv(pid, local_iov, remote_iov) {
        Ok(n) => Ok(n),
        Err(nix::Error::EPERM) | Err(nix::Error::ENOSYS) => {
            if pid == Pid::this() {
                self_readv(local_iov, remote_iov)
            } else {
                ptrace_readv(pid, local_iov, remote_iov)
            }
        }
        Err(e) => Err(e),
    }
}

pub fn process_vm_writev(
    pid: Pid,
    local_iov: &[IoSlice<'_>],
    remote_iov: &[RemoteIoVec],
) -> nix::Result<usize> {
    match nix::sys::uio::process_vm_writev(pid, local_iov, remote_iov) {
        Ok(n) => Ok(n),
        Err(nix::Error::EPERM) | Err(nix::Error::ENOSYS) => {
            if pid == Pid::this() {
                self_writev(local_iov, remote_iov)
            } else {
                ptrace_writev(pid, local_iov, remote_iov)
            }
        }
        Err(e) => Err(e),
    }
}

fn self_readv(local_iov: &mut [IoSliceMut<'_>], remote_iov: &[RemoteIoVec]) -> nix::Result<usize> {
    use std::os::unix::fs::FileExt;

    let file = std::fs::File::open("/proc/self/mem").map_err(|_| nix::errno::Errno::EIO)?;

    let mut total = 0;
    let mut ri = 0;
    let mut r_off = 0;

    for local in local_iov.iter_mut() {
        let mut l_off = 0;
        while l_off < local.len() && ri < remote_iov.len() {
            let r = &remote_iov[ri];
            let n = (local.len() - l_off).min(r.len - r_off);
            let offset = (r.base + r_off) as u64;
            match file.read_at(&mut local.as_mut()[l_off..l_off + n], offset) {
                Ok(0) => return Ok(total),
                Ok(m) => {
                    l_off += m;
                    r_off += m;
                    total += m;
                    if r_off == r.len {
                        ri += 1;
                        r_off = 0;
                    }
                }
                Err(_) => {
                    return if total > 0 {
                        Ok(total)
                    } else {
                        Err(nix::errno::Errno::EFAULT)
                    };
                }
            }
        }
    }
    Ok(total)
}

fn self_writev(local_iov: &[IoSlice<'_>], remote_iov: &[RemoteIoVec]) -> nix::Result<usize> {
    use std::os::unix::fs::FileExt;

    let file = std::fs::OpenOptions::new()
        .write(true)
        .open("/proc/self/mem")
        .map_err(|_| nix::errno::Errno::EIO)?;

    let mut total = 0;
    let mut ri = 0;
    let mut r_off = 0;

    for local in local_iov {
        let mut l_off = 0;
        while l_off < local.len() && ri < remote_iov.len() {
            let r = &remote_iov[ri];
            let n = (local.len() - l_off).min(r.len - r_off);
            let offset = (r.base + r_off) as u64;
            match file.write_at(&local.as_ref()[l_off..l_off + n], offset) {
                Ok(0) => return Ok(total),
                Ok(m) => {
                    l_off += m;
                    r_off += m;
                    total += m;
                    if r_off == r.len {
                        ri += 1;
                        r_off = 0;
                    }
                }
                Err(_) => {
                    return if total > 0 {
                        Ok(total)
                    } else {
                        Err(nix::errno::Errno::EFAULT)
                    };
                }
            }
        }
    }
    Ok(total)
}

fn ptrace_readv(
    pid: Pid,
    local_iov: &mut [IoSliceMut<'_>],
    remote_iov: &[RemoteIoVec],
) -> nix::Result<usize> {
    let mut total = 0;
    let mut ri = 0;
    let mut r_off = 0;

    for local in local_iov.iter_mut() {
        let mut l_off = 0;
        while l_off < local.len() && ri < remote_iov.len() {
            let r = &remote_iov[ri];
            let n = (local.len() - l_off).min(r.len - r_off);
            match ptrace_read(pid, r.base + r_off, &mut local.as_mut()[l_off..l_off + n]) {
                Ok(0) => return Ok(total),
                Ok(m) => {
                    l_off += m;
                    r_off += m;
                    total += m;
                    if r_off == r.len {
                        ri += 1;
                        r_off = 0;
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    Ok(total)
}

fn ptrace_writev(
    pid: Pid,
    local_iov: &[IoSlice<'_>],
    remote_iov: &[RemoteIoVec],
) -> nix::Result<usize> {
    let mut total = 0;
    let mut ri = 0;
    let mut r_off = 0;

    for local in local_iov {
        let mut l_off = 0;
        while l_off < local.len() && ri < remote_iov.len() {
            let r = &remote_iov[ri];
            let n = (local.len() - l_off).min(r.len - r_off);
            match ptrace_write(pid, r.base + r_off, &local.as_ref()[l_off..l_off + n]) {
                Ok(0) => return Ok(total),
                Ok(m) => {
                    l_off += m;
                    r_off += m;
                    total += m;
                    if r_off == r.len {
                        ri += 1;
                        r_off = 0;
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    Ok(total)
}
