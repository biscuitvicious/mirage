#[cfg(test)]
pub(super) mod test_shim;

pub(crate) use nix::{sys::uio::RemoteIoVec, unistd::Pid};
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

trait WordIo {
    fn peek(&mut self, addr: usize) -> nix::Result<usize>;
    fn poke(&mut self, addr: usize, word: usize) -> nix::Result<()>;
}

struct PtraceWordIo(Pid);

impl WordIo for PtraceWordIo {
    fn peek(&mut self, addr: usize) -> nix::Result<usize> {
        ptrace_fallback::ptrace_peek(self.0, addr)
    }

    fn poke(&mut self, addr: usize, word: usize) -> nix::Result<()> {
        ptrace_fallback::ptrace_poke(self.0, addr, word)
    }
}

fn ptrace_readv(
    pid: Pid,
    local_iov: &mut [IoSliceMut<'_>],
    remote_iov: &[RemoteIoVec],
) -> nix::Result<usize> {
    ptrace_readv_with(local_iov, remote_iov, &mut PtraceWordIo(pid))
}

fn ptrace_writev(
    pid: Pid,
    local_iov: &[IoSlice<'_>],
    remote_iov: &[RemoteIoVec],
) -> nix::Result<usize> {
    ptrace_writev_with(local_iov, remote_iov, &mut PtraceWordIo(pid))
}

/// Reads `remote_iov` into `local_iov` by coalescing aligned remote words
/// across `local_iov` chunk boundaries, so each remote word is peeked at most
/// once per `RemoteIoVec`.
fn ptrace_readv_with(
    local_iov: &mut [IoSliceMut<'_>],
    remote_iov: &[RemoteIoVec],
    io: &mut impl WordIo,
) -> nix::Result<usize> {
    let word_size = std::mem::size_of::<usize>();
    let mut total = 0;
    let mut li = 0;
    let mut l_off = 0;

    for r in remote_iov {
        let mut r_off = 0;
        while r_off < r.len {
            while li < local_iov.len() && l_off == local_iov[li].len() {
                li += 1;
                l_off = 0;
            }
            if li == local_iov.len() {
                return Ok(total);
            }

            let remote_addr = r.base + r_off;
            let aligned = remote_addr & !(word_size - 1);
            let pos_in_word = remote_addr - aligned;
            let max_in_word = (word_size - pos_in_word).min(r.len - r_off);

            let src = io.peek(aligned)?.to_ne_bytes();

            let mut copied = 0;
            while copied < max_in_word {
                while li < local_iov.len() && l_off == local_iov[li].len() {
                    li += 1;
                    l_off = 0;
                }
                if li == local_iov.len() {
                    break;
                }
                let dst = &mut local_iov[li][l_off..];
                let take = dst.len().min(max_in_word - copied);
                dst[..take]
                    .copy_from_slice(&src[pos_in_word + copied..pos_in_word + copied + take]);
                l_off += take;
                copied += take;
            }

            r_off += copied;
            total += copied;
        }
    }

    Ok(total)
}

/// Writes `local_iov` into `remote_iov` by coalescing aligned remote words
/// across `local_iov` chunk boundaries, so `peek` is only needed for an
/// unaligned leading or trailing word of a `RemoteIoVec` — never at internal
/// `local_iov` boundaries.
fn ptrace_writev_with(
    local_iov: &[IoSlice<'_>],
    remote_iov: &[RemoteIoVec],
    io: &mut impl WordIo,
) -> nix::Result<usize> {
    let word_size = std::mem::size_of::<usize>();
    let mut total = 0;
    let mut li = 0;
    let mut l_off = 0;

    for r in remote_iov {
        let mut r_off = 0;
        while r_off < r.len {
            while li < local_iov.len() && l_off == local_iov[li].len() {
                li += 1;
                l_off = 0;
            }
            if li == local_iov.len() {
                return Ok(total);
            }

            let remote_addr = r.base + r_off;
            let aligned = remote_addr & !(word_size - 1);
            let pos_in_word = remote_addr - aligned;
            let max_in_word = (word_size - pos_in_word).min(r.len - r_off);

            let mut chunk = [0u8; std::mem::size_of::<usize>()];
            let mut copied = 0;
            while copied < max_in_word {
                while li < local_iov.len() && l_off == local_iov[li].len() {
                    li += 1;
                    l_off = 0;
                }
                if li == local_iov.len() {
                    break;
                }
                let src = &local_iov[li][l_off..];
                let take = src.len().min(max_in_word - copied);
                chunk[copied..copied + take].copy_from_slice(&src[..take]);
                l_off += take;
                copied += take;
            }

            let word = if pos_in_word == 0 && copied == word_size {
                usize::from_ne_bytes(chunk)
            } else {
                let mut word_bytes = io.peek(aligned)?.to_ne_bytes();
                word_bytes[pos_in_word..pos_in_word + copied].copy_from_slice(&chunk[..copied]);
                usize::from_ne_bytes(word_bytes)
            };

            io.poke(aligned, word)?;
            r_off += copied;
            total += copied;
        }
    }

    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Word-aligned mock remote address space backed by `[usize; N]`.
    struct MockMem<const N: usize> {
        words: [usize; N],
        peeks: usize,
        pokes: usize,
    }

    impl<const N: usize> MockMem<N> {
        fn new(fill: u8) -> Self {
            Self {
                words: [usize::from_ne_bytes([fill; std::mem::size_of::<usize>()]); N],
                peeks: 0,
                pokes: 0,
            }
        }

        fn bytes(&self) -> Vec<u8> {
            self.words.iter().flat_map(|w| w.to_ne_bytes()).collect()
        }
    }

    impl<const N: usize> WordIo for MockMem<N> {
        fn peek(&mut self, addr: usize) -> nix::Result<usize> {
            let ws = std::mem::size_of::<usize>();
            assert_eq!(addr % ws, 0, "peek must be word-aligned");
            self.peeks += 1;
            self.words
                .get(addr / ws)
                .copied()
                .ok_or(nix::errno::Errno::EFAULT)
        }

        fn poke(&mut self, addr: usize, word: usize) -> nix::Result<()> {
            let ws = std::mem::size_of::<usize>();
            assert_eq!(addr % ws, 0, "poke must be word-aligned");
            self.pokes += 1;
            let slot = self
                .words
                .get_mut(addr / ws)
                .ok_or(nix::errno::Errno::EFAULT)?;
            *slot = word;
            Ok(())
        }
    }

    #[test]
    fn test_ptrace_writev_coalesces_rope_words() {
        let mut mem = MockMem::<4>::new(0xAA);
        let local = [IoSlice::new(b"hello world"), IoSlice::new(b"\0")];
        let remote = [RemoteIoVec { base: 0, len: 12 }];

        let written = ptrace_writev_with(&local, &remote, &mut mem).unwrap();

        assert_eq!(written, 12);
        let bytes = mem.bytes();
        assert_eq!(&bytes[..12], b"hello world\0");
        assert!(bytes[12..].iter().all(|&b| b == 0xAA));
        // On 64-bit: word 0 is full (0 peeks, 1 poke); word 1 is 4 bytes (1
        // peek, 1 poke).
        if std::mem::size_of::<usize>() == 8 {
            assert_eq!(mem.peeks, 1);
            assert_eq!(mem.pokes, 2);
        }
    }

    #[test]
    fn test_ptrace_writev_unaligned_single_byte_chunks() {
        let mut mem = MockMem::<4>::new(0x55);
        // 12 bytes across tiny chunks + empty chunks at unaligned offset 3..15
        let local = [
            IoSlice::new(b""),
            IoSlice::new(b"a"),
            IoSlice::new(b"bc"),
            IoSlice::new(b""),
            IoSlice::new(b"d"),
            IoSlice::new(b"efgh"),
            IoSlice::new(b"ijk"),
            IoSlice::new(b"l"),
        ];
        let remote = [RemoteIoVec { base: 3, len: 12 }];

        let written = ptrace_writev_with(&local, &remote, &mut mem).unwrap();

        assert_eq!(written, 12);
        let bytes = mem.bytes();
        assert_eq!(&bytes[..3], &[0x55; 3]);
        assert_eq!(&bytes[3..15], b"abcdefghijkl");
        assert!(bytes[15..].iter().all(|&b| b == 0x55));
        // Spans exactly words 0 and 1 (both partial): 2 peeks, 2 pokes total.
        if std::mem::size_of::<usize>() == 8 {
            assert_eq!(mem.peeks, 2);
            assert_eq!(mem.pokes, 2);
        }
    }

    #[test]
    fn test_ptrace_writev_local_shorter_than_remote_and_multiple_remotes() {
        // Local shorter than remote preserves trailing remote bytes
        let mut mem = MockMem::<2>::new(0xCC);
        let local = [IoSlice::new(b"hi"), IoSlice::new(b"!")];
        let remote = [RemoteIoVec { base: 0, len: 16 }];
        let written = ptrace_writev_with(&local, &remote, &mut mem).unwrap();
        assert_eq!(written, 3);
        let bytes = mem.bytes();
        assert_eq!(&bytes[..3], b"hi!");
        assert!(bytes[3..].iter().all(|&b| b == 0xCC));

        // Multiple disjoint RemoteIoVecs consuming one stream of local_iov
        let mut mem2 = MockMem::<4>::new(0xEE);
        let local2 = [IoSlice::new(b"0123456789")];
        let remote2 = [
            RemoteIoVec { base: 2, len: 4 },
            RemoteIoVec { base: 16, len: 6 },
        ];
        let written2 = ptrace_writev_with(&local2, &remote2, &mut mem2).unwrap();
        assert_eq!(written2, 10);
        let bytes2 = mem2.bytes();
        assert_eq!(&bytes2[2..6], b"0123");
        assert_eq!(&bytes2[16..22], b"456789");
        assert_eq!(bytes2[0..2], [0xEE; 2]);
        assert_eq!(bytes2[6..16], [0xEE; 10]);
    }

    #[test]
    fn test_ptrace_readv_coalesces_words_across_local_chunks() {
        let mut mem = MockMem::<4>::new(0);
        let src_data = b"0123456789abcdef";
        for (i, chunk) in src_data.chunks(std::mem::size_of::<usize>()).enumerate() {
            mem.words[i] = usize::from_ne_bytes(chunk.try_into().unwrap());
        }

        let mut a = [0u8; 3];
        let mut b = [0u8; 5];
        let mut c = [0u8; 4];
        let mut local = [
            IoSliceMut::new(&mut a),
            IoSliceMut::new(&mut b),
            IoSliceMut::new(&mut c),
        ];
        let remote = [RemoteIoVec { base: 0, len: 12 }];

        let read = ptrace_readv_with(&mut local, &remote, &mut mem).unwrap();
        assert_eq!(read, 12);
        assert_eq!(&a, b"012");
        assert_eq!(&b, b"34567");
        assert_eq!(&c, b"89ab");
        // 12 bytes at aligned offset 0 = 2 words total -> only 2 peeks (not 3).
        if std::mem::size_of::<usize>() == 8 {
            assert_eq!(mem.peeks, 2);
        }
    }
}
