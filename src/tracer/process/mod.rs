/// Describes how a guest's standard stream (stdin/stdout/stderr) is connected.
///
/// Mirrors [`std::process::Stdio`] (Phase 5 of the process API plan):
///
/// * [`Stdio::Inherit`] — keep whatever fd is already open in the child
///   (including a shell redirection like `mirage ... -- cmd < file`).
/// * [`Stdio::Null`] — redirect to `/dev/null` (sugar: `Mirage::quiet()` sets
///   all three streams to this).
/// * [`Stdio::Piped`] — the parent creates a pipe and dup2s the child end onto
///   the stream in the child. The parent end is held open by the tracer for the
///   guest's lifetime (so a guest writing more than a pipe buffer's worth does
///   not get SIGPIPE); `start()`/`Child` (Phase 6) will hand it to the caller.
///
/// All wiring happens in the parent via `posix_spawn_file_actions` before the
/// guest executes — the child never opens or dup2s anything itself.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Stdio {
    /// Keep the fd inherited at spawn.
    Inherit,
    /// dup2 `/dev/null` onto the stream.
    Null,
    /// Connect the stream to a parent-created pipe.
    Piped,
}

/// The resolved spawn-time action for one standard stream, after honoring any
/// FD override (see [`Stdio::action`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StdioAction {
    /// Leave the fd exactly as inherited (no file action).
    Inherit,
    /// `open("/dev/null")` onto `target` with `flags` (`O_RDONLY` for stdin,
    /// `O_WRONLY` for stdout/stderr).
    OpenNull { target: i32, flags: i32 },
    /// `dup2(fd, target)` — `fd` is either a caller-supplied override or a
    /// pipe child-end for a `Piped` stream.
    Dup2 { fd: i32, target: i32 },
}

impl Stdio {
    /// Keep whatever fd is currently open.
    pub fn inherit() -> Self {
        Stdio::Inherit
    }

    /// Redirect to `/dev/null`.
    pub fn null() -> Self {
        Stdio::Null
    }

    /// Connect to a parent-created pipe (child end dup2'd onto the stream).
    pub fn piped() -> Self {
        Stdio::Piped
    }

    pub(crate) fn is_piped(self) -> bool {
        matches!(self, Stdio::Piped)
    }

    /// Resolve this stream into a spawn-time file action.
    ///
    /// Precedence: an explicit FD override always wins over `self`. Otherwise
    /// `Inherit` leaves the fd alone, `Null` opens `/dev/null` onto `target`
    /// (`O_RDONLY` for stdin, `O_WRONLY` otherwise), and `Piped` dup2s the pipe
    /// `child_end` onto `target`.
    pub(crate) fn action(
        self,
        override_fd: Option<std::os::unix::io::RawFd>,
        target: i32,
        child_end: Option<std::os::unix::io::RawFd>,
    ) -> StdioAction {
        if let Some(fd) = override_fd {
            return StdioAction::Dup2 { fd, target };
        }
        match self {
            Stdio::Inherit => StdioAction::Inherit,
            Stdio::Null => StdioAction::OpenNull {
                target,
                flags: if target == libc::STDIN_FILENO {
                    libc::O_RDONLY
                } else {
                    libc::O_WRONLY
                },
            },
            Stdio::Piped => StdioAction::Dup2 {
                fd: child_end.expect("Piped stdio requires a pipe child end"),
                target,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stdio_constructors() {
        assert_eq!(Stdio::inherit(), Stdio::Inherit);
        assert_eq!(Stdio::null(), Stdio::Null);
        assert_eq!(Stdio::piped(), Stdio::Piped);
    }

    #[test]
    fn test_stdio_is_piped() {
        assert!(!Stdio::Inherit.is_piped());
        assert!(!Stdio::Null.is_piped());
        assert!(Stdio::Piped.is_piped());
    }

    #[test]
    fn test_stdio_action_inherit() {
        assert_eq!(
            Stdio::Inherit.action(None, libc::STDIN_FILENO, None),
            StdioAction::Inherit,
        );
        // An FD override must still win over Inherit.
        assert_eq!(
            Stdio::Inherit.action(Some(7), libc::STDIN_FILENO, None),
            StdioAction::Dup2 {
                fd: 7,
                target: libc::STDIN_FILENO,
            },
        );
    }

    #[test]
    fn test_stdio_action_null_opens_dev_null() {
        assert_eq!(
            Stdio::Null.action(None, libc::STDIN_FILENO, None),
            StdioAction::OpenNull {
                target: libc::STDIN_FILENO,
                flags: libc::O_RDONLY,
            },
        );
        assert_eq!(
            Stdio::Null.action(None, libc::STDOUT_FILENO, None),
            StdioAction::OpenNull {
                target: libc::STDOUT_FILENO,
                flags: libc::O_WRONLY,
            },
        );
        assert_eq!(
            Stdio::Null.action(None, libc::STDERR_FILENO, None),
            StdioAction::OpenNull {
                target: libc::STDERR_FILENO,
                flags: libc::O_WRONLY,
            },
        );
        // FD override wins over Null.
        assert_eq!(
            Stdio::Null.action(Some(3), 1, None),
            StdioAction::Dup2 { fd: 3, target: 1 },
        );
    }

    #[test]
    fn test_stdio_action_piped_dup2s_child_end() {
        assert_eq!(
            Stdio::Piped.action(None, libc::STDOUT_FILENO, Some(11)),
            StdioAction::Dup2 {
                fd: 11,
                target: libc::STDOUT_FILENO,
            },
        );
        // FD override wins over Piped (the pipe is never created in that case).
        assert_eq!(
            Stdio::Piped.action(Some(9), 0, Some(11)),
            StdioAction::Dup2 { fd: 9, target: 0 },
        );
    }

    #[test]
    #[should_panic(expected = "requires a pipe child end")]
    fn test_stdio_action_piped_missing_child_end_panics() {
        let _ = Stdio::Piped.action(None, 0, None);
    }
}
