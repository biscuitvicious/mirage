# Hostname Virtualization Design

> **Status: implemented.** Phases 1-4 landed together: CLI/library/gauntlet
> `hostname`/`domainname`, `uname` rewriting both fields, virtualized
> `sethostname`/`setdomainname`, `$HOSTNAME` seeding, and tests. The only
> remaining gap is `/proc/sys/kernel/hostname` (see `TODO.md`).

## Goal

Let the operator pick the host name the guest sees: `--hostname <NAME>` for the
CLI, `Mirage::hostname(..)` for the library, `Command::hostname(..)` in the
gauntlet. The name must be consistent across every surface a program can read it
from: `uname(2)` (`nodename`), `gethostname(3)`, and `$HOSTNAME`.

Today the name is hard-coded as `const VIRTUAL_HOSTNAME: &str = "localhost"` at
the `uname` exit-stop dispatch (`src/tracer/handle/mod.rs:144`), so it cannot
vary per run and the guest's `$HOSTNAME` (which comes from the host environment
in `build_execv_arguments`) disagrees with `uname -n`.

The NIS domain name (`utsname.domainname`, `setdomainname(2)`) is virtualized
too, but only when the operator asks for it with `--domainname <NAME>`.

## Non-Goal

- **Not a security boundary.** Same caveat as identity virtualization: the host
  kernel's UTS namespace is untouched; a tracee that bypasses libc still sees
  the real name through any surface we do not intercept (see *Known Gaps*).
- **Not a UTS namespace.** We do not `unshare(CLONE_NEWUTS)`; the name we
  report is purely virtual state held by the tracer, per process.
- **Not `/proc/sys/kernel/hostname`.** Left as a follow-up; see the `TODO.md`
  entry added in Phase 4.

## Current State

| Surface | Today |
|---|---|
| `uname(2)` `nodename` | rewritten at the exit stop to `"localhost"` + NUL (`identity::uname_utsname_rewrite`) |
| `uname(2)` `domainname` | passed through from the host kernel |
| `uname(2)` overrun | `bail!` → aborts the hypervisor loop with an error rather than spilling into adjacent fields; a `CString` write makes the terminator part of the write |
| `hostname(1)` / `gethostname(3)` | already reports `localhost` — **glibc and musl implement `gethostname()` on `uname(2)`** |
| `domainname(1)` / `getdomainname(3)` | host's value, for the same reason (`uname(2)`) |
| `sethostname(2)` | passed through to the real kernel: `EPERM` unprivileged, or **changes the host's UTS name** if the caller is privileged |
| `setdomainname(2)` | same passthrough hazard |
| `$HOSTNAME` | copied from the host environment (or `"mirage"` fallback) — leaks the host name |
| `/proc/sys/kernel/hostname` | passthrough: reads the host name, writes hit the real kernel |

There is no `gethostname` *syscall* on either supported architecture — the
registry lists it with no number on both (`linux/registry/x86_64.list:128`,
`linux/registry/arm64.list:127`); aarch64 syscall 160 is `uname`. Verified on
this tree:

```
$ mirage -m / -- /usr/bin/hostname
localhost        # guest
$ hostname
workstation       # host
```

So the only new syscall handlers `--hostname`/`--domainname` need are
`sethostname` and `setdomainname`.

## CLI

```bash
mirage --hostname build-01 -m / -- /bin/sh -c 'uname -n'   # build-01
mirage --hostname build-01 -m / -- /usr/bin/hostname      # build-01
mirage --hostname build-01 --domainname lab.example -m / -- uname -a
```

- Long-only; no short flags, so `-h`/`-H` stay out of the way of guest flags
  behind `--`.
- Values are `OsString`: host names are raw bytes, not UTF-8. Validation rejects
  interior NUL bytes and values over 64 bytes (`__NEW_UTS_LEN`).
- Validation in a clap `TypedValueParser` (same pattern as `MountValueParser`
  in `src/app.rs`): reject interior NUL bytes and more than 64 bytes
  (`__NEW_UTS_LEN`, i.e. the 65-byte `utsname` field minus its NUL). Empty is
  legal (the kernel accepts `sethostname("", 0)`), so allow it.
- `--domainname` is optional: absent means "leave the kernel's field alone".
- Library setters (`Mirage::hostname`/`domainname` and `_ref`) assert no
  interior NUL bytes as a documented precondition (`# Panics`). `Bootstrap::new`
  and `Bootstrap::new_in_guest` validate length and NULs again where values
  become tracer state, and the `uname` rewrite keeps its runtime length and NUL
  guards (`bail!`) as defence in depth.

## Data Model

Carry both names on `IdentityConfig` as `OsString` — the raw form the argument
arrives in — and convert to `CString` only where a syscall needs one:

```rust
// src/config/mod.rs
pub struct IdentityConfig {
    // … existing uid/gid fields …
    /// Virtual host name reported by `uname`/`gethostname`. Default:
    /// `"localhost"`.
    pub hostname: OsString,
    /// Virtual NIS domain name reported by `uname`/`getdomainname`.
    /// `None` (the default) leaves the kernel's value untouched.
    pub domainname: Option<OsString>,
}
```

- `from_host()` and `root()` both default `hostname` to `"localhost"` (matching
  today's behaviour) and `domainname` to `None`.
- `src/tracer/process_env.rs`: `ProcessEnvironment.hostname: OsString` and
  `.domainname: Option<OsString>`, seeded from the config in `new()` and cloned
  in `inherit_from()` — so a forked child inherits the name in effect at fork
  time, exactly like a real `fork()` inside a UTS namespace.
- `src/tracer/handle/clone.rs:57` builds an `IdentityConfig` literal by hand for
  the child thread; it must gain both fields to compile. Its values are
  irrelevant in practice (the child's `ProcessEnvironment` comes from
  `inherit_from` and replaces the one built in `TracedThread::new`), but pass
  the parent's for honesty. The literal is already a drift hazard; an
  `IdentityConfig`-shaped helper would be the durable fix (optional cleanup).
- `uname` reads `thread.env.lock()` and converts at that call site:
  `CString::new(hostname.as_bytes())`, bailing on an interior NUL as defence in
  depth (unreachable via validated CLI/library entry points).
  `sethostname`/`setdomainname` mutate the same fields.

The name is *per process*, not per UTS namespace: a sibling that forked earlier
keeps the old name. That matches how the virtual identity already behaves and is
documented as an approximation.

## Syscall Surface

| Syscall | Where | Behaviour |
|---|---|---|
| `uname` (63 / 160) | exit stop | rewrite `nodename` from `env.hostname`; rewrite `domainname` too when `env.domainname` is `Some` |
| `gethostname` / `getdomainname` | — | no syscall on x86_64/aarch64; covered transitively via `uname` |
| `sethostname` (170 / 161) | entry stop, suppress | kernel-shaped validation, store into `env.hostname`, return 0 |
| `setdomainname` (171 / 162) | entry stop, suppress | same shape, store into `env.domainname` |

All three (`sethostname`, `setdomainname`, plus the existing `uname`) must be in
both arch lists of `src/tracer/seccomp.rs`; without that the handlers never run
in seccomp mode. `is_seccomp_traced_syscall` then also covers the
`--no-seccomp` path for free.

### `sethostname` / `setdomainname` semantics

Kernel rules to mirror (`__sys_sethostname` / `__sys_setdomainname`), **in the
kernel's order**:

1. virtual `euid != 0` → `EPERM` (the kernel checks `CAP_SYS_ADMIN` in the UTS
   namespace's user namespace before checking `len`; we approximate that with
   the virtual euid, same rule the `setuid` family already uses)
2. `len < 0 || len > __NEW_UTS_LEN` (64) → `EINVAL`
3. copy from user memory fails → `EFAULT`
4. `len == 0` is legal: the name becomes empty
5. embedded NULs are copied verbatim, but every reader treats the field as a C
   string, so the stored name is truncated at the first NUL

Handler plan (`src/tracer/handle/identity.rs`):

1. `env.virtual_identity.euid != 0` → suppress `EPERM`.
2. `ptr = args[0]`, `len = args[1] as u32 as i32`; `!(0..=64).contains(&len)` → suppress `EINVAL`.
3. `read_bytes(ptr, len)`; memory failure → suppress `EFAULT`.
4. Truncate at the first NUL, `OsString::from_vec(..)`, store.
5. Suppress `Ok(0)`.

Consequence: a guest only sees `sethostname` succeed under `--uid 0` (virtual
root), which is what a real privileged container looks like. Tests must run
both sides of that line.

`unshare(CLONE_NEWUTS)` stays passthrough: a guest may create a real UTS
namespace, but `uname`/`gethostname` keep reporting the virtual name, which is
the coherent outcome for a virtualized environment.

## Environment (`$HOSTNAME`)

`Bootstrap::build_execv_arguments` (`src/tracer/bootstrap.rs:1287`) currently
seeds `HOSTNAME` from the host environment with `"mirage"` as fallback. Change
both:

- the value is always the virtual host name, never the host's environment
  value, so `echo $HOSTNAME` agrees with `uname -n`;
- the fallback string becomes `"localhost"`, matching the default name (the
  `"mirage"` literal disappears);
- precedence: explicit `-e HOSTNAME=...` still wins (the `-e` loop runs after
  the defaults), and `--keep-env`'s host copy is likewise overridden;
- the value is raw bytes: `OsStr::from_bytes(hostname.as_bytes())` /
  `hostname.clone()`;
- signature grows a `hostname: &OsStr` parameter; both call sites (the
  `Bootstrap` path and the in-guest closure path) have the identity at hand.
- `sethostname` cannot retroactively change an already-exec'd child's
  environment; documented, not fixed.

No `$DOMAINNAME` is seeded: the kernel does not set one, and nothing in the
guest's default environment depends on it.

## Public API

- `Mirage::hostname(impl Into<OsString>)` + `hostname_ref(impl AsRef<OsStr>)`
  and `Mirage::domainname(..)` + `domainname_ref(..)`, per the string-parameter
  contract in the root `AGENTS.md`; they set the `IdentityConfig` fields, with
  conversion at the boundary.
- `Bootstrap::new` validates the stored values (≤ 64 bytes) and returns an
  `anyhow` error, so the library path cannot inject an over-budget name.
- Gauntlet: `Command::hostname(..)` / `hostname_ref(..)` and the `domainname`
  pair, threaded like `uid`/`gid` through `build_args`
  (`--hostname <name>` / `--domainname <name>`) and `build_mirage`.

## Phases

**Phase 1 — plumbing, no new syscalls.** `IdentityConfig.hostname` (default
`"localhost"`) + `domainname` (`None`), `ProcessEnvironment` fields +
`inherit_from`, `clone.rs` literal, `uname` reads them (domainname only when
`Some`), `--hostname`/`--domainname` + parser + `build_identity`,
`Mirage`/`Command` accessors, `$HOSTNAME` seeding. After this, `uname -n`,
`hostname`, `domainname` (net-tools, via `getdomainname(3)`) and `$HOSTNAME`
follow the flags, while `set*name` is still passthrough.

**Phase 2 — `sethostname` / `setdomainname`.** Handlers as above,
`Sysnr::sethostname` / `Sysnr::setdomainname` in both seccomp lists,
`AGENTS.md` rows (`src/tracer/AGENTS.md` handler table).

**Phase 3 — tests.** See below; includes extending the byte-level
`test_uname_nodename_field_terminated` with a short virtual name so its
NUL-termination assertion is *positive* (a 1-byte name puts the terminator on a
byte the kernel wrote from the real host name, e.g. `workstation` → `nodename[1] == 0`
can only hold if we wrote the NUL).

**Phase 4 — docs.** Root `AGENTS.md` (CLI/API mention), `src/tracer/AGENTS.md`,
`test-harness/gauntlet/AGENTS.md`, `tests/AGENTS.md`. (The `TODO.md` entry for
`/proc/sys/kernel/hostname` is already in place.)

## Tests

Unit:

- CLI parser: 0, 64, 65 bytes; non-UTF-8 value; default hostname is
  `"localhost"` and default domainname is `None`.
- `IdentityConfig::from_host()`/`root()` carry the defaults.
- `ProcessEnvironment::new` seeds both; `inherit_from` copies both.
- `build_execv_arguments`: virtual name lands in `HOSTNAME`; a host `HOSTNAME`
  is ignored; explicit `-e HOSTNAME=` wins; the fallback is `"localhost"`.

E2E (gauntlet matrix, binary + library):

- `uname -n` / `uname -a` / `hostname` report `--hostname` (this is the
  `gethostname` coverage — it rides `uname`).
- `domainname` (net-tools, via `getdomainname(3)`) reports `--domainname`, and
  passes through the host's value when the flag is absent. (Coreutils `uname`
  has no `-d`; `uname -a` never prints the sixth field.)
- `$HOSTNAME` equals `uname -n` in the same guest, and the host name never
  leaks into it.
- guest `sethostname("renamed")` under default uid fails `EPERM`; under
  `--uid 0` it succeeds, after which `uname -n`, `gethostname()` and a *new*
  child's `$HOSTNAME` agree, and a forked child inherits the rename.
- over-long or negative length to `sethostname`/`setdomainname` → `EINVAL`
  under virtual root (`EPERM` wins over `EINVAL` for a non-root guest, matching
  kernel order).
- over-long `--hostname`/`--domainname` is rejected at argv (CLI) and by
  `Bootstrap::new` (library).
- byte-level: nodename field is exactly name + NUL with the tail as the kernel
  wrote it, for a short name (positive terminator check) and for a 64-byte name
  (field exactly full); domainname field likewise when virtualized.
- `--hostname` still applies for `case_8_host_overlay_bpf_off` (`--no-seccomp`).

## Known Gaps (documented, not fixed here)

- `/proc/sys/kernel/hostname` (and `domainname`) still show the host's name and
  reject writes. Fixing it needs a synthetic VFS file — same machinery as
  `/proc/self/fd` synthesis — which is a separate change; tracked in `TODO.md`.
- `sethostname` from one process is invisible to siblings forked earlier.
- A guest that reads the name through a surface we do not virtualize (e.g. a
  raw `stat` of `/proc/sys/kernel/hostname`) sees host truth.

## Resolved Questions

1. **Storage type** — `OsString` on `IdentityConfig`, converted to `CString` at
   the syscall call site. *(operator)*
2. **`sethostname` permissions** — follow the kernel: `EPERM` when the virtual
   `euid != 0`. *(operator)*
3. **`setdomainname`/`domainname`** — virtualize the sixth `utsname` field, opt
   in with `--domainname`. *(operator)*
4. **`/proc/sys/kernel/hostname`** — follow-up; add a `TODO.md` entry rather
   than a synthetic VFS file here. *(operator)*
5. **`$HOSTNAME`** — override from the virtual name; explicit `-e` still wins.
   *(operator)*
6. **Default name** — keep `"localhost"`, and change the `$HOSTNAME` fallback
   from `"mirage"` to `"localhost"` so the surfaces agree. *(operator)*
