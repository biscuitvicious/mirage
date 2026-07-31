# Known Limitations

## Backwards-Mapping Host Paths

Mirage's guest sees a virtualized filesystem: guest paths are rewritten to host
paths through a VFS mount stack before a syscall reaches the host kernel, and
host responses (return values, `readlink` output, `getcwd` data) are rewritten
back into guest-namespace strings.

Most of the time this is a *forward* mapping problem — the tracer sees the guest
path as a syscall argument and resolves it through the mount stack to a host
path. But some situations present only a **host path with no guest path known**:
an inherited file descriptor, the process's original working directory, a `/proc`
magic link. Recovering the guest path from a host path alone requires
*backwards mapping* (`try_mask_host_path`, `src/tracer/vfs/resolve.rs:453`), and
that is fundamentally heuristic.

### The backwards-mapping algorithm

`try_mask_host_path(host_path)` iterates the mount stack newest-first. For each
mount it asks `try_unmap_host_path` for a candidate guest path whose host prefix
matches the given path. That candidate is then validated by **round-trip
closure**: the candidate is resolved forward through the VFS (`vfs.resolve`)
and the resulting host path is unmapped again — it must come back to the same
candidate, and through the *same* mount (`resolve.rs:476`). Only then is it
accepted. `mask_host_path` falls back to the raw (normalized) host path when no
candidate passes.

The round-trip check exists because the mount stack is shadow-based: `find_mount`
returns the **newest push that matches** (`mount.rs:1011`, no depth preference),
mimicking Linux kernel mount shadowing. A same-filesystem check alone produces
false positives — e.g. an overlay lower-layer candidate shadowed by a deeper
mount whose host backing is a prefix sub-path can unmap to a *different* guest
path while still returning `Some`. The round-trip comparison rejects those.

### Where backwards mapping is still used (and why it's tolerable)

Bootstrap is the only phase where guest paths are genuinely unknowable: the
parent process opened files and chose a cwd *before* Mirage existed, so only
host names are available. Both call sites are therefore bootstrap-time:

- **Guest working directory** — `resolve_guest_workdir` (`resolve.rs:501`) maps
  the bootstrap host cwd, honoring an optional `--workdir` argument.
- **Inherited file descriptors** — `populate_initial_fds` (`bootstrap.rs:867`)
  snapshots every inheritable path FD (including stdio) and records its guest
  name so `/proc/self/fd/N` stays virtualized.

This is tolerable for three reasons:

1. The mount table is **static** for the lifetime of the tracee — guests are
   denied `mount`/`umount2` (`EPERM`), so a mask computed at bootstrap can never
   go stale.
2. Bootstrap is **single-threaded** and happens before user code runs; there is
   no interleaving with guest activity to desynchronize state.
3. The result is **cached forever** in `env.fd_paths` / `env.cwd` — masking
   happens once per unknown, never in the hot path.

### The fundamental limitation

Backwards mapping cannot distinguish a guest-namespace string from a host path.
A host path does not *uniquely* identify a guest path — or any guest path at
all. The following can never be overcome by a better heuristic:

- **No guest name exists.** A file opened (or read via `/proc/self/fd/N`) from a
  host path that is not visible through any mount — outside every bind/overlay,
  or whiteouted/deleted so the candidate no longer resolves — has *no* valid
  guest representation. The only option is leaking the raw host path into the
  guest namespace as a fallback.
- **The mapping is not a function.** The same host path can be bound into
  several guest locations, or produced by several layer combinations of an
  overlay. Backwards mapping must pick one (newest push wins) and cannot know
  which one the guest actually used. Forward tracking knows; backwards mapping
  guesses.
- **The guest namespace has no memory of host strings.** A guest-created
  symlink with a host-absolute target, or a backup/projection whose symlinks
  point into mount backings (e.g. `etc/apk` → `/var/lib/apk/...`), stores a
  string that is meaningless in the guest namespace. Payloads are treated as
  guest-namespace strings verbatim (`path.rs` "literal string payload"), so such
  links point at the wrong (or a non-existent) guest location.
- **Identity mounts are opaque.** `/proc`, `/dev`, `/sys` punch through a root
  jail as identity mounts; their guest path *equals* their host path, so a host
  string like `/proc/<pid>/fd/5` maps trivially — but the file behind that
  magic link may itself be virtualized, and that fact is invisible to the
  backwards mapper.
- **Deletion erases the guest path.** If a guest deletes a file that was
  copied up to the overlay upper layer, the mount-point-relative guest path no
  longer resolves; any later backwards map of the upper-layer host path fails
  round-trip closure and degrades to the raw host path.

### What works (the forward-tracking strategy)

Because backwards mapping is only sound at bootstrap, everything else tracks
guest paths **forward**, so the mapper is never consulted at runtime:

- `env.fd_paths` (`process_env.rs:39`) — recorded at `open`/`openat`/`creat`/
  `dup`/`dup2`/`dup3`/`fcntl(F_DUPFD)` and at bootstrap; `/proc/self/fd/N`
  readlinks are synthesized from it.
- `env.exe_guest_path` (`process_env.rs:43`) — recorded at exec entry and
  committed to the environment at the `PTRACE_EVENT_EXEC` stop, *before* the
  syscall state resets; `/proc/self/exe` readlinks come from it.
- Symlink payloads are guest-namespace strings, stored verbatim and resolved
  forward against the link's guest parent / as an absolute guest path.
- Bootstrap-time unknowns are masked exactly once and cached.

In practice this means: files the guest opens, paths it execs, symlinks it
creates, its cwd, and inherited FDs whose targets are still visible all
round-trip correctly. The visible failure cases are the fundamental ones above —
a readlink on an FD opened by the *parent* before Mirage started whose file has
since been deleted or shadowed reveals the host path, and host-absolute symlinks
in imported content do not virtualize.
