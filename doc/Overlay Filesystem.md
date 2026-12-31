# Overlay Filesystem

The layer rules for `Overlay` mounts in Mirage's VFS. Every behavior below is
established by unit tests in `src/tracer/vfs/tests/overlay_layers.rs` (the
scenario series) and `src/tracer/vfs/tests/mode.rs` (access-mode control);
the e2e equivalents live in `crates/mirage/tests/e2e/overlay.rs`.

## The model

A layer is either:

| Kind | Access mode | Role |
|------|-------------|------|
| `Lower` | `ReadOnly` (frozen) | Read-only base. Never receives writes or copy-ups. |
| `Upper` | `ReadWrite` (live) | Captures all mutations and copy-ups. |

A layer's **kind *is* its access mode** — there is no separate mode state.
`freeze()` reclassifies `Upper → Lower`; `thaw()` reclassifies
`Lower → Upper`; `mode(m)` sets the kind. Nothing else changes.

Layers are ordered **bottom → top** in `OverlayFilesystem::layers` (the last
element is the top). The notation used throughout this document is
bottom-to-top: `LH` = lower on the bottom, upper on top (the standard
overlay); `HLH` = upper, lower, upper.

## The one rule: the segment rule

> **Each upper captures all read-only layers directly beneath it until the
> next upper — 0 or more — and is the CoW (copy-up) target for that entire
> segment.**

That is the *only* rule needed to determine all precedence and behavior:

- **Reads**: top-down shadowing across *all* layers — the topmost layer
  containing a name wins, regardless of kind.
- **Writes to a file in a live upper**: in place, in that layer.
- **Writes to a file in a read-only layer** (a `Lower`, or a frozen
  `Upper`): copy-up to the *first* live upper strictly above it — its
  segment's upper. If no live upper is above it, the layer is
  **uncaptured**: writes `EROFS`.
- **New files** (in no layer): created in the topmost live upper.

Examples, bottom-to-top:

| Stack | Segment structure | Behavior |
|-------|-------------------|----------|
| `L` | one uncaptured lower | reads work; writes `EROFS` |
| `H` | one bare upper (0 lowers) | everything writable in place |
| `LL` | two uncaptured lowers | topmost lower shadows; writes `EROFS` |
| `LH` | H captures L | copy-up from L to H on write |
| `LLH` | H captures both | copy-up from the *topmost* lower holding the file |
| `LLLHLH` | U1 captures L1,L2; U2 captures L3 | copy-up from L1/L2 → U1; from L3 → U2 |
| `HL` | bare upper below an uncaptured lower | lower-resident writes `EROFS`; upper-resident writes in place; new files → the upper |
| `HLH` | bottom upper (bare); top upper captures the middle lower | middle-lower writes copy up to the **top** upper, never the bottom |

## How the resolve walk implements it

`resolve_layer_stack` walks in two tiers:

1. **The top upper's subtree** — walked with priority at every component
   (it shadows everything below).
2. **Everything else, top → bottom** — lowers, frozen (snapshotted) layers,
   **and non-top uppers**. A file found here is live and writable *in place*
   if its layer is an `Upper`; otherwise it is read-only and copy-up targets
   the first live upper at-or-above it (the segment rule).

Files in a live non-top upper are therefore always visible and writable —
`HLH`/`LLHLH`-style stacks work for reads, in-place writes, and deletes.
Freezing a middle upper absorbs its segment into the segment of the next
upper above it (or leaves it uncaptured → `EROFS`); copy-ups then flow past
the frozen layer to the next live upper, and the frozen layer's contents are
never modified.

Whiteouts (`.wh.<name>`) and opaque directories (`.wh..wh..opq`) are honored
at **any depth** — including in frozen layers from previous sessions — with
the walk deferring to live layers above them (resurrection). A frozen layer's
whiteout masks the layers below it; an opaque dir in a frozen layer sets a
*floor* below which resolution never descends.

## Access-mode control

Three methods on `Filesystem` (and on `OverlayFilesystem::layers[i]`):

```rust
fs.set_mode(AccessMode::ReadOnly);  // or .freeze() — seal against mutations
fs.set_mode(AccessMode::ReadWrite); // or .thaw() — re-open
fs.mode();                          // getter: aggregate, ReadWrite iff any layer is live
```

- **Filesystem level** applies to *every* layer (`set_mode(ReadWrite)` on a
  mixed stack flips the frozen layers too). The filesystem is writable iff
  any layer is live.
- **Layer level** (`overlay.layers[i].freeze()`) reclassifies that layer
  only — freeze the top of `LH` → `LL`; thaw it → `LH` again. The layer
  drill-down requires `as_any_mut().downcast_mut::<OverlayFilesystem>()`.
- **Setting the mode a layer/mount already has is a no-op** — no
  reclassification, no state change, and (at the VFS accessor level) no cache
  invalidation.
- **Atomicity**: the hypervisor is strictly single-threaded, so `&mut self`
  guarantees a flip never interleaves with an in-flight resolution. The mode
  is a single field — when the VFS becomes shared (multi-threaded
  multi-guest), the flip becomes a single atomic store; the contract is
  unchanged.

### Cache invalidation

A mode flip changes no host mtimes, so cached resolutions — including
copy-up plans — stay valid by fingerprint but stale in semantics (a stale
copy-up could commit *into a frozen layer*). Use the cache-safe VFS
accessors:

```rust
vfs.freeze_mount("/work")?;  // freeze + clear_cache
vfs.thaw_mount("/work")?;
vfs.set_mount_mode("/work", AccessMode::ReadOnly)?;
```

Layer-level drill-downs and raw trait methods require an explicit
`vfs.clear_cache()` after the change (the same convention as
`MountStack::push_last`/`remove_last`).
