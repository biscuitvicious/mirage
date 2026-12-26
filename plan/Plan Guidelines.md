# Plan Guidelines — Authoring Engineering Plans

This document defines the canonical structure, formatting, and discipline for engineering and architectural plan documents in the `mirage` repository.

---

## Plan Structure & Requirements

Every plan document in `plan/` follows this structure:

### 1. Roadmap & Status at the Top
- Place a **Roadmap & Status** section directly after the title. It serves as both the live status dashboard and the clickable Table of Contents — each **Step** is an **Action** or an **Experiment**, listed in execution order with a status checkbox and a clickable Markdown link to its section anchor (e.g., `- [ ] **Step 1 (Action)** — [Tighten screws, check stability](#step-1-action--tighten-screws-check-stability)`).
- **Do not** list separate "Check" or "Evaluation" steps — checks are implied by every Action, and evaluations are implied by every Experiment. Record only their outcomes.

#### Status markers

Step checkboxes use three states:

- `- [ ]` — not started.
- `- [·]` — **in progress** (center dot, U+00B7; copy it from here — it is not typeable on most keyboards). Applied when work has begun but has not yet completed review.
- `- [x]` — **complete**.
  - For an **Action**: work is done *and reviewed* — never merely "code written".
  - For an **Experiment**: probe and evaluation are complete and folded back into the plan. Append a compact inline verdict tag (e.g., `*(promoted → Step 5)*`, `*(pivoted → Step 3)*`, or `*(dropped)*`) so the roadmap stays scannable.

#### Checkoff & signoff discipline (Actions)

- An Action step is marked `[x]` **only after review, just before committing** (per the repository's commit policy in [`AGENTS.md`](../AGENTS.md)). Normally that review is the human's review of the change and its test results.
- If the user has instructed the agent to commit automatically, the agent may mark the Action `[x]` after completing its own code-review sweep and verifying `./scripts/check-all-the-things --pre-commit` passes cleanly.
- Even when explicitly asked to auto-commit, the agent must **highlight anything suspicious and pause for review** rather than commit a questionable change. Questionable changes always require human review and signoff.
- While work is underway (implemented but not yet reviewed/committed), the step keeps the `- [·]` marker.

### 2. Executive Summary
- A concise summary explaining:
  - What the plan achieves.
  - The core problem or limitation being addressed.
  - The invariants and architectural principles governing the solution.

### 3. Living Truth Table (Recommended for Semantic / Compatibility Plans)
- For plans governing syscall semantics, path resolution, overlay/whiteout rules, or errno/flag matrices, include a compact table of concrete inputs with expected Linux kernel outcomes directly after the Executive Summary.
- Every Experiment and Action evaluates against this table and appends newly discovered edge cases from audits or E2E runs.

### 4. Steps: Actions vs. Experiments

Each step has a dedicated heading matching its anchor in **Roadmap & Status**. Plans interleave two step types reflecting confidence level:

#### Actions (High Confidence — Committed Deliverables)
- Concrete engineering tasks whose design and expected outcome are already established.
- Specify the affected modules/files, the exact data structures, algorithms, or invariants to implement, and any non-obvious constraints.
- **Implied checks**: Every Action implicitly carries full repository verification — test-first (failing tests verified red for the expected reason before fixing) unit and Gauntlet E2E tests, AGENTS.md sync for touched subsystems, and `./scripts/check-all-the-things --pre-commit`. Do not spell out boilerplate check steps in the plan; record only the check outcome (e.g., affected targets, unexpected findings) once executed.
- Actions may motivate plan updates if a check reveals a surprise, though this is not expected.

#### Experiments (Varying Confidence — Empirical Probes)
- Exploratory probes for ideas, performance optimizations, or structural hypotheses that need empirical validation before earning production code.
- **Strip implementation chaff**: Do *not* specify helper names, struct layouts, or line-by-line blueprints inside an Experiment, and do *not* run full verification ceremony (`./scripts/check-all-the-things --pre-commit`, exhaustive unit tests, formatting) during probes. Keep Experiments lean with four fields:
  1. **Hypothesis**: 1–2 sentences stating the mechanism and expected effect.
  2. **Falsifier**: The concrete failure mode or regression that would disprove or reshape the idea.
  3. **Competing Variants**: 2–3 contrasting mechanisms to pit head-to-head on the same benchmark or test matrix (avoid testing a single pre-baked heuristic in isolation).
  4. **Probe**: How to compare variants cheaply via uncommitted prototypes against targeted tests or benchmarks.
- **Clean working tree before probing (advisory)**: Before launching an Experiment, prefer a clean working tree (commit finished work, stage plan edits out of the way, or stash as appropriate — use judgment). A clean baseline makes rollback trivial (`git checkout -- ...`) and makes `git diff` inspection unambiguous.
- **Implied evaluation & plan rewrite**: Every Experiment implicitly ends with a concrete evaluation reporting **Wins / Regressions / Surprises** and folding findings back into the plan. Record a compact **Result** block (verdict: `Promote → Step N (Action)`, `Pivot`, or `Drop`; concrete measurements or test cases; and the invariant learned — never prose diaries).
- **Full license to rewrite, mutate, or spawn sub-plans**: A plan is a living document. Experiments are expected to rewrite downstream sections — and may do so arbitrarily at the agent's discretion: promoting winners into Actions, merging or re-rooting remaining Experiments, mutating the plan's scope or direction completely, dissolving the plan if the premise proves unnecessary, or spawning separate sub-plans in `plan/` to capture out-of-scope discoveries surfaced along the way. Whenever a rewrite changes direction meaningfully, highlight what shifted and why for the reviewer. The plan converges when every Experiment is resolved and replaced by high-confidence Action(s) (or cleanly retired).

### 5. Historical Plan Archive & Lifecycle
- **Active Plans:** Work-in-progress or deferred architectural plans reside directly in `plan/`.
- **Completed Plans:** When a plan is fully executed, move it to `plan/done/<Plan Name>.md` using `git mv` to maintain a permanent historical log of architectural decisions and milestones.
- **Status Tracking:** List every document in `plan/` (active or done) in the **Plan Document Status** table inside [`TODO.md`](../TODO.md). When moving a plan to `plan/done/`, update its entry in `TODO.md` and any references in other `.md` files to include the `done/` prefix.

---

## Domain Principles — Linux Kernel Fidelity & VFS Integrity

Decisions in `mirage`'s tracer, syscall handlers, and VFS/CoW overlay operate under two governing principles:

1. **Linux kernel fidelity is paramount**: Correctness in terms of fidelity with Linux kernel behavior typically trumps any other concerns (performance, complexity, etc.). Fidelity is measured as the closest approximation of what the Linux kernel would *actually* do *if the view Mirage presents to the guest were actually real*. There may be several correct answers to what the Linux kernel would do, and there may be cases where it is inherently correct to reply in a *different* way because of the nature of running in a virtualized environment, but those should be rare.
2. **CoW & data-integrity first**: Never silently corrupt or mutate a read-only lower layer, never silently drop guest data (e.g., on rename, whiteout, or pipe streaming), and never crash the hypervisor or SIGKILL a guest on recoverable guest errors (`EFAULT`, `EBADF`, `EINVAL`, `ELOOP`, `ENOEXEC`) when the kernel would return an errno.
