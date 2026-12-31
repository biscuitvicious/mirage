#!/usr/bin/env python3
"""Run a command and dump process-tree /proc + gdb diagnostics on hang.

Usage:
    run-with-hang-dump.py --idle-timeout SECS --total-timeout SECS -- <cmd> [args...]

Forwards stdout and stderr unbuffered in real time. If no output arrives for
`--idle-timeout` seconds or total runtime reaches `--total-timeout` seconds,
prints the descendant process tree, per-thread /proc state/wchan/kernel stack,
open file descriptors, and gdb backtraces for non-zombie untraced processes
(leaves first), then terminates the process tree and exits with code 124.
"""

from __future__ import annotations

import argparse
import os
import selectors
import shutil
import signal
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

STATUS_KEYS = (
    "Name:",
    "State:",
    "Pid:",
    "Tgid:",
    "PPid:",
    "TracerPid:",
    "Threads:",
    "SigPnd:",
    "ShdPnd:",
    "SigBlk:",
)
MAX_FDS_PER_PID = 128
MAX_GDB_PIDS = 6
GDB_TIMEOUT_SECS = 20
HANG_EXIT_CODE = 124


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        try:
            written = os.write(fd, view)
        except InterruptedError:
            continue
        except OSError:
            break
        view = view[written:]


def log(msg: str) -> None:
    write_all(sys.stderr.fileno(), (msg + "\n").encode("utf-8", errors="replace"))


def read_proc_ppids() -> dict[int, tuple[int, str]]:
    """Return {pid: (ppid, comm)} from /proc/<pid>/stat."""
    result: dict[int, tuple[int, str]] = {}
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat_text = Path(entry.path, "stat").read_text(errors="replace")
            rparen = stat_text.rfind(")")
            lparen = stat_text.find("(")
            if lparen < 0 or rparen < lparen:
                continue
            comm = stat_text[lparen + 1 : rparen]
            after = stat_text[rparen + 2 :].split()
            if len(after) >= 2:
                result[pid] = (int(after[1]), comm)
        except OSError:
            continue
    return result


def collect_tree(root_pid: int) -> list[tuple[int, int, str]]:
    """Return descendant (pid, depth, comm) rooted at root_pid, BFS order."""
    ppid_map = read_proc_ppids()
    children: dict[int, list[int]] = defaultdict(list)
    for pid, (ppid, _) in ppid_map.items():
        children[ppid].append(pid)

    tree: list[tuple[int, int, str]] = []
    seen: set[int] = set()
    queue: list[tuple[int, int]] = [(root_pid, 0)]
    while queue:
        pid, depth = queue.pop(0)
        if pid in seen:
            continue
        seen.add(pid)
        comm = ppid_map.get(pid, (-1, "?"))[1]
        tree.append((pid, depth, comm))
        for child in sorted(children.get(pid, ())):
            queue.append((child, depth + 1))
    return tree


def parse_status(path: Path) -> dict[str, str]:
    info: dict[str, str] = {}
    try:
        for line in path.read_text(errors="replace").splitlines():
            for key in STATUS_KEYS:
                if line.startswith(key):
                    info[key[:-1]] = line[len(key) :].strip()
                    break
    except OSError:
        pass
    return info


def can_sudo_noninteractive() -> bool:
    if os.geteuid() == 0:
        return False
    if shutil.which("sudo") is None:
        return False
    try:
        rc = subprocess.run(
            ["sudo", "-n", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).returncode
        return rc == 0
    except (OSError, subprocess.SubprocessError):
        return False


def read_kernel_stack(stack_path: Path, use_sudo: bool) -> str | None:
    try:
        text = stack_path.read_text(errors="replace").strip()
        return text or None
    except PermissionError:
        if not use_sudo:
            return None
    except OSError:
        return None
    try:
        res = subprocess.run(
            ["sudo", "-n", "cat", str(stack_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="replace",
            timeout=5,
        )
        if res.returncode == 0:
            text = res.stdout.strip()
            return text or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def dump_process_tree(root_pid: int, idle_secs: float, elapsed_secs: float) -> None:
    log("")
    log(
        f"=== HANG DETECTED (idle={idle_secs:.1f}s, elapsed={elapsed_secs:.1f}s, "
        f"root_pid={root_pid}) ==="
    )

    tree = collect_tree(root_pid)
    pids = [pid for pid, _, _ in tree]
    use_sudo = can_sudo_noninteractive()

    if pids:
        log("--- ps snapshot ---")
        try:
            ps_out = subprocess.run(
                [
                    "ps",
                    "-o",
                    "pid,ppid,pgid,stat,wchan:24,comm,args",
                    "-p",
                    ",".join(str(p) for p in pids),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=10,
            ).stdout
            for line in ps_out.rstrip().splitlines():
                log(line)
        except (OSError, subprocess.SubprocessError) as e:
            log(f"(ps failed: {e})")

    gdb_candidates: list[tuple[int, int, str]] = []
    for pid, depth, comm in tree:
        proc_dir = Path("/proc", str(pid))
        status = parse_status(proc_dir / "status")
        if not status:
            log(f"--- PID {pid} ({comm}) [already exited] ---")
            continue

        summary = " ".join(f"{k[:-1]}={status[k[:-1]]}" for k in STATUS_KEYS if k[:-1] in status)
        log(f"--- PID {pid} ({comm}, depth={depth}): {summary} ---")

        state = status.get("State", "")
        tracer_pid = status.get("TracerPid", "0")
        if not state.startswith("Z") and tracer_pid == "0":
            gdb_candidates.append((depth, pid, comm))

        # Per-thread state, wchan, and kernel stack.
        task_dir = proc_dir / "task"
        try:
            tids = sorted(int(e.name) for e in os.scandir(task_dir) if e.name.isdigit())
        except OSError:
            tids = []
        for tid in tids:
            tdir = task_dir / str(tid)
            tstat = parse_status(tdir / "status")
            try:
                wchan = (tdir / "wchan").read_text(errors="replace").strip()
            except OSError:
                wchan = "?"
            t_name = tstat.get("Name", "?")
            t_state = tstat.get("State", "?")
            t_tracer = tstat.get("TracerPid", "?")
            log(f"  TID {tid} ({t_name}): State={t_state} TracerPid={t_tracer} wchan={wchan}")
            kstack = read_kernel_stack(tdir / "stack", use_sudo)
            if kstack:
                for sline in kstack.splitlines()[:12]:
                    log(f"    kstack: {sline}")

        # Open file descriptors (capped per PID so logs stay readable).
        fd_dir = proc_dir / "fd"
        try:
            fds = sorted(int(e.name) for e in os.scandir(fd_dir) if e.name.isdigit())
            log(f"  FDs ({len(fds)} total):")
            for fd in fds[:MAX_FDS_PER_PID]:
                try:
                    target = os.readlink(fd_dir / str(fd))
                except OSError as e:
                    target = f"<{e.strerror}>"
                log(f"    {fd} -> {target}")
            if len(fds) > MAX_FDS_PER_PID:
                log(f"    ... ({len(fds) - MAX_FDS_PER_PID} more FDs omitted)")
        except OSError as e:
            log(f"  FDs: <unreadable: {e}>")

    gdb_path = shutil.which("gdb")
    if gdb_path is None:
        log("--- gdb not installed; skipping userspace backtraces ---")
        log("=== END HANG DUMP ===")
        return

    # Prefer deepest leaf processes first, and non-cargo processes before cargo.
    gdb_candidates.sort(key=lambda item: (item[2] == "cargo", -item[0], item[1]))
    gdb_prefix = ["sudo", "-n", gdb_path] if use_sudo else [gdb_path]
    for depth, pid, comm in gdb_candidates[:MAX_GDB_PIDS]:
        log(f"--- gdb bt for PID {pid} ({comm}, depth={depth}) ---")
        try:
            res = subprocess.run(
                [
                    *gdb_prefix,
                    "-batch",
                    "-p",
                    str(pid),
                    "-ex",
                    "thread apply all bt 30",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=GDB_TIMEOUT_SECS,
            )
            for line in res.stdout.rstrip().splitlines():
                log(line)
        except subprocess.TimeoutExpired:
            log(f"(gdb timed out after {GDB_TIMEOUT_SECS}s on PID {pid})")
        except OSError as e:
            log(f"(gdb failed on PID {pid}: {e})")

    if len(gdb_candidates) > MAX_GDB_PIDS:
        skipped = [f"{pid}({comm})" for _, pid, comm in gdb_candidates[MAX_GDB_PIDS:]]
        log(f"--- gdb skipped {len(skipped)} additional PID(s): {', '.join(skipped)} ---")

    log("=== END HANG DUMP ===")


def terminate_tree(root_pid: int, proc: subprocess.Popen[bytes]) -> None:
    tree = collect_tree(root_pid)
    all_pids = {pid for pid, _, _ in tree} | {root_pid}

    def send_sig(sig: int) -> None:
        try:
            os.killpg(root_pid, sig)
        except OSError:
            pass
        for pid in all_pids:
            try:
                os.kill(pid, sig)
            except OSError:
                pass

    send_sig(signal.SIGTERM)
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        time.sleep(0.1)

    if proc.poll() is None:
        send_sig(signal.SIGKILL)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    else:
        # Ensure detached descendants are gone too.
        send_sig(signal.SIGKILL)


def parse_args(argv: list[str]) -> argparse.Namespace:
    if "--" in argv:
        split = argv.index("--")
        opt_argv, cmd = argv[:split], argv[split + 1 :]
    else:
        opt_argv, cmd = argv, []

    parser = argparse.ArgumentParser(
        description="Run a command and dump /proc + gdb diagnostics on hang."
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        required=True,
        help="Seconds with no stdout/stderr output before declaring a hang.",
    )
    parser.add_argument(
        "--total-timeout",
        type=float,
        required=True,
        help="Maximum total wall-clock runtime in seconds before declaring a hang.",
    )
    args = parser.parse_args(opt_argv)
    if not cmd:
        parser.error("missing command after '--'")
    if args.idle_timeout <= 0 or args.total_timeout <= 0:
        parser.error("timeouts must be positive")
    args.cmd = cmd
    return args


def main() -> int:
    args = parse_args(sys.argv[1:])

    start_time = time.monotonic()
    last_output = start_time

    proc = subprocess.Popen(
        args.cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        bufsize=0,
    )
    assert proc.stdout is not None and proc.stderr is not None

    sel = selectors.DefaultSelector()
    sel.register(proc.stdout.fileno(), selectors.EVENT_READ, sys.stdout.fileno())
    sel.register(proc.stderr.fileno(), selectors.EVENT_READ, sys.stderr.fileno())
    os.set_blocking(proc.stdout.fileno(), False)
    os.set_blocking(proc.stderr.fileno(), False)

    try:
        while sel.get_map():
            now = time.monotonic()
            idle_rem = args.idle_timeout - (now - last_output)
            total_rem = args.total_timeout - (now - start_time)
            timeout = min(idle_rem, total_rem)
            if timeout <= 0:
                dump_process_tree(proc.pid, now - last_output, now - start_time)
                terminate_tree(proc.pid, proc)
                return HANG_EXIT_CODE

            events = sel.select(timeout=min(timeout, 1.0))
            for key, _ in events:
                src_fd: int = key.fd
                dst_fd: int = key.data
                try:
                    chunk = os.read(src_fd, 65536)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(src_fd)
                    continue
                if not chunk:
                    sel.unregister(src_fd)
                    continue
                last_output = time.monotonic()
                write_all(dst_fd, chunk)

        rc = proc.wait()
        if rc < 0:
            return 128 + (-rc)
        return rc
    finally:
        sel.close()
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()


if __name__ == "__main__":
    raise SystemExit(main())
