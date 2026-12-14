#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Regression harness for L3 --work-dir sentinel preservation and zero bare Python assert.

Verifies:
  1. Zero Python AST `assert` statements exist anywhere in the repository so `python3 -O`
     can never silently disable test or build-gate invariants (P2-02).
  2. Each L3 E2E script treats `--work-dir` strictly as a parent directory, creates an
     isolated per-run temporary subdirectory, leaves pre-existing sentinel files and nested
     directories byte-for-byte and inode-for-inode intact, removes only its own temp subdir,
     and refuses non-directory `--work-dir` targets without deleting them (ALL-P0-22).
  3. All provided L3 suites pass identically under both `python3 -B` and `python3 -O -B`.
"""
from __future__ import annotations

import argparse
import ast
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

SKIP_DIRS = {".git", ".build_tmp", "build", "__pycache__", ".pytest_cache"}


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def verify_zero_bare_asserts(repo_root: Path) -> int:
    scanned = 0
    offenders: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            if not fn.endswith(".py"):
                continue
            p = Path(dirpath) / fn
            scanned += 1
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Assert):
                    offenders.append(f"{p.relative_to(repo_root)}:{node.lineno}")
    check(not offenders, f"Bare Python assert statements found (unsafe under -O): {offenders}")
    return scanned


def run_sentinel_case(
    name: str,
    script: Path,
    extra_args: list[str],
    expected_marker: str,
    subdir_prefix: str,
    work_parent: Path,
    opt_o: bool,
) -> None:
    case_dir = Path(tempfile.mkdtemp(prefix=f"sentinel_{name}_", dir=str(work_parent)))
    try:
        target_dir = case_dir / "caller_existing_workdir"
        target_dir.mkdir(parents=True, exist_ok=True)
        sentinel = target_dir / "DO_NOT_DELETE_SENTINEL.txt"
        nested_dir = target_dir / "existing_subdir"
        nested_dir.mkdir(parents=True, exist_ok=True)
        nested_file = nested_dir / "nested_sentinel.txt"

        s_bytes = f"sentinel-{name}-optO={int(opt_o)}\n".encode("ascii")
        n_bytes = f"nested-{name}-optO={int(opt_o)}\n".encode("ascii")
        sentinel.write_bytes(s_bytes)
        nested_file.write_bytes(n_bytes)

        dir_stat_before = (target_dir.stat().st_dev, target_dir.stat().st_ino)
        s_stat_before = (sentinel.stat().st_dev, sentinel.stat().st_ino)
        n_stat_before = (nested_file.stat().st_dev, nested_file.stat().st_ino)

        py_flags = ["-O", "-B"] if opt_o else ["-B"]
        cmd = [sys.executable, *py_flags, str(script), *extra_args, "--work-dir", str(target_dir)]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        check(
            proc.returncode == 0 and expected_marker in proc.stdout,
            f"[{name} opt_o={opt_o}] L3 script failed (rc={proc.returncode})\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )

        # Verify caller directory and sentinel files survived completely untouched
        check(target_dir.is_dir(), f"[{name}] caller --work-dir was deleted")
        check(
            (target_dir.stat().st_dev, target_dir.stat().st_ino) == dir_stat_before,
            f"[{name}] caller --work-dir inode changed (deleted and recreated)",
        )
        check(sentinel.is_file() and sentinel.read_bytes() == s_bytes, f"[{name}] sentinel file lost or altered")
        check(
            (sentinel.stat().st_dev, sentinel.stat().st_ino) == s_stat_before,
            f"[{name}] sentinel file inode changed",
        )
        check(
            nested_file.is_file() and nested_file.read_bytes() == n_bytes,
            f"[{name}] nested sentinel file lost or altered",
        )
        check(
            (nested_file.stat().st_dev, nested_file.stat().st_ino) == n_stat_before,
            f"[{name}] nested sentinel file inode changed",
        )
        leftovers = list(target_dir.glob(f"{subdir_prefix}*"))
        check(not leftovers, f"[{name}] leftover temporary subdirs in caller --work-dir: {leftovers}")

        # Verify non-directory --work-dir fails closed without deleting the file
        reg_file = case_dir / "not_a_dir.txt"
        reg_bytes = b"must-not-be-unlinked\n"
        reg_file.write_bytes(reg_bytes)
        bad_cmd = [sys.executable, *py_flags, str(script), *extra_args, "--work-dir", str(reg_file)]
        bad_proc = subprocess.run(bad_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        check(bad_proc.returncode != 0, f"[{name}] regular file --work-dir unexpectedly succeeded")
        check(reg_file.is_file() and reg_file.read_bytes() == reg_bytes, f"[{name}] regular file --work-dir altered")
    finally:
        if case_dir.exists():
            shutil.rmtree(case_dir)


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify zero bare asserts and L3 --work-dir sentinel preservation.")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent), help="Repository root.")
    ap.add_argument("--work-dir", required=True, help="NVMe parent scratch directory.")
    ap.add_argument("--csdsp-bin", help="Path to xring-csdsp-ctl binary.")
    ap.add_argument("--vdsp-bin", help="Path to xring-vdsp-ctl binary.")
    ap.add_argument("--vdsp-plugin-dir", help="Optional VDSP plugin dir for L3.")
    ap.add_argument("--isp-bin", help="Path to xring-isp-ovl-ctl binary.")
    ap.add_argument("--isp-stub-elf", help="Optional ISP R82 stub ELF for L3.")
    args = ap.parse_args()

    repo_root = Path(args.root).resolve()
    work_parent = Path(args.work_dir).resolve()
    wstr = str(work_parent)
    if wstr == "/tmp" or wstr.startswith("/tmp/") or wstr == "/dev/shm" or wstr.startswith("/dev/shm/"):
        raise SystemExit("Refusing RAM-backed /tmp or /dev/shm; pass an NVMe --work-dir.")
    work_parent.mkdir(parents=True, exist_ok=True)

    py_scanned = verify_zero_bare_asserts(repo_root)
    suites_run = 0

    if args.csdsp_bin:
        extra = ["--bin", str(Path(args.csdsp_bin).resolve()), "--presets-dir", str(repo_root / "cirrus-csdsp/presets")]
        for opt_o in (False, True):
            run_sentinel_case(
                "csdsp",
                repo_root / "cirrus-csdsp/tests/test_csdsp_l3_e2e.py",
                extra,
                "CSDSP_L3_E2E_ALL_PASS",
                "csdsp_l3_",
                work_parent,
                opt_o,
            )
            suites_run += 1

    if args.vdsp_bin:
        extra = ["--bin", str(Path(args.vdsp_bin).resolve())]
        if args.vdsp_plugin_dir:
            extra.extend(["--plugin-dir", str(Path(args.vdsp_plugin_dir).resolve())])
        for opt_o in (False, True):
            run_sentinel_case(
                "vdsp",
                repo_root / "vdsp-xrp/tests/test_vdsp_xrp_l3_e2e.py",
                extra,
                "VDSP_XRP_L3_E2E_ALL_PASS",
                "vdsp_l3_",
                work_parent,
                opt_o,
            )
            suites_run += 1

    if args.isp_bin:
        extra = ["--bin", str(Path(args.isp_bin).resolve())]
        if args.isp_stub_elf:
            extra.extend(["--stub-elf", str(Path(args.isp_stub_elf).resolve())])
        for opt_o in (False, True):
            run_sentinel_case(
                "isp",
                repo_root / "isp-overlay/tests/test_isp_ovl_l3_e2e.py",
                extra,
                "ISP_OVL_L3_E2E_ALL_PASS",
                "isp_l3_",
                work_parent,
                opt_o,
            )
            suites_run += 1

    print(
        f"L3_WORKDIR_SENTINEL_AND_NO_ASSERT_PASS "
        f"(py_files_scanned={py_scanned}, zero_bare_asserts=True, sentinel_runs={suites_run})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
