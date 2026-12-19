#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""[ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware]

Deterministic dual-pass (Clean R1 == R2) freestanding Cortex-R82 (AArch64
ARMv8-R64) cross-builder and static auditor for xring_r82_stub.elf.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

REPO_SCRIPTS_DIR = Path(__file__).resolve().parent.parent.parent / "scripts"
if str(REPO_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_SCRIPTS_DIR))

from publish_staging import (  # noqa: E402
    atomic_publish_dir,
    cleanup_staging_dir,
    create_staging_dir,
    verify_dir_manifest_exact,
)

HOST_HOME_BYTES = (b"/" + b"home/", b"/" + b"Users/")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def det_env(tmp_dir: Path) -> dict[str, str]:
    tmp_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["TZ"] = "UTC"
    env["TMPDIR"] = str(tmp_dir)
    env["SOURCE_DATE_EPOCH"] = "1764806400"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_cmd(cmd: list[str | Path], env: dict[str, str]) -> str:
    argv = [str(c) for c in cmd]
    proc = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(argv)}\n{proc.stdout}")
    return proc.stdout


def build_once(stub_dir: Path, rd: Path, llvm_root: Path) -> Path:
    clang = llvm_root / "bin/clang"
    clang_inc = next((llvm_root / "lib/clang").glob("*/include"))
    env = det_env(rd / "tmp")
    rd.mkdir(parents=True, exist_ok=True)

    pmaps = [
        f"-ffile-prefix-map={rd}=/r82_bld",
        f"-ffile-prefix-map={stub_dir.parent.parent}=/r82_src",
        f"-ffile-prefix-map={Path.home()}=/r82_ext",
        "-fno-ident", "-g0",
    ]
    start_o = rd / "start.o"
    main_o = rd / "main.o"
    out_elf = rd / "xring_r82_research_stub.elf"

    run_cmd([
        clang, "--target=aarch64-none-elf", "-mcpu=cortex-r82",
        "-ffreestanding", "-nostdlib", "-c", *pmaps,
        stub_dir / "start.S", "-o", start_o,
    ], env)
    run_cmd([
        clang, "--target=aarch64-none-elf", "-mcpu=cortex-r82",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-ffreestanding", "-nostdinc", f"-isystem{clang_inc}",
        "-fno-builtin", "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables", "-mgeneral-regs-only",
        "-ffunction-sections", "-fdata-sections",
        *pmaps, "-c", stub_dir / "main.c", "-o", main_o,
    ], env)
    run_cmd([
        clang, "--target=aarch64-none-elf", "-fuse-ld=lld",
        "-nostdlib", "-static",
        "-Wl,--gc-sections", "-Wl,--build-id=none",
        "-Wl,-z,max-page-size=4096", "-Wl,-z,noexecstack",
        "-T", stub_dir / "r82_stub.ld",
        start_o, main_o, "-o", out_elf,
    ], env)
    return out_elf


def main() -> int:
    ap = argparse.ArgumentParser(description="Dual-pass R1==R2 builder for isolated Cortex-R82 stub.")
    ap.add_argument("--out-dir", required=True, help="Output directory (NVMe, outside git repo).")
    ap.add_argument("--cli", required=True, help="Path to host xring-isp-ovl-ctl binary for audit.")
    ap.add_argument("--llvm-root", help="Path to Clang/LLVM 18+ root.")
    ap.add_argument("--work-dir", required=True, help="NVMe scratch working directory.")
    args = ap.parse_args()

    stub_dir = Path(__file__).resolve().parent
    out_dir = Path(args.out_dir).resolve()
    work_dir = Path(args.work_dir).resolve()
    cli = Path(args.cli).resolve()
    for p in (out_dir, work_dir):
        ps = str(p)
        if ps == "/tmp" or ps.startswith("/tmp/") or ps == "/dev/shm" or ps.startswith("/dev/shm/"):
            raise SystemExit("Refusing /tmp or /dev/shm; pass NVMe paths.")

    llvm_root = (
        Path(args.llvm_root).resolve()
        if args.llvm_root
        else (Path.home() / "paeonia-toolchains/llvm")
    )
    readelf = llvm_root / "bin/llvm-readelf"
    objdump = llvm_root / "bin/llvm-objdump"

    work_dir.mkdir(parents=True, exist_ok=True)
    td = Path(tempfile.mkdtemp(prefix="r82_stub_", dir=str(work_dir)))
    staging_dir: Path | None = None
    try:
        staging_dir = create_staging_dir(out_dir)
        e1 = build_once(stub_dir, td / "r1", llvm_root)
        e2 = build_once(stub_dir, td / "r2_unequal_repro_path", llvm_root)
        h1, h2 = sha256_file(e1), sha256_file(e2)
        if h1 != h2:
            raise AssertionError(f"r82_stub Clean R1 != R2: {h1} vs {h2}")

        dst = staging_dir / "xring_r82_research_stub.elf"
        shutil.copy2(e2, dst)
        raw = dst.read_bytes()
        for pat in HOST_HOME_BYTES:
            if pat in raw:
                raise AssertionError("r82_stub leaked host home path")
        if b"[ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware]" not in raw:
            raise AssertionError("r82_stub missing mandatory isolation banner in .rodata")

        env = det_env(td / "env")
        phdr = run_cmd([readelf, "-Wl", dst], env)
        if [ln for ln in phdr.splitlines() if re.search(r"\bR?WE\b", ln)]:
            raise AssertionError("r82_stub contains forbidden W+X segment")
        load_vaddrs = [
            int(m.group(1), 16)
            for m in re.finditer(r"^\s*LOAD\s+0x[0-9a-fA-F]+\s+(0x[0-9a-fA-F]+)", phdr, re.M)
        ]
        if len(load_vaddrs) != 3 or any((va & 0xFFF) != 0 for va in load_vaddrs) or len({va >> 12 for va in load_vaddrs}) != 3:
            raise AssertionError(f"r82_stub PT_LOAD segments must reside on 3 distinct 4 KiB pages: {[hex(v) for v in load_vaddrs]}")
        hdr = run_cmd([readelf, "-h", dst], env)
        if "ELF64" not in hdr or "AArch64" not in hdr or "EXEC" not in hdr:
            raise AssertionError(f"Unexpected r82_stub ELF header:\n{hdr}")
        dis = run_cmd([objdump, "-d", dst], env)
        if re.search(r"\b(smc|hvc)\b", dis):
            raise AssertionError("r82_stub contains forbidden smc/hvc instruction")
        if not re.search(r"\bwfi\b", dis):
            raise AssertionError("r82_stub missing expected wfi park instruction")

        audit_out = run_cmd([cli, "r82-audit", "--in", dst, "--require-rsc", "--json"], env)
        audit_rep = json.loads(audit_out)
        if not audit_rep.get("ok") or not audit_rep.get("rsc_xring_layout"):
            raise AssertionError(f"r82-audit failed on stub ELF: {audit_out}")

        notice_file = staging_dir / "RESEARCH-ONLY-DO-NOT-DEPLOY.txt"
        notice_file.write_text(
            "ISOLATED CORTEX-R82 RESEARCH ARTIFACT\n"
            "NEVER deploy this file as /vendor/firmware/isp_firmware or /odm/firmware/isp_firmware.\n"
            "This artifact is intentionally excluded from the formal production SHA256SUMS manifest.\n",
            encoding="utf-8",
        )
        notice_sha = sha256_file(notice_file)
        research_files = {
            dst.name: h2,
            notice_file.name: notice_sha,
        }
        research_sha_lines = [
            f"{h2}  {dst.name}",
            f"{notice_sha}  {notice_file.name}",
        ]
        research_sha = staging_dir / "SHA256SUMS.research"
        research_sha.write_text("\n".join(research_sha_lines) + "\n", encoding="utf-8")
        proc_chk = subprocess.run(
            ["sha256sum", "-c", "--quiet", research_sha.name],
            cwd=str(staging_dir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if proc_chk.returncode != 0:
            raise AssertionError(f"SHA256SUMS.research check failed:\n{proc_chk.stdout}")

        report = {
            "schema_version": 1,
            "passed": True,
            "classification": "RESEARCH_ONLY_ISOLATED",
            "production_deployable": False,
            "excluded_from_production_sha256sums": True,
            "notice": "ISOLATED RESEARCH ONLY -- NEVER REPLACE STOCK isp_firmware",
            "cpu_flag": "cortex-r82",
            "artifact": dst.name,
            "bytes": len(raw),
            "sha256": h2,
            "r1_eq_r2": True,
            "home_path_leak": 0,
            "rwx": 0,
            "smc_hvc_insns": 0,
            "wfi_insns": len(re.findall(r"\bwfi\b", dis)),
            "research_manifest": "RESEARCH-MANIFEST.json",
            "research_sha256sums": research_sha.name,
            "sha256sums_file": research_sha.name,
            "files": research_files,
            "audit": audit_rep,
        }
        research_manifest_path = staging_dir / "RESEARCH-MANIFEST.json"
        research_manifest_path.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
        research_manifest_sha256 = sha256_file(research_manifest_path)
        verify_dir_manifest_exact(
            staging_dir,
            research_files,
            allowed_unhashed={research_manifest_path.name, research_sha.name},
            label="isp_r82_research_staging",
        )
        atomic_publish_dir(staging_dir, out_dir)
        staging_dir = None
        stdout_report = dict(report)
        stdout_report["research_manifest_sha256"] = research_manifest_sha256
        print(json.dumps(stdout_report, indent=2))
        return 0
    finally:
        cleanup_staging_dir(staging_dir)
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())
