#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Full L1 + L2 + L3 offline verification pipeline for vdsp-xrp (F-2).

Builds and verifies libxring_vdsp_xrp (.a, .so) and xring-vdsp-ctl across:
  - ohos-aarch64 (musl, BTI+PAC note+insn, DT_NEEDED=[libc.so])
  - linux-aarch64 (glibc, FORTIFY_SOURCE=3, DT_NEEDED=[libc.so.6])
  - linux-x86_64 (glibc, FORTIFY_SOURCE=3, DT_NEEDED=[libc.so.6])
Enforces Clean R1 == R2 on all 9 build artifacts, plugin templates, and
generated deterministic LUT/RPMSG example artifacts, plus full ELF security
audits, repo hygiene + DCO gate, and L3 static/shared/ASan CLI E2E replay.
"""
from __future__ import annotations

import argparse
import concurrent.futures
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
    validate_publish_target,
    verify_dir_manifest_exact,
    verify_stage_artifact_manifest,
)

FORBIDDEN_OBJ_UNDEF_SYMS = {
    "fchmod", "fchmodat", "chmod",
    "abort", "__assert_fail", "__assert_rtn",
    "__emutls_get_address",
}
FORBIDDEN_LINUX_ELF_UNDEF_SYMS = {
    "fchmod", "fchmodat", "chmod",
    "__assert_fail", "__assert_rtn",
    "__emutls_get_address",
}
FORBIDDEN_OHOS_ELF_UNDEF_SYMS = FORBIDDEN_OBJ_UNDEF_SYMS
ALLOWED_LINKER_GLOBAL_SYMS = {"_init", "_fini", "__bss_start", "_edata", "_end"}

HOST_HOME_BYTES = (b"/" + b"home/", b"/" + b"Users/")
BIND_NOW_LINE_RE = re.compile(r"\((?:BIND_NOW|FLAGS|FLAGS_1)\)")
BIND_NOW_WORD_RE = re.compile(r"\b(?:BIND_NOW|NOW)\b")

LIB_SRC_NAMES = [
    "xring_vdsp_io.c",
    "xring_vdsp_lut3d.c",
    "xring_vdsp_plugin.c",
    "xring_vdsp_dev.c",
    "xring_rpmsg.c",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def det_env(tmp_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    tmp_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["TZ"] = "UTC"
    env["TMPDIR"] = str(tmp_dir)
    env["ZERO_AR_DATE"] = "1"
    env["SOURCE_DATE_EPOCH"] = "1764806400"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def run_cmd(
    cmd: list[str | Path],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    allow_rc: tuple[int, ...] = (0,),
) -> str:
    argv = [str(c) for c in cmd]
    proc = subprocess.run(
        argv,
        env=env,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode not in allow_rc:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(argv)}\n{proc.stdout}"
        )
    return proc.stdout


def resolve_ohos_toolchain(args: argparse.Namespace) -> tuple[Path, list[str], Path, Path]:
    home = Path.home()
    llvm_root = (
        Path(args.llvm_root)
        if args.llvm_root
        else (home / "uniohos-toolchains/llvm")
    )
    sysroot = (
        Path(args.ohos_sysroot)
        if args.ohos_sysroot
        else (home / ".cache/uniohos-tmp/r206-sdk/command-line-tools/sdk/default/openharmony/native/sysroot")
    )
    inc_flags: list[str] = []
    if (sysroot / "usr/include/aarch64-linux-ohos").is_dir():
        inc_flags.append(f"-isystem{sysroot / 'usr/include/aarch64-linux-ohos'}")
    if (sysroot / "usr/include").is_dir():
        inc_flags.append(f"-isystem{sysroot / 'usr/include'}")
    libc_so = (
        Path(args.ohos_libc)
        if args.ohos_libc
        else (sysroot / "usr/lib/aarch64-linux-ohos/libc.so")
    )
    if not libc_so.is_file():
        raise FileNotFoundError("OHOS libc.so not found; pass --ohos-libc or --ohos-sysroot")
    builtins = llvm_root / "lib/clang/18/lib/aarch64-unknown-linux-musl/libclang_rt.builtins.a"
    if not builtins.is_file():
        builtins = llvm_root / "lib/clang/18/lib/linux/libclang_rt.builtins-aarch64.a"
    if not builtins.is_file():
        raise FileNotFoundError("LLVM aarch64 builtins archive not found; pass --llvm-root")
    return llvm_root, inc_flags, libc_so, builtins


def run_l1_host_suite(repo_root: Path, work_dir: Path, tsan_runs: int, jobs: int) -> tuple[dict, str]:
    mod_dir = repo_root / "vdsp-xrp"
    inc = mod_dir / "include"
    lib_srcs = [mod_dir / "src" / n for n in LIB_SRC_NAMES]
    unit_srcs = [
        *lib_srcs,
        mod_dir / "plugin_templates/lut3d_plugin.c",
        mod_dir / "tests/test_vdsp_xrp_unit.c",
    ]
    cli_srcs = [*lib_srcs, mod_dir / "src/xring_vdsp_ctl_main.c"]

    modes = [
        (
            "normal",
            "/usr/bin/clang",
            ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread"],
            {},
        ),
        (
            "asan_ubsan_lsan",
            "/usr/bin/clang",
            [
                "-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
                "-ftrivial-auto-var-init=pattern",
                "-fsanitize=address,undefined", "-Wall", "-Wextra", "-Werror", "-pthread",
            ],
            {
                "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
                "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
            },
        ),
        (
            "tsan",
            "/usr/bin/clang",
            [
                "-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
                "-fsanitize=thread", "-Wall", "-Wextra", "-Werror", "-pthread",
            ],
            {"TSAN_OPTIONS": "halt_on_error=1"},
        ),
        (
            "fortify3_clang",
            "/usr/bin/clang",
            [
                "-std=c11", "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
                "-Wall", "-Wextra", "-Werror", "-pthread",
            ],
            {},
        ),
        (
            "fortify3_gcc",
            "/usr/bin/gcc",
            [
                "-std=c11", "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
                "-Wall", "-Wextra", "-Werror", "-pthread",
            ],
            {},
        ),
    ]

    def run_one(item: tuple[str, str, list[str], dict[str, str]]) -> tuple[str, str]:
        mname, compiler, flags, extra_env = item
        mdir = work_dir / f"l1_{mname}"
        mdir.mkdir(parents=True, exist_ok=True)
        out_bin = mdir / f"test_vdsp_xrp_unit_{mname}"
        env = det_env(mdir / "tmp", extra_env)
        denoise_obj = mdir / f"denoise_3x3_ut_{mname}.o"
        run_cmd([
            compiler, *flags, f"-I{mod_dir / 'plugin_templates/include'}",
            "-Dxring_vdsp_plugin_get_desc=xring_vdsp_denoise_get_desc",
            "-Dxring_vdsp_plugin_exec=xring_vdsp_denoise_exec",
            "-c", mod_dir / "plugin_templates/denoise_3x3_plugin.c", "-o", denoise_obj,
        ], env=env)
        # Only unit test links -lm (to cross-check pure-C11 sqrt/log10).
        run_cmd([compiler, *flags, f"-I{inc}", f"-I{mod_dir / 'plugin_templates/include'}", *unit_srcs, denoise_obj, "-lm", "-o", out_bin], env=env)
        out = run_cmd([out_bin, str(mdir / "ut_tmp")], env=env).strip()
        if "VDSP_XRP_UNIT_SUITE_PASS" not in out or "fd_delta=0" not in out:
            raise RuntimeError(f"L1 mode {mname} failed:\n{out}")

        lines = [out]
        if mname == "tsan" and tsan_runs > 0:
            for r in range(1, tsan_runs + 1):
                ro = run_cmd([out_bin, str(mdir / f"ut_tsan_{r}")], env=env).strip()
                if "VDSP_XRP_UNIT_SUITE_PASS" not in ro or "fd_delta=0" not in ro:
                    raise RuntimeError(f"TSan stress run {r} failed:\n{ro}")
                lines.append(f"tsan_stress_{r}/{tsan_runs}: {ro}")

        if mname in {"fortify3_gcc", "asan_ubsan_lsan"}:
            cli_bin = mdir / f"xring-vdsp-ctl_{mname}"
            # Production CLI MUST link without -lm.
            run_cmd([compiler, *flags, f"-I{inc}", *cli_srcs, "-o", cli_bin], env=env)
            lines.append(f"cli_build_{mname}: OK")
        return mname, "\n".join(lines)

    results: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(jobs, len(modes)))) as ex:
        for mname, out in (f.result() for f in [ex.submit(run_one, m) for m in modes]):
            results[mname] = out

    mk_dir = work_dir / "l1_makefile_build"
    mk_out = run_cmd(
        ["make", "--no-print-directory", f"-j{jobs}", "-C", mod_dir, f"BUILD_DIR={mk_dir}", "all", "test"],
        env=det_env(work_dir / "l1_mk_tmp"),
    ).strip()
    pass_lines = [ln for ln in mk_out.splitlines() if "VDSP_XRP_UNIT_SUITE_PASS" in ln]
    if not pass_lines:
        raise RuntimeError(f"Standalone Makefile test failed:\n{mk_out}")
    results["makefile_host"] = pass_lines[-1]

    logs = []
    for k in [m[0] for m in modes] + ["makefile_host"]:
        logs.append(f"=== L1 MODE: {k} ===\n{results[k]}\n")
    return results, "\n".join(logs)


def check_home_leak(raw: bytes, name: str) -> None:
    for pat in HOST_HOME_BYTES:
        if pat in raw:
            raise AssertionError(f"{name}: leaked host home path string")


def audit_objects(name: str, objs: list[Path], nm: Path) -> int:
    obj_abort = 0
    for op in objs:
        u_nm = run_cmd([nm, "-a", op], allow_rc=(0, 1))
        for ln in u_nm.splitlines():
            parts = ln.split()
            if len(parts) >= 2 and parts[0] == "U":
                base = parts[1].split("@")[0]
                if base == "abort":
                    obj_abort += 1
                if base in FORBIDDEN_OBJ_UNDEF_SYMS:
                    raise AssertionError(f"{name}: forbidden object undef '{base}' in {op.name}")
            if "__emutls" in ln and " U " not in ln:
                raise AssertionError(f"{name}: forbidden defined emutls symbol in {op.name}")
    return obj_abort


def audit_archive(name: str, ar_path: Path, objs: list[Path], llvm_bin: Path) -> dict:
    raw = ar_path.read_bytes()
    check_home_leak(raw, name)
    nm = llvm_bin / "llvm-nm"
    ar_tool = llvm_bin / "llvm-ar"
    obj_abort = audit_objects(name, objs, nm)
    ar_nm = run_cmd([nm, "-A", ar_path], allow_rc=(0, 1))
    for ln in ar_nm.splitlines():
        if "__emutls" in ln:
            raise AssertionError(f"{name}: forbidden emutls reference in archive")
        m = re.search(r"\s+U\s+([^\s@]+)", ln)
        if m and m.group(1) in FORBIDDEN_OBJ_UNDEF_SYMS:
            raise AssertionError(f"{name}: forbidden undef '{m.group(1)}' in archive")
    ar_tv = run_cmd([ar_tool, "tv", ar_path])
    for ln in ar_tv.splitlines():
        if ln.strip() and " 0/0 " not in ln:
            raise AssertionError(f"{name}: non-deterministic archive uid/gid header: {ln}")
    return {
        "name": name,
        "kind": "static_archive",
        "bytes": len(raw),
        "sha256": sha256_file(ar_path),
        "obj_abort": obj_abort,
        "emutls": 0,
        "fchmod": 0,
        "chmod": 0,
        "home_path_leak": 0,
    }


def extract_defined_dynsyms(elf_path: Path, readelf: Path) -> set[str]:
    out = run_cmd([readelf, "--dyn-syms", elf_path], allow_rc=(0, 1))
    syms: set[str] = set()
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[6] != "UND" and parts[4] in {"GLOBAL", "WEAK"}:
            syms.add(parts[7].split("@")[0])
    return syms


def audit_elf(
    name: str,
    elf_path: Path,
    expected_arch: str,
    is_ohos: bool,
    is_shared: bool,
    unstripped_objs: list[Path],
    llvm_bin: Path,
    sdk_libc_syms: set[str] | None = None,
    device_libc_syms: set[str] | None = None,
) -> dict:
    readelf = llvm_bin / "llvm-readelf"
    objdump = llvm_bin / "llvm-objdump"
    nm = llvm_bin / "llvm-nm"

    hdr = run_cmd([readelf, "-h", elf_path])
    phdr = run_cmd([readelf, "-Wl", elf_path])
    dyn = run_cmd([readelf, "-Wd", elf_path], allow_rc=(0, 1))
    notes = run_cmd([readelf, "-n", elf_path], allow_rc=(0, 1))
    syms = run_cmd([readelf, "--dyn-syms", elf_path], allow_rc=(0, 1))
    raw = elf_path.read_bytes()

    if expected_arch not in hdr:
        raise AssertionError(f"{name}: expected arch '{expected_arch}' not found")
    if "TEXTREL" in dyn:
        raise AssertionError(f"{name}: forbidden TEXTREL found")
    if [ln for ln in phdr.splitlines() if re.search(r"\bR?WE\b", ln)]:
        raise AssertionError(f"{name}: forbidden W+X (RWE/WE) segment found")
    if "GNU_RELRO" not in phdr:
        raise AssertionError(f"{name}: missing GNU_RELRO")
    has_bind_now = any(
        BIND_NOW_LINE_RE.search(ln) and BIND_NOW_WORD_RE.search(ln)
        for ln in dyn.splitlines()
    )
    if not has_bind_now:
        raise AssertionError(f"{name}: missing whole-word BIND_NOW / FLAGS_1 NOW")
    if "NT_GNU_BUILD_ID" in notes:
        raise AssertionError(f"{name}: unexpected GNU build-id note (--build-id=none required)")
    check_home_leak(raw, name)

    obj_abort = audit_objects(name, unstripped_objs, nm)
    elf_forbidden = FORBIDDEN_OHOS_ELF_UNDEF_SYMS if is_ohos else FORBIDDEN_LINUX_ELF_UNDEF_SYMS
    elf_abort = 0
    exported_syms = 0
    undef_syms: list[str] = []
    unexpected_exports: list[str] = []
    for ln in syms.splitlines():
        parts = ln.split()
        if len(parts) >= 8:
            sym_name = parts[7].split("@")[0]
            if parts[6] == "UND":
                undef_syms.append(sym_name)
                if sym_name == "abort":
                    elf_abort += 1
                if sym_name in elf_forbidden:
                    raise AssertionError(f"{name}: forbidden undefined ELF symbol '{sym_name}'")
            elif is_shared and parts[4] in {"GLOBAL", "WEAK"}:
                if "__emutls" in sym_name:
                    raise AssertionError(f"{name}: forbidden exported emutls symbol '{sym_name}'")
                if sym_name.startswith("xring_vdsp_") or sym_name.startswith("xring_rpmsg_"):
                    exported_syms += 1
                elif sym_name not in ALLOWED_LINKER_GLOBAL_SYMS:
                    unexpected_exports.append(sym_name)

    if is_shared and unexpected_exports:
        raise AssertionError(f"{name}: unexpected non-xring_vdsp_*/xring_rpmsg_* exports: {unexpected_exports}")
    if is_shared and exported_syms < 25:
        raise AssertionError(f"{name}: unexpectedly few exported symbols ({exported_syms})")

    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    soname_m = re.search(r"Library soname:\s*\[([^\]]+)\]", dyn)
    soname = soname_m.group(1) if soname_m else "none"
    interp_m = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", phdr)
    interp = interp_m.group(1).strip() if interp_m else "none"

    if is_shared and soname != "libxring_vdsp_xrp.so.1":
        raise AssertionError(f"{name}: unexpected DT_SONAME '{soname}'")
    if not is_shared and soname != "none":
        raise AssertionError(f"{name}: unexpected DT_SONAME '{soname}' on PIE executable")

    bti_insns = 0
    pac_insns = 0
    opath_insns = 0
    bti_note = False
    pac_note = False
    if is_ohos:
        dis = run_cmd([objdump, "-d", elf_path])
        bti_insns = len(re.findall(r"\bbti\b", dis))
        pac_insns = len(re.findall(r"\b(paciasp|autiasp|pacibsp|autibsp|paciaz|autiaz)\b", dis))
        opath_insns = len(re.findall(r"\bmovk\s+w\d+,\s*#0x28,\s*lsl\s*#16\b", dis))
        bti_note = bool(re.search(r"\bBTI\b", notes))
        pac_note = bool(re.search(r"\bPAC\b", notes))
        if not (bti_note and pac_note and bti_insns > 0 and pac_insns > 0):
            raise AssertionError(
                f"{name}: BTI/PAC dual note+insn check failed "
                f"(bti_note={bti_note}, pac_note={pac_note}, bti={bti_insns}, pac={pac_insns})"
            )
        if opath_insns < 1:
            raise AssertionError(f"{name}: missing O_PATH (0x200000 -> movk wN, #0x28, lsl #16) in dir walk disassembly")
        if "AARCH64_PAC_PLT" in dyn:
            raise AssertionError(f"{name}: forbidden AARCH64_PAC_PLT")
        if re.search(r"\bautia1716\b", dis):
            raise AssertionError(f"{name}: forbidden autia1716 instruction")
        if needed != ["libc.so"]:
            raise AssertionError(f"{name}: expected DT_NEEDED == ['libc.so'], got {needed}")
        if not is_shared and interp != "/lib/ld-musl-aarch64.so.1":
            raise AssertionError(f"{name}: unexpected OHOS interpreter '{interp}'")
        if sdk_libc_syms is not None:
            miss_sdk = sorted(set(undef_syms) - sdk_libc_syms)
            if miss_sdk:
                raise AssertionError(f"{name}: undefined symbols missing from OHOS SDK libc.so: {miss_sdk}")
        if device_libc_syms is not None:
            miss_dev = sorted(set(undef_syms) - device_libc_syms)
            if miss_dev:
                raise AssertionError(f"{name}: undefined symbols missing from device ld-musl-aarch64.so.1: {miss_dev}")
    else:
        if needed != ["libc.so.6"]:
            raise AssertionError(f"{name}: expected DT_NEEDED == ['libc.so.6'], got {needed}")

    return {
        "name": name,
        "kind": "shared_lib" if is_shared else "pie_exec",
        "arch": expected_arch,
        "bytes": len(raw),
        "sha256": sha256_file(elf_path),
        "soname": soname,
        "interp": interp,
        "dt_needed": needed,
        "exported_syms": exported_syms if is_shared else 0,
        "bti_note": bti_note,
        "pac_note": pac_note,
        "bti_insns": bti_insns,
        "pac_insns": pac_insns,
        "opath_dir_walk_insns": opath_insns,
        "sdk_libc_missing_syms": 0 if (is_ohos and sdk_libc_syms is not None) else None,
        "device_libc_checked": bool(is_ohos and device_libc_syms is not None),
        "device_libc_missing_syms": 0 if (is_ohos and device_libc_syms is not None) else None,
        "full_relro": True,
        "bind_now": True,
        "textrel": 0,
        "rwx": 0,
        "fchmod": 0,
        "chmod": 0,
        "emutls": 0,
        "obj_abort": obj_abort,
        "elf_abort": elf_abort,
        "home_path_leak": 0,
    }


def build_targets_round(
    repo_root: Path,
    rd: Path,
    llvm_root: Path,
    musl_inc_flags: list[str],
    libc_so: Path,
    builtins: Path,
) -> dict[str, tuple[Path, list[Path]]]:
    mod_dir = repo_root / "vdsp-xrp"
    inc = mod_dir / "include"
    lib_srcs = [mod_dir / "src" / n for n in LIB_SRC_NAMES]
    cli_src = mod_dir / "src/xring_vdsp_ctl_main.c"
    crt_src = mod_dir / "src/ohos_crt_start.c"

    llvm_bin = llvm_root / "bin"
    clang_ohos = llvm_bin / "clang"
    llvm_ar = llvm_bin / "llvm-ar"
    strip = llvm_bin / "llvm-strip"
    clang_inc = next((llvm_root / "lib/clang").glob("*/include"))

    obj_d = rd / "obj"
    bin_d = rd / "bin"
    obj_d.mkdir(parents=True, exist_ok=True)
    bin_d.mkdir(parents=True, exist_ok=True)
    env = det_env(rd / "tmp")

    pmaps = [
        f"-ffile-prefix-map={rd}=/vdsp_bld",
        f"-ffile-prefix-map={repo_root}=/vdsp_src",
        f"-ffile-prefix-map={Path.home()}=/vdsp_ext",
        "-fno-ident", "-g0",
    ]
    out: dict[str, tuple[Path, list[Path]]] = {}

    # 1. HarmonyOS aarch64-linux-ohos musl (.a, .so, PIE CLI)
    ohos_cf = [
        clang_ohos, "--target=aarch64-linux-ohos",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-macro-redefined",
        "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D__OHOS__=1", "-D_GNU_SOURCE", "-DNDEBUG",
        "-nostdinc", f"-isystem{clang_inc}", *musl_inc_flags,
        f"-I{inc}", *pmaps, "-fPIC",
    ]
    ohos_lib_objs: list[Path] = []
    for sf in lib_srcs:
        op = obj_d / f"ohos_{sf.stem}.o"
        run_cmd([*ohos_cf, "-c", sf, "-o", op], env=env)
        ohos_lib_objs.append(op)
    ohos_cli_obj = obj_d / "ohos_xring_vdsp_ctl_main.o"
    run_cmd([*ohos_cf, "-c", cli_src, "-o", ohos_cli_obj], env=env)
    ohos_crt_obj = obj_d / "ohos_crt_start.o"
    run_cmd([*ohos_cf, "-c", crt_src, "-o", ohos_crt_obj], env=env)

    ohos_a = bin_d / "libxring_vdsp_xrp-ohos-aarch64.a"
    run_cmd([llvm_ar, "rcsD", ohos_a, *ohos_lib_objs], env=env)
    out[ohos_a.name] = (ohos_a, ohos_lib_objs)

    ohos_so = bin_d / "libxring_vdsp_xrp-ohos-aarch64.so"
    run_cmd([
        clang_ohos, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-shared",
        "-Wl,-soname,libxring_vdsp_xrp.so.1",
        "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        *ohos_lib_objs, libc_so, builtins, "-o", ohos_so,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", ohos_so], env=env)
    out[ohos_so.name] = (ohos_so, ohos_lib_objs)

    ohos_cli = bin_d / "xring-vdsp-ctl-ohos-aarch64"
    run_cmd([
        clang_ohos, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-pie",
        "-Wl,-e,_start", "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        ohos_crt_obj, ohos_cli_obj, ohos_a, libc_so, builtins, "-o", ohos_cli,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", ohos_cli], env=env)
    out[ohos_cli.name] = (ohos_cli, [ohos_crt_obj, ohos_cli_obj, *ohos_lib_objs])

    # 2. Generic Linux aarch64 glibc FORTIFY=3 (.a, .so, PIE CLI)
    la64_cf = [
        "/usr/bin/aarch64-linux-gnu-gcc",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
        "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections", "-fPIC",
        "-pthread", f"-I{inc}", *pmaps,
    ]
    la64_lib_objs: list[Path] = []
    for sf in lib_srcs:
        op = obj_d / f"la64_{sf.stem}.o"
        run_cmd([*la64_cf, "-c", sf, "-o", op], env=env)
        la64_lib_objs.append(op)
    la64_cli_obj = obj_d / "la64_xring_vdsp_ctl_main.o"
    run_cmd([*la64_cf, "-c", cli_src, "-o", la64_cli_obj], env=env)

    la64_a = bin_d / "libxring_vdsp_xrp-linux-aarch64.a"
    run_cmd([llvm_ar, "rcsD", la64_a, *la64_lib_objs], env=env)
    out[la64_a.name] = (la64_a, la64_lib_objs)

    la64_so = bin_d / "libxring_vdsp_xrp-linux-aarch64.so"
    run_cmd([
        "/usr/bin/aarch64-linux-gnu-gcc", "-shared", "-Wl,-soname,libxring_vdsp_xrp.so.1",
        "-Wl,--gc-sections", "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--as-needed", "-Wl,--build-id=none", "-pthread",
        *la64_lib_objs, "-o", la64_so,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", la64_so], env=env)
    out[la64_so.name] = (la64_so, la64_lib_objs)

    la64_cli = bin_d / "xring-vdsp-ctl-linux-aarch64"
    run_cmd([
        "/usr/bin/aarch64-linux-gnu-gcc", "-pie",
        "-Wl,--gc-sections", "-Wl,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--as-needed", "-Wl,--build-id=none", "-pthread",
        la64_cli_obj, la64_a, "-o", la64_cli,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", la64_cli], env=env)
    out[la64_cli.name] = (la64_cli, [la64_cli_obj, *la64_lib_objs])

    # 3. Generic Linux x86_64 glibc FORTIFY=3 (.a, .so, PIE CLI)
    lx64_cf = [
        "/usr/bin/clang",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
        "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections", "-fPIC",
        "-pthread", f"-I{inc}", *pmaps,
    ]
    lx64_lib_objs: list[Path] = []
    for sf in lib_srcs:
        op = obj_d / f"lx64_{sf.stem}.o"
        run_cmd([*lx64_cf, "-c", sf, "-o", op], env=env)
        lx64_lib_objs.append(op)
    lx64_cli_obj = obj_d / "lx64_xring_vdsp_ctl_main.o"
    run_cmd([*lx64_cf, "-c", cli_src, "-o", lx64_cli_obj], env=env)

    lx64_a = bin_d / "libxring_vdsp_xrp-linux-x86_64.a"
    run_cmd([llvm_ar, "rcsD", lx64_a, *lx64_lib_objs], env=env)
    out[lx64_a.name] = (lx64_a, lx64_lib_objs)

    lx64_so = bin_d / "libxring_vdsp_xrp-linux-x86_64.so"
    run_cmd([
        "/usr/bin/clang", "-shared", "-Wl,-soname,libxring_vdsp_xrp.so.1",
        "-Wl,--gc-sections", "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--as-needed", "-Wl,--build-id=none", "-pthread",
        *lx64_lib_objs, "-o", lx64_so,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", lx64_so], env=env)
    out[lx64_so.name] = (lx64_so, lx64_lib_objs)

    lx64_cli = bin_d / "xring-vdsp-ctl-linux-x86_64"
    run_cmd([
        "/usr/bin/clang", "-pie",
        "-Wl,--gc-sections", "-Wl,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--as-needed", "-Wl,--build-id=none", "-pthread",
        lx64_cli_obj, lx64_a, "-o", lx64_cli,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", lx64_cli], env=env)
    out[lx64_cli.name] = (lx64_cli, [lx64_cli_obj, *lx64_lib_objs])

    return out


def generate_example_artifacts_r1_r2(cli_bin: Path, td: Path, out_dir: Path) -> dict[str, dict]:
    """Dual-pass generate deterministic LUT and RPMSG example artifacts into out_dir."""
    specs = [
        (
            "open_warm_filmic_tile8x8_64.xl3d",
            [
                "lut-convert", "--gen-preset", "warm", "--src-dim", "64",
                "--out-format", "bin", "--layout", "tile8x8", "--sample-fmt", "u16", "--out",
            ],
        ),
        (
            "open_identity_tile8x8_64.raw",
            [
                "lut-convert", "--gen-preset", "identity", "--src-dim", "64",
                "--out-format", "tile8x8", "--out",
            ],
        ),
        (
            "open_rpmsg_cancel_pid_sample.xrpm",
            [
                "rpmsg-encode", "--format", "frame", "--channel", "0", "--seq", "1",
                "--dir", "req", "--pid", "1000", "--tid", "1000", "--cmd", "100",
                "--msg-id", "0x1001", "--payload-hex", "e8030000", "--out",
            ],
        ),
    ]
    env = det_env(td / "env_gen")
    d1, d2 = td / "ex_r1", td / "ex_r2"
    d1.mkdir(parents=True, exist_ok=True)
    d2.mkdir(parents=True, exist_ok=True)
    reports: dict[str, dict] = {}
    for fname, base_args in specs:
        p1, p2 = d1 / fname, d2 / fname
        run_cmd([cli_bin, *base_args, p1], env=env)
        run_cmd([cli_bin, *base_args, p2], env=env)
        h1, h2 = sha256_file(p1), sha256_file(p2)
        if h1 != h2:
            raise AssertionError(f"Generated artifact R1 != R2 for {fname}: {h1} vs {h2}")
        dst = out_dir / fname
        shutil.copy2(p2, dst)
        reports[fname] = {
            "name": fname,
            "bytes": dst.stat().st_size,
            "sha256": h2,
            "r1_eq_r2": True,
        }
    return reports


def main() -> int:
    ap = argparse.ArgumentParser(description="Run L1+L2+L3 verification pipeline for vdsp-xrp.")
    ap.add_argument("--out-dir", required=True, help="Output directory (NVMe, outside git repo).")
    ap.add_argument("--work-dir", help="NVMe scratch dir (default: <repo>/.build_tmp/f2_verify).")
    ap.add_argument("--tsan-runs", type=int, default=5, help="Extra TSan stress runs (default: 5).")
    ap.add_argument("--jobs", type=int, default=4, help="Max parallel build workers (default: 4).")
    ap.add_argument("--llvm-root", help="Path to Clang/LLVM 18+ toolchain root.")
    ap.add_argument("--ohos-sysroot", help="Path to OpenHarmony native sysroot.")
    ap.add_argument("--ohos-libc", help="Optional explicit OHOS libc.so path.")
    ap.add_argument("--device-libc", help="Optional real device ld-musl-aarch64.so.1 for symbol closure audit.")
    ap.add_argument("--xtensa-gcc", help="Optional explicit path to xtensa-xring-vdsp-gcc.")
    ap.add_argument(
        "--require-xtensa",
        action="store_true",
        help="Fail closed if Xtensa scalar toolchain cannot be detected.",
    )
    ap.add_argument("--stock-vdsp-lut3d", help="Optional read-only path to stock vdsp_LUT3D.so.")
    ap.add_argument("--stock-npu-fw", help="Optional read-only path to stock npu_fw.bin.")
    args = ap.parse_args()

    mod_dir = Path(__file__).resolve().parent.parent
    repo_root = mod_dir.parent
    out_dir = validate_publish_target(Path(args.out_dir))
    work_base = (
        Path(args.work_dir).resolve()
        if args.work_dir
        else (repo_root / ".build_tmp/f2_verify")
    )
    for p in (out_dir, work_base):
        ps = str(p)
        if ps == "/tmp" or ps.startswith("/tmp/") or ps == "/dev/shm" or ps.startswith("/dev/shm/"):
            raise SystemExit("Refusing RAM-backed /tmp or /dev/shm; use NVMe scratch.")

    work_base.mkdir(parents=True, exist_ok=True)

    llvm_root, musl_inc_flags, libc_so, builtins = resolve_ohos_toolchain(args)
    llvm_bin = llvm_root / "bin"
    sdk_libc_syms = extract_defined_dynsyms(libc_so, llvm_bin / "llvm-readelf")
    device_libc_syms = (
        extract_defined_dynsyms(Path(args.device_libc).resolve(), llvm_bin / "llvm-readelf")
        if args.device_libc
        else None
    )

    td = Path(tempfile.mkdtemp(prefix="vdsp_gate_", dir=str(work_base)))
    staging_dir: Path | None = None
    try:
        staging_dir = create_staging_dir(out_dir)

        # L2a: Repo-wide hygiene + DCO gate + negative mutation self-test
        hygiene_out = run_cmd(
            [
                sys.executable, "-B",
                repo_root / "scripts/check_repo_hygiene.py",
                "--root", repo_root,
                "--check-dco",
                "--self-test",
                "--work-dir", td / "hyg_tmp",
            ],
            env=det_env(td / "env_hyg"),
        )
        hygiene_report = json.loads(hygiene_out)
        if not hygiene_report.get("passed"):
            raise RuntimeError(f"Repository hygiene gate failed:\n{hygiene_out}")

        # L1: Host 5-mode unit suite + 5x TSan stress + standalone Makefile check
        l1_results, l1_log = run_l1_host_suite(repo_root, td, args.tsan_runs, args.jobs)
        (staging_dir / "L1-host-5mode-fortify3.log").write_text(l1_log, encoding="utf-8")

        # L2b: Dual-pass deterministic R1 == R2 cross-build (2 parallel rounds, unequal paths)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(
                build_targets_round, repo_root, td / "r1",
                llvm_root, musl_inc_flags, libc_so, builtins,
            )
            f2 = ex.submit(
                build_targets_round, repo_root, td / "r2_unequal_repro_path",
                llvm_root, musl_inc_flags, libc_so, builtins,
            )
            r1 = f1.result()
            r2 = f2.result()

        specs = [
            ("libxring_vdsp_xrp-ohos-aarch64.a", "AArch64", True, "archive"),
            ("libxring_vdsp_xrp-ohos-aarch64.so", "AArch64", True, "shared"),
            ("xring-vdsp-ctl-ohos-aarch64", "AArch64", True, "exec"),
            ("libxring_vdsp_xrp-linux-aarch64.a", "AArch64", False, "archive"),
            ("libxring_vdsp_xrp-linux-aarch64.so", "AArch64", False, "shared"),
            ("xring-vdsp-ctl-linux-aarch64", "AArch64", False, "exec"),
            ("libxring_vdsp_xrp-linux-x86_64.a", "X86-64", False, "archive"),
            ("libxring_vdsp_xrp-linux-x86_64.so", "X86-64", False, "shared"),
            ("xring-vdsp-ctl-linux-x86_64", "X86-64", False, "exec"),
        ]
        reports: dict[str, dict] = {}
        sha_lines: list[str] = []
        l2_lines = [
            "=== L2 REPO HYGIENE + DCO + NEGATIVE MUTATION SELF-TEST ===",
            hygiene_out.strip(),
            "",
            "=== L2 DUAL-PASS ELF / ARCHIVE GATES (9 ARTIFACTS) ===",
        ]

        for name, arch, is_ohos, kind in specs:
            p1, objs1 = r1[name]
            p2, _ = r2[name]
            h1, h2 = sha256_file(p1), sha256_file(p2)
            if h1 != h2:
                raise AssertionError(f"Clean R1 != R2 for {name}: {h1} vs {h2}")
            dst = staging_dir / name
            shutil.copy2(p2, dst)
            os.chmod(dst, 0o755 if kind in {"exec", "shared"} else 0o644)
            if kind == "archive":
                rep = audit_archive(name, dst, objs1, llvm_bin)
            else:
                rep = audit_elf(
                    name, dst, arch, is_ohos, kind == "shared", objs1, llvm_bin,
                    sdk_libc_syms=sdk_libc_syms, device_libc_syms=device_libc_syms,
                )
            rep["r1_eq_r2"] = True
            reports[name] = rep
            sha_lines.append(f"{rep['sha256']}  {name}")
            l2_lines.append(json.dumps(rep, indent=2))

        # L2c: Plugin templates cross-build & XVDP packaging (R1 == R2) into current-round staging_dir
        tpl_out_dir = staging_dir / "plugin_templates"
        tpl_cmd: list[str | Path] = [
            sys.executable, "-B", mod_dir / "plugin_templates/build_plugin_templates.py",
            "--out-dir", tpl_out_dir,
            "--cli", staging_dir / "xring-vdsp-ctl-linux-x86_64",
            "--llvm-root", llvm_root,
            "--work-dir", td / "tpl_work",
        ]
        if args.xtensa_gcc:
            tpl_cmd.extend(["--xtensa-gcc", args.xtensa_gcc])
        if args.require_xtensa:
            tpl_cmd.append("--require-xtensa")
        tpl_out = run_cmd(tpl_cmd, env=det_env(td / "env_tpl"))
        tpl_report = json.loads(tpl_out)
        if not tpl_report.get("passed"):
            raise RuntimeError(f"Plugin templates build failed:\n{tpl_out}")
        plugin_manifest_path = tpl_out_dir / "PLUGIN-MANIFEST.json"
        plugin_manifest_sha256 = tpl_report["manifest_sha256"]
        plugin_manifest = verify_stage_artifact_manifest(
            plugin_manifest_path,
            tpl_out_dir,
            expected_manifest_sha256=plugin_manifest_sha256,
            allowed_unhashed={"PLUGIN-MANIFEST.json", "SHA256SUMS.plugins"},
            label="vdsp_l2_plugin_manifest",
        )
        if plugin_manifest["cross_targets_built"] != tpl_report["cross_targets_built"] or (
            plugin_manifest["xtensa_built"] != tpl_report["xtensa_built"]
        ):
            raise RuntimeError("PLUGIN-MANIFEST.json metadata disagrees with build_plugin_templates stdout report")
        l2_lines.append("\n=== L2 PLUGIN TEMPLATES CROSS-BUILD & XVDP AUDIT ===")
        l2_lines.append(tpl_out.strip())
        for so_name, arep in sorted(tpl_report["artifacts"].items()):
            sha_lines.append(f"{arep['so_sha256']}  plugin_templates/{so_name}")
            sha_lines.append(f"{arep['pkg_sha256']}  plugin_templates/{arep['pkg_name']}")

        # L2d: Deterministic example LUT & RPMSG artifacts (R1 == R2)
        ex_reports = generate_example_artifacts_r1_r2(
            staging_dir / "xring-vdsp-ctl-linux-x86_64", td, staging_dir
        )
        l2_lines.append("\n=== L2 DETERMINISTIC EXAMPLE LUT / RPMSG ARTIFACTS ===")
        for fname, erep in ex_reports.items():
            sha_lines.append(f"{erep['sha256']}  {fname}")
            l2_lines.append(json.dumps(erep, indent=2))

        prod_files: dict[str, str] = {}
        for ln in sha_lines:
            digest, rel = ln.split("  ", 1)
            prod_files[rel] = digest

        (staging_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
        run_cmd(["sha256sum", "-c", "--quiet", "SHA256SUMS"], env=det_env(td / "env_sha"), cwd=staging_dir)
        l2_lines.append(f"\nLC_ALL=C sha256sum -c --quiet SHA256SUMS: PASS ({len(sha_lines)}/{len(sha_lines)})")
        (staging_dir / "L2-build-elf-hygiene.log").write_text("\n".join(l2_lines) + "\n", encoding="utf-8")

        prod_manifest = {
            "schema_version": 1,
            "passed": True,
            "station": "F-2",
            "classification": "PRODUCTION_FORMAL_DELIVERY",
            "xtensa_built": plugin_manifest["xtensa_built"],
            "cross_targets_built": plugin_manifest["cross_targets_built"],
            "plugin_manifest_file": "plugin_templates/PLUGIN-MANIFEST.json",
            "plugin_manifest_sha256": plugin_manifest_sha256,
            "sha256sums_file": "SHA256SUMS",
            "sha256sums_count": len(sha_lines),
            "production_elf_artifacts": sorted(reports.keys()),
            "production_example_artifacts": sorted(ex_reports.keys()),
            "files": prod_files,
        }
        prod_manifest_path = staging_dir / "PRODUCTION-MANIFEST.json"
        prod_manifest_path.write_text(json.dumps(prod_manifest, indent=2) + "\n", encoding="utf-8")
        prod_manifest_sha256 = sha256_file(prod_manifest_path)

        staging_unhashed_pre_l3 = {
            "PRODUCTION-MANIFEST.json",
            "SHA256SUMS",
            "L1-host-5mode-fortify3.log",
            "L2-build-elf-hygiene.log",
            "plugin_templates/PLUGIN-MANIFEST.json",
            "plugin_templates/SHA256SUMS.plugins",
        }
        verify_stage_artifact_manifest(
            prod_manifest_path,
            staging_dir,
            expected_manifest_sha256=prod_manifest_sha256,
            allowed_unhashed=staging_unhashed_pre_l3,
            label="vdsp_pre_l3_prod_manifest",
        )

        # L3: Static, dynamic .so, and ASan CLI E2E golden replay strictly consuming current-round manifests
        manifest_l3_flags: list[str | Path] = [
            "--plugin-dir", tpl_out_dir,
            "--plugin-manifest", plugin_manifest_path,
            "--expected-plugin-manifest-sha256", plugin_manifest_sha256,
            "--artifacts-dir", staging_dir,
            "--prod-manifest", prod_manifest_path,
            "--expected-prod-manifest-sha256", prod_manifest_sha256,
        ]
        stock_flags: list[str] = []
        if args.stock_vdsp_lut3d:
            stock_flags.extend(["--stock-vdsp-lut3d", args.stock_vdsp_lut3d])
        if args.stock_npu_fw:
            stock_flags.extend(["--stock-npu-fw", args.stock_npu_fw])

        l3_prod_work = td / "l3_prod"
        l3_prod_work.mkdir(parents=True, exist_ok=True)
        sentinel_file = l3_prod_work / "KEEP_SENTINEL.txt"
        sentinel_nested = l3_prod_work / "keep_nested" / "inner.txt"
        sentinel_nested.parent.mkdir(parents=True, exist_ok=True)
        sentinel_file.write_bytes(b"vdsp-workdir-sentinel-must-survive\n")
        sentinel_nested.write_bytes(b"vdsp-nested-sentinel-must-survive\n")
        sentinel_stat_before = (sentinel_file.stat().st_dev, sentinel_file.stat().st_ino)

        l3_prod = run_cmd(
            [
                sys.executable, "-B", mod_dir / "tests/test_vdsp_xrp_l3_e2e.py",
                "--bin", staging_dir / "xring-vdsp-ctl-linux-x86_64",
                "--work-dir", l3_prod_work,
                *manifest_l3_flags,
                *stock_flags,
            ],
            env=det_env(td / "env_l3_prod"),
        )
        if "VDSP_XRP_L3_E2E_ALL_PASS" not in l3_prod:
            raise RuntimeError(f"L3 static prod failed:\n{l3_prod}")
        if (
            not sentinel_file.is_file()
            or sentinel_file.read_bytes() != b"vdsp-workdir-sentinel-must-survive\n"
            or (sentinel_file.stat().st_dev, sentinel_file.stat().st_ino) != sentinel_stat_before
            or not sentinel_nested.is_file()
            or sentinel_nested.read_bytes() != b"vdsp-nested-sentinel-must-survive\n"
            or list(l3_prod_work.glob("vdsp_l3_*"))
        ):
            raise RuntimeError("L3 static prod violated --work-dir sentinel preservation or leaked temp subdir")

        dyn_dir = td / "l3_dyn_lib"
        dyn_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(staging_dir / "libxring_vdsp_xrp-linux-x86_64.so", dyn_dir / "libxring_vdsp_xrp.so.1")
        dyn_cli = dyn_dir / "xring-vdsp-ctl-dyn"
        run_cmd(
            [
                "/usr/bin/clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3", "-fPIE", "-pie",
                "-Wl,-z,relro,-z,now,-z,noexecstack",
                f"-I{mod_dir / 'include'}", mod_dir / "src/xring_vdsp_ctl_main.c",
                dyn_dir / "libxring_vdsp_xrp.so.1", "-o", dyn_cli,
            ],
            env=det_env(td / "env_l3_dyn_bld"),
        )
        l3_dyn_work = td / "l3_dyn_run"
        l3_dyn_work.mkdir(parents=True, exist_ok=True)
        dyn_sentinel = l3_dyn_work / "KEEP_OPT_O.txt"
        dyn_sentinel.write_bytes(b"vdsp-opt-o-sentinel\n")
        l3_dyn = run_cmd(
            [
                sys.executable, "-O", "-B", mod_dir / "tests/test_vdsp_xrp_l3_e2e.py",
                "--bin", dyn_cli,
                "--ld-library-path", str(dyn_dir),
                "--work-dir", l3_dyn_work,
                *manifest_l3_flags,
                *stock_flags,
            ],
            env=det_env(td / "env_l3_dyn_run"),
        )
        if "VDSP_XRP_L3_E2E_ALL_PASS" not in l3_dyn:
            raise RuntimeError(f"L3 dynamic .so (-O) failed:\n{l3_dyn}")
        if (
            not dyn_sentinel.is_file()
            or dyn_sentinel.read_bytes() != b"vdsp-opt-o-sentinel\n"
            or list(l3_dyn_work.glob("vdsp_l3_*"))
        ):
            raise RuntimeError("L3 dynamic .so (-O) violated --work-dir sentinel preservation")

        asan_cli = td / "l1_asan_ubsan_lsan/xring-vdsp-ctl_asan_ubsan_lsan"
        l3_asan = run_cmd(
            [
                sys.executable, "-B", mod_dir / "tests/test_vdsp_xrp_l3_e2e.py",
                "--bin", asan_cli,
                "--work-dir", td / "l3_asan",
                *manifest_l3_flags,
                *stock_flags,
            ],
            env=det_env(td / "env_l3_asan", {
                "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
                "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
            }),
        )
        if "VDSP_XRP_L3_E2E_ALL_PASS" not in l3_asan:
            raise RuntimeError(f"L3 ASan failed:\n{l3_asan}")

        l3_log = (
            "=== L3 E2E (production -O2 -D_FORTIFY_SOURCE=3, static libxring_vdsp_xrp.a) ===\n"
            + l3_prod.strip()
            + "\n\n=== L3 E2E (production -O2 -D_FORTIFY_SOURCE=3, dynamic libxring_vdsp_xrp.so.1) ===\n"
            + l3_dyn.strip()
            + "\n\n=== L3 E2E (ASan+UBSan+LSan CLI) ===\n"
            + l3_asan.strip()
            + "\n"
        )
        (staging_dir / "L3-e2e-golden-replay.log").write_text(l3_log, encoding="utf-8")

        stock_m = re.search(r"stock_ro_checked=(\d+)", l3_prod)
        stock_count = int(stock_m.group(1)) if stock_m else 0

        summary = {
            "passed": True,
            "station": "F-2",
            "license": "Apache-2.0 OR MIT",
            "atomic_staged_publish": True,
            "strict_current_round_manifest": True,
            "xtensa_toolchain": tpl_report["xtensa_toolchain"],
            "xtensa_built": plugin_manifest["xtensa_built"],
            "plugin_manifest_sha256": plugin_manifest_sha256,
            "prod_manifest_sha256": prod_manifest_sha256,
            "l1_host_modes": list(l1_results.keys()),
            "l1_tsan_stress_runs": args.tsan_runs,
            "l2_hygiene": hygiene_report,
            "l2_elf_artifacts": reports,
            "l2_plugin_templates": tpl_report,
            "l2_example_artifacts": ex_reports,
            "sha256sums_count": len(sha_lines),
            "l3_prod_static_passed": True,
            "l3_prod_shared_passed": True,
            "l3_asan_passed": True,
            "l3_stock_ro_checked": stock_count,
        }
        (staging_dir / "build-gate-report.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8"
        )

        # Final pre-publish closure verification (ensures L3 neither mutated staging nor left stray files)
        verify_dir_manifest_exact(
            staging_dir,
            prod_files,
            allowed_unhashed={
                *staging_unhashed_pre_l3,
                "L3-e2e-golden-replay.log",
                "build-gate-report.json",
            },
            label="vdsp_pre_publish_closure",
        )
        atomic_publish_dir(staging_dir, out_dir)
        staging_dir = None
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        cleanup_staging_dir(staging_dir)
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())
