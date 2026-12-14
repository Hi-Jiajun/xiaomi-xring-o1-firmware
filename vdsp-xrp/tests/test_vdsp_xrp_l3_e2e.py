#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""L3 end-to-end CLI verification harness for xring-vdsp-ctl.

Tests:
  - --version, --help, selftest --json
  - Deterministic .cube <-> 512x512 8x8 Tile <-> XL3D binary round-trip (R1 == R2)
  - Float f64 vs integer Q0.16 tetrahedral & trilinear PSNR quantitative audit
  - Single-byte tamper interception on XL3D LUT bin, XRPM RPMSG frame, and XVDP pkg
  - Malformed .cube (NaN/Inf/range/truncated) & invalid RPMSG (CANCEL_PID bad len) rejection
  - FIFO non-blocking rejection & parent-directory / leaf symlink rejection
  - Live ctypes execution check of freestanding open_lut3d_tile8x8 & open_denoise_3x3 .so
  - Optional read-only compatibility inspection of locally mounted stock vdsp_LUT3D.so / npu_fw.bin
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

REPO_SCRIPTS_DIR = Path(__file__).resolve().parent.parent.parent / "scripts"
if str(REPO_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_SCRIPTS_DIR))

from publish_staging import verify_stage_artifact_manifest  # noqa: E402


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def load_and_verify_plugin_manifest(
    plugin_dir: Path,
    manifest_path: Path | None = None,
    expected_sha256: str | None = None,
) -> dict:
    """Strictly verify current-round PLUGIN-MANIFEST.json and enforce target/Xtensa completeness."""
    pdir = Path(plugin_dir).resolve()
    mpath = Path(manifest_path).resolve() if manifest_path is not None else (pdir / "PLUGIN-MANIFEST.json")
    manifest = verify_stage_artifact_manifest(
        mpath,
        pdir,
        expected_manifest_sha256=expected_sha256,
        allowed_unhashed={"PLUGIN-MANIFEST.json", "SHA256SUMS.plugins"},
        label="vdsp_l3_plugin_manifest",
    )

    targets = manifest.get("cross_targets_built")
    expected_plugins = manifest.get("expected_plugins")
    xtensa_built = manifest.get("xtensa_built")
    check(
        isinstance(targets, list) and len(targets) > 0 and all(isinstance(t, str) for t in targets),
        f"invalid cross_targets_built in PLUGIN-MANIFEST.json: {targets!r}",
    )
    check(
        isinstance(expected_plugins, list)
        and len(expected_plugins) > 0
        and all(isinstance(n, str) for n in expected_plugins),
        f"invalid expected_plugins in PLUGIN-MANIFEST.json: {expected_plugins!r}",
    )
    check(
        isinstance(xtensa_built, bool) and xtensa_built == ("xtensa" in targets),
        f"xtensa_built ({xtensa_built!r}) inconsistent with cross_targets_built ({targets!r})",
    )

    expected_file_keys: set[str] = set()
    for pname in expected_plugins:
        for tgt in targets:
            bin_name = f"{pname}-xtensa.elf" if tgt == "xtensa" else f"{pname}-{tgt}.so"
            pkg_name = f"{pname}-{tgt}.xvdp"
            expected_file_keys.add(bin_name)
            expected_file_keys.add(pkg_name)

    actual_manifest_keys = set(manifest["files"].keys())
    check(
        actual_manifest_keys == expected_file_keys,
        f"PLUGIN-MANIFEST.json file set mismatch: missing={sorted(expected_file_keys - actual_manifest_keys)} "
        f"extra={sorted(actual_manifest_keys - expected_file_keys)}",
    )
    if not xtensa_built:
        stale_xt = [k for k in actual_manifest_keys if "-xtensa." in k]
        check(not stale_xt, f"stale Xtensa files present despite xtensa_built=False: {stale_xt}")
    return manifest


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_cli(
    bin_path: Path,
    args: list[str],
    *,
    ld_lib_path: str | None = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    if ld_lib_path:
        prev = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = f"{ld_lib_path}:{prev}" if prev else ld_lib_path
    return subprocess.run(
        [str(bin_path), *args],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def expect_rc(proc: subprocess.CompletedProcess[str], rc: int, label: str) -> None:
    if proc.returncode != rc:
        raise AssertionError(
            f"[{label}] expected rc={rc}, got rc={proc.returncode}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    if rc != 0 and not proc.stderr.strip():
        raise AssertionError(f"[{label}] non-zero rc={rc} emitted empty stderr")


class PluginDesc(ctypes.Structure):
    _fields_ = [
        ("abi_version", ctypes.c_uint32),
        ("op_id", ctypes.c_uint32),
        ("max_scratch_bytes", ctypes.c_uint32),
        ("min_buffers", ctypes.c_uint32),
        ("max_buffers", ctypes.c_uint32),
        ("name", ctypes.c_char * 24),
    ]


class PluginArgs(ctypes.Structure):
    _fields_ = [
        ("in_buf", ctypes.c_void_p),
        ("in_bytes", ctypes.c_size_t),
        ("out_buf", ctypes.c_void_p),
        ("out_bytes", ctypes.c_size_t),
        ("aux_buf", ctypes.c_void_p),
        ("aux_bytes", ctypes.c_size_t),
        ("width", ctypes.c_uint32),
        ("height", ctypes.c_uint32),
        ("stride", ctypes.c_uint32),
        ("param0", ctypes.c_uint32),
        ("param1", ctypes.c_uint32),
    ]


def verify_plugin_so_runtime(plugin_dir: Path, tile_path: Path, *, require_all: bool = True) -> int:
    checks = 0
    lut_so_path = plugin_dir / "open_lut3d_tile8x8-linux-x86_64.so"
    dn_so_path = plugin_dir / "open_denoise_3x3-linux-x86_64.so"
    smoke_so_path = plugin_dir / "open_pil_smoke-linux-x86_64.so"

    if require_all:
        for req_so in (lut_so_path, dn_so_path, smoke_so_path):
            check(req_so.is_file() and not req_so.is_symlink(), f"missing required host plugin .so: {req_so.name}")

    if lut_so_path.is_file():
        lib = ctypes.CDLL(str(lut_so_path))
        lib.xring_vdsp_plugin_get_desc.restype = ctypes.POINTER(PluginDesc)
        lib.xring_vdsp_plugin_exec.argtypes = [ctypes.POINTER(PluginArgs)]
        lib.xring_vdsp_plugin_exec.restype = ctypes.c_int

        desc = lib.xring_vdsp_plugin_get_desc().contents
        check(desc.abi_version == 1 and desc.op_id == 0x80000001, 'desc.abi_version == 1 and desc.op_id == 0x80000001')
        tile = tile_path.read_bytes()
        check(len(tile) == 512 * 512 * 3, 'len(tile) == 512 * 512 * 3')
        w, h = 16, 16
        in_buf = bytes((i * 19) & 0xFF for i in range(w * h * 3))
        out_buf = (ctypes.c_ubyte * (w * h * 3))()
        in_arr = (ctypes.c_ubyte * len(in_buf)).from_buffer_copy(in_buf)
        aux_arr = (ctypes.c_ubyte * len(tile)).from_buffer_copy(tile)

        args = PluginArgs(
            in_buf=ctypes.addressof(in_arr),
            in_bytes=len(in_buf),
            out_buf=ctypes.addressof(out_buf),
            out_bytes=len(in_buf),
            aux_buf=ctypes.addressof(aux_arr),
            aux_bytes=len(tile),
            width=w,
            height=h,
            stride=0,
            param0=0,
            param1=0,
        )
        check(lib.xring_vdsp_plugin_exec(ctypes.byref(args)) == 0, 'lib.xring_vdsp_plugin_exec(ctypes.byref(args)) == 0')
        # Reject output overlapping aux 3D LUT buffer
        args.out_buf = ctypes.addressof(aux_arr)
        check(lib.xring_vdsp_plugin_exec(ctypes.byref(args)) != 0, 'lib.xring_vdsp_plugin_exec(ctypes.byref(args)) != 0')
        checks += 3

    if dn_so_path.is_file():
        lib = ctypes.CDLL(str(dn_so_path))
        lib.xring_vdsp_plugin_get_desc.restype = ctypes.POINTER(PluginDesc)
        lib.xring_vdsp_plugin_exec.argtypes = [ctypes.POINTER(PluginArgs)]
        lib.xring_vdsp_plugin_exec.restype = ctypes.c_int

        desc = lib.xring_vdsp_plugin_get_desc().contents
        check(desc.abi_version == 1 and desc.op_id == 0x80000002, 'desc.abi_version == 1 and desc.op_id == 0x80000002')

        # Create a 9x9 luma plane with sharp vertical edge (left=20, right=220) + 1 noisy impulse at (2,2)=28
        w, h = 9, 9
        img = bytearray(w * h)
        for y in range(h):
            for x in range(w):
                img[y * w + x] = 20 if x < 4 else 220
        img[2 * w + 2] = 30  # small noise within threshold=24
        in_arr = (ctypes.c_ubyte * (w * h)).from_buffer_copy(img)
        out_buf = (ctypes.c_ubyte * (w * h))()

        args = PluginArgs(
            in_buf=ctypes.addressof(in_arr),
            in_bytes=w * h,
            out_buf=ctypes.addressof(out_buf),
            out_bytes=w * h,
            aux_buf=0,
            aux_bytes=0,
            width=w,
            height=h,
            stride=0,
            param0=24,
            param1=0,
        )
        check(lib.xring_vdsp_plugin_exec(ctypes.byref(args)) == 0, 'lib.xring_vdsp_plugin_exec(ctypes.byref(args)) == 0')
        # Noise reduced toward 20 with proper bilateral center weight 4*(thresh+1)=100
        # (w_nbr=12*15=180 => (30*100 + 20*180 + 140)/280 = 24), sharp edge stays sharp!
        check(out_buf[2 * w + 2] == 24, 'out_buf[2 * w + 2] == 24')
        check(out_buf[4 * w + 3] == 20 and out_buf[4 * w + 4] == 220, 'out_buf[4 * w + 3] == 20 and out_buf[4 * w + 4] == 220')
        # Reject in-place and partial-overlap calls
        args.out_buf = args.in_buf
        check(lib.xring_vdsp_plugin_exec(ctypes.byref(args)) != 0, 'lib.xring_vdsp_plugin_exec(ctypes.byref(args)) != 0')
        args.out_buf = ctypes.addressof(in_arr) + 1
        args.out_bytes = w * h - 1
        args.height = h - 1
        check(lib.xring_vdsp_plugin_exec(ctypes.byref(args)) != 0, 'lib.xring_vdsp_plugin_exec(ctypes.byref(args)) != 0')
        checks += 5

    if smoke_so_path.is_file():
        lib = ctypes.CDLL(str(smoke_so_path))
        lib.xring_vdsp_plugin_get_desc.restype = ctypes.POINTER(PluginDesc)
        lib.xring_vdsp_plugin_exec.argtypes = [ctypes.POINTER(PluginArgs)]
        lib.xring_vdsp_plugin_exec.restype = ctypes.c_int

        desc = lib.xring_vdsp_plugin_get_desc().contents
        check(desc.abi_version == 1 and desc.op_id == 0x80000003, 'desc.abi_version == 1 and desc.op_id == 0x80000003')
        n = 64
        in_data = bytes((i * 7 + 3) & 0xFF for i in range(n))
        in_arr = (ctypes.c_ubyte * n).from_buffer_copy(in_data)
        out_buf = (ctypes.c_ubyte * n)()
        key = 0x5A
        args = PluginArgs(
            in_buf=ctypes.addressof(in_arr),
            in_bytes=n,
            out_buf=ctypes.addressof(out_buf),
            out_bytes=n,
            aux_buf=0,
            aux_bytes=0,
            width=n,
            height=1,
            stride=0,
            param0=key,
            param1=0,
        )
        check(lib.xring_vdsp_plugin_exec(ctypes.byref(args)) == 0, 'lib.xring_vdsp_plugin_exec(ctypes.byref(args)) == 0')
        for i in range(n):
            check(out_buf[i] == (in_data[i] ^ ((key + i) & 0xFF)), 'out_buf[i] == (in_data[i] ^ ((key + i) & 0xFF))')
        # Reject partial overlap
        args.out_buf = ctypes.addressof(in_arr) + 4
        args.out_bytes = n - 4
        args.width = n - 4
        check(lib.xring_vdsp_plugin_exec(ctypes.byref(args)) != 0, 'lib.xring_vdsp_plugin_exec(ctypes.byref(args)) != 0')
        # P1-03: exact 65536B passes, 65537B rejected, unequal in/out length rejected, aux rejected
        big_in = (ctypes.c_ubyte * 65537)(*[(i * 13 + 7) & 0xFF for i in range(65537)])
        big_out = (ctypes.c_ubyte * 65537)()
        ok_max = PluginArgs(
            in_buf=ctypes.addressof(big_in), in_bytes=65536,
            out_buf=ctypes.addressof(big_out), out_bytes=65536,
            aux_buf=0, aux_bytes=0, width=65536, height=1, stride=0, param0=0x33, param1=0,
        )
        check(lib.xring_vdsp_plugin_exec(ctypes.byref(ok_max)) == 0, "smoke .so 65536B exact must pass")
        check(big_out[65535] == (big_in[65535] ^ ((0x33 + 255) & 0xFF)), "smoke .so byte 65535 mismatch")
        over_max = PluginArgs(
            in_buf=ctypes.addressof(big_in), in_bytes=65537,
            out_buf=ctypes.addressof(big_out), out_bytes=65537,
            aux_buf=0, aux_bytes=0, width=65537, height=1, stride=0, param0=0x33, param1=0,
        )
        check(lib.xring_vdsp_plugin_exec(ctypes.byref(over_max)) != 0, "smoke .so 65537B must be rejected")
        mismatch_len = PluginArgs(
            in_buf=ctypes.addressof(big_in), in_bytes=128,
            out_buf=ctypes.addressof(big_out), out_bytes=64,
            aux_buf=0, aux_bytes=0, width=64, height=1, stride=0, param0=0x33, param1=0,
        )
        check(lib.xring_vdsp_plugin_exec(ctypes.byref(mismatch_len)) != 0, "smoke .so unequal lengths must fail")
        with_aux = PluginArgs(
            in_buf=ctypes.addressof(in_arr), in_bytes=n,
            out_buf=ctypes.addressof(out_buf), out_bytes=n,
            aux_buf=ctypes.addressof(in_arr), aux_bytes=n, width=n, height=1, stride=0, param0=0x33, param1=0,
        )
        check(lib.xring_vdsp_plugin_exec(ctypes.byref(with_aux)) != 0, "smoke .so aux buffer must be rejected")
        checks += 7

    return checks


def main() -> int:
    ap = argparse.ArgumentParser(description="Run L3 E2E CLI checks for xring-vdsp-ctl.")
    ap.add_argument("--bin", required=True, help="Path to xring-vdsp-ctl executable.")
    ap.add_argument("--work-dir", required=True, help="NVMe scratch directory.")
    ap.add_argument("--ld-library-path", help="Optional LD_LIBRARY_PATH for dynamic .so testing.")
    ap.add_argument("--plugin-dir", help="Optional directory containing built plugin .so/.xvdp artifacts.")
    ap.add_argument("--plugin-manifest", help="Optional explicit path to current-round PLUGIN-MANIFEST.json.")
    ap.add_argument(
        "--expected-plugin-manifest-sha256",
        help="Optional expected SHA-256 digest of current-round PLUGIN-MANIFEST.json.",
    )
    ap.add_argument("--artifacts-dir", help="Optional current-round staging directory for production manifest check.")
    ap.add_argument("--prod-manifest", help="Optional current-round PRODUCTION-MANIFEST.json path.")
    ap.add_argument(
        "--expected-prod-manifest-sha256",
        help="Optional expected SHA-256 digest of current-round PRODUCTION-MANIFEST.json.",
    )
    ap.add_argument("--stock-vdsp-lut3d", help="Optional read-only path to local stock vdsp_LUT3D.so.")
    ap.add_argument("--stock-npu-fw", help="Optional read-only path to local stock npu_fw.bin.")
    args = ap.parse_args()

    bin_path = Path(args.bin).resolve()
    work_parent = Path(args.work_dir).resolve()
    wstr = str(work_parent)
    if wstr == "/tmp" or wstr.startswith("/tmp/") or wstr == "/dev/shm" or wstr.startswith("/dev/shm/"):
        raise SystemExit("Refusing RAM-backed /tmp or /dev/shm; pass an NVMe --work-dir.")
    if work_parent.exists() and not work_parent.is_dir():
        raise SystemExit(f"--work-dir exists and is not a directory: {work_parent}")
    work_parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="vdsp_l3_", dir=str(work_parent)))
    ldp = args.ld_library_path
    passed = 0
    stock_ro_checked = 0

    try:
        # 1. --version, --help, selftest
        p = run_cli(bin_path, ["--version"], ld_lib_path=ldp)
        expect_rc(p, 0, "version")
        check("xring-vdsp-ctl 1.0.0" in p.stdout, '"xring-vdsp-ctl 1.0.0" in p.stdout')

        p = run_cli(bin_path, ["--help"], ld_lib_path=ldp)
        expect_rc(p, 0, "help")

        p = run_cli(bin_path, ["selftest", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "selftest")
        st = json.loads(p.stdout)
        check(st["selftest"] == "PASS" and st["lut_max_abs_err"] <= 1 and st["lut_psnr_db"] >= 55.0, 'st["selftest"] == "PASS" and st["lut_max_abs_err"] <= 1 and st["lut_psnr_db"] >= 55.0')
        passed += 3

        # 2. Deterministic .cube -> 8x8 tile -> XL3D bin -> .cube round-trip (R1 == R2)
        c1 = work / "warm_17_r1.cube"
        c2 = work / "warm_17_r2.cube"
        for out_p in (c1, c2):
            p = run_cli(bin_path, [
                "lut-convert", "--gen-preset", "warm", "--src-dim", "17",
                "--out", str(out_p), "--out-format", "cube", "--json",
            ], ld_lib_path=ldp)
            expect_rc(p, 0, "gen_warm_cube")
        check(sha256_file(c1) == sha256_file(c2), 'sha256_file(c1) == sha256_file(c2)')

        p = run_cli(bin_path, ["lut-validate", "--in", str(c1), "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "validate_warm_cube")
        vj = json.loads(p.stdout)
        check(vj["valid"] and vj["dim"] == 17 and vj["entries"] == 4913, 'vj["valid"] and vj["dim"] == 17 and vj["entries"] == 4913')

        t1 = work / "warm_tile8x8_r1.raw"
        t2 = work / "warm_tile8x8_r2.raw"
        for out_p in (t1, t2):
            p = run_cli(bin_path, [
                "lut-convert", "--in", str(c1), "--out", str(out_p),
                "--out-format", "tile8x8", "--json",
            ], ld_lib_path=ldp)
            expect_rc(p, 0, "cube_to_tile8x8")
        check(t1.stat().st_size == 786432 and sha256_file(t1) == sha256_file(t2), 't1.stat().st_size == 786432 and sha256_file(t1) == sha256_file(t2)')

        p = run_cli(bin_path, ["lut-validate", "--in", str(t1), "--format", "tile8x8", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "validate_tile8x8")
        check(json.loads(p.stdout)["dim"] == 64, 'json.loads(p.stdout)["dim"] == 64')

        xl1 = work / "warm_tile8x8_u16_r1.xl3d"
        xl2 = work / "warm_tile8x8_u16_r2.xl3d"
        for out_p in (xl1, xl2):
            p = run_cli(bin_path, [
                "lut-convert", "--in", str(t1), "--in-format", "tile8x8",
                "--out", str(out_p), "--out-format", "bin",
                "--layout", "tile8x8", "--sample-fmt", "u16", "--json",
            ], ld_lib_path=ldp)
            expect_rc(p, 0, "tile_to_xl3d")
        check(sha256_file(xl1) == sha256_file(xl2), 'sha256_file(xl1) == sha256_file(xl2)')

        p = run_cli(bin_path, ["lut-validate", "--in", str(xl1), "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "validate_xl3d")
        check(json.loads(p.stdout)["has_crc32"] is True, 'json.loads(p.stdout)["has_crc32"] is True')

        # Single-byte tamper on XL3D must fail (rc=1)
        bad_xl = work / "warm_tampered.xl3d"
        raw_xl = bytearray(xl1.read_bytes())
        raw_xl[-7] ^= 0x01
        bad_xl.write_bytes(raw_xl)
        p = run_cli(bin_path, ["lut-validate", "--in", str(bad_xl)], ld_lib_path=ldp)
        expect_rc(p, 1, "tampered_xl3d_rejected")
        passed += 8

        # 3. lut-apply golden frame float vs fixed Q0.16 quantitative PSNR audit
        out_f64 = work / "frame_f64.rgb"
        out_q16 = work / "frame_q16.rgb"
        p = run_cli(bin_path, [
            "lut-apply", "--lut", str(xl1), "--gen-test-frame", "128x128",
            "--out", str(out_f64), "--interp", "tetrahedral", "--compare-fixed", "--json",
        ], ld_lib_path=ldp)
        expect_rc(p, 0, "lut_apply_compare_tet")
        mj = json.loads(p.stdout)
        check(mj["pixels"] == 16384 and mj["max_abs_err"] <= 1 and mj["psnr_db"] >= 58.0, 'mj["pixels"] == 16384 and mj["max_abs_err"] <= 1 and mj["psnr_db"] >= 58.0')

        p = run_cli(bin_path, [
            "lut-apply", "--lut", str(xl1), "--gen-test-frame", "128x128",
            "--out", str(out_q16), "--interp", "tetrahedral", "--fixed",
            "--ref", str(out_f64), "--json",
        ], ld_lib_path=ldp)
        expect_rc(p, 0, "lut_apply_fixed_ref")
        mj2 = json.loads(p.stdout)
        check(mj2["max_abs_err"] <= 1 and mj2["psnr_db"] >= 58.0, 'mj2["max_abs_err"] <= 1 and mj2["psnr_db"] >= 58.0')
        passed += 2

        # 4. Malformed .cube rejection (NaN, Inf, out-of-range) & ASan OOB auto-detect regression
        bad_cube = work / "bad_nan.cube"
        bad_cube.write_text("LUT_3D_SIZE 2\nNaN 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n", encoding="utf-8")
        expect_rc(run_cli(bin_path, ["lut-validate", "--in", str(bad_cube)], ld_lib_path=ldp), 1, "cube_nan_rejected")

        # Exact 786,432-byte pure ASCII buffer (no NUL) attacking auto-format detection under ASan!
        ascii_786k = work / "ascii_786432_nonul.raw"
        ascii_786k.write_bytes(b"A" * 786432)
        p = run_cli(bin_path, ["lut-validate", "--in", str(ascii_786k), "--format", "auto", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "ascii_786k_autodetect_no_oob")
        check(json.loads(p.stdout)["format"] == "tile8x8", 'json.loads(p.stdout)["format"] == "tile8x8"')

        # Verify repo open_identity_5.cube preset if present
        preset_cube = Path(__file__).resolve().parent.parent / "presets/open_identity_5.cube"
        if preset_cube.is_file():
            p = run_cli(bin_path, ["lut-validate", "--in", str(preset_cube), "--json"], ld_lib_path=ldp)
            expect_rc(p, 0, "preset_open_identity_5_valid")
            check(json.loads(p.stdout)["dim"] == 5, 'json.loads(p.stdout)["dim"] == 5')

        # Round-2 adversarial CLI regressions:
        # 4a. Uninitialized stack `diag` regression on invalid tile8x8 & XL3D in lut-convert (under ASan pattern-init!)
        short_tile = work / "short_tile.raw"
        short_tile.write_bytes(b"0123456789")
        expect_rc(run_cli(bin_path, [
            "lut-convert", "--in", str(short_tile), "--in-format", "tile8x8",
            "--out", str(work / "never.cube"), "--out-format", "cube",
        ], ld_lib_path=ldp), 1, "convert_bad_tile_no_uninit_diag")
        expect_rc(run_cli(bin_path, [
            "lut-convert", "--in", str(bad_xl), "--in-format", "bin",
            "--out", str(work / "never2.cube"), "--out-format", "cube",
        ], ld_lib_path=ldp), 1, "convert_bad_xl3d_no_uninit_diag")

        # 4b. Non-unit domain --compare-fixed must fail closed (rc=1) and --compare-fixed + --ref rejected (rc=2)
        nu_cube = work / "non_unit.cube"
        nu_cube.write_text(
            'TITLE "NONUNIT"\nDOMAIN_MIN 0.1 0.1 0.1\nDOMAIN_MAX 0.9 0.9 0.9\nLUT_3D_SIZE 2\n'
            "0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            encoding="utf-8",
        )
        expect_rc(run_cli(bin_path, [
            "lut-apply", "--lut", str(nu_cube), "--gen-test-frame", "4x4",
            "--out", str(work / "nu_out.raw"), "--compare-fixed", "--json",
        ], ld_lib_path=ldp), 1, "compare_fixed_non_unit_fails_closed")
        expect_rc(run_cli(bin_path, [
            "lut-apply", "--lut", str(xl1), "--gen-test-frame", "4x4",
            "--out", str(work / "mutex.raw"), "--compare-fixed", "--ref", str(out_f64),
        ], ld_lib_path=ldp), 2, "compare_fixed_and_ref_mutually_exclusive")

        # 4c. Explicit --dim != 64 with tile8x8 rejected (rc=2)
        expect_rc(run_cli(bin_path, [
            "lut-convert", "--gen-preset", "identity", "--src-dim", "5",
            "--out", str(work / "bad_dim.raw"), "--out-format", "tile8x8", "--dim", "17",
        ], ld_lib_path=ldp), 2, "tile8x8_rejects_dim_17")
        expect_rc(run_cli(bin_path, [
            "lut-convert", "--gen-preset", "identity", "--src-dim", "5",
            "--out", str(work / "bad_dim.xl3d"), "--out-format", "bin", "--layout", "tile8x8", "--dim", "17",
        ], ld_lib_path=ldp), 2, "bin_tile8x8_rejects_dim_17")

        # 4d. Long '#' comment (>255B) in .cube accepted
        long_cmt = work / "long_cmt.cube"
        long_cmt.write_text(
            "# " + ("C" * 400) + "\nLUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            encoding="utf-8",
        )
        expect_rc(run_cli(bin_path, ["lut-validate", "--in", str(long_cmt), "--json"], ld_lib_path=ldp),
                  0, "cube_long_comment_accepted")

        # 4e. Auto-format edge cases at exact 786,432 B
        tile_xl_pix = work / "tile_xl3d_pixels.raw"
        tile_xl_pix.write_bytes(b"XL3D" + b"\x40" * (786432 - 4))
        p = run_cli(bin_path, ["lut-validate", "--in", str(tile_xl_pix), "--format", "auto", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "tile8x8_xl3d_pixels_autodetect")
        check(json.loads(p.stdout)["format"] == "tile8x8", 'json.loads(p.stdout)["format"] == "tile8x8"')

        trunc_xl = work / "trunc_xl3d_786k.xl3d"
        trunc_xl.write_bytes(b"XL3D\x01\x00\x02\x00\x40\x00" + b"\x00" * (786432 - 10))
        expect_rc(run_cli(bin_path, ["lut-validate", "--in", str(trunc_xl), "--format", "auto"], ld_lib_path=ldp),
                  1, "truncated_xl3d_786k_rejected")

        body_cube = "LUT_3D_SIZE 2\n0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n"
        pad_bytes = 786432 - len(body_cube)
        pad_line = "# " + ("y" * 197) + "\n"
        n_full, rem = divmod(pad_bytes, len(pad_line))
        if rem == 1:
            n_full -= 1
            rem += len(pad_line)
        tail_cmt = ("#" + ("z" * (rem - 2)) + "\n") if rem >= 2 else ""
        cube_786k = work / "long_hdr_786k.cube"
        cube_786k.write_bytes((pad_line * n_full + tail_cmt + body_cube).encode("ascii"))
        check(cube_786k.stat().st_size == 786432, 'cube_786k.stat().st_size == 786432')
        p = run_cli(bin_path, ["lut-validate", "--in", str(cube_786k), "--format", "auto", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "cube_786k_long_hdr_autodetect")
        cj = json.loads(p.stdout)
        check(cj["format"] == "cube" and cj["dim"] == 2, 'cj["format"] == "cube" and cj["dim"] == 2')

        # 4f. Option errors must return rc=2 with non-empty stderr (expect_rc enforces stderr!)
        expect_rc(run_cli(bin_path, ["rpmsg-encode", "--channel", "99"], ld_lib_path=ldp), 2, "bad_channel_stderr")
        expect_rc(run_cli(bin_path, ["plugin-check", "--arch", "mips"], ld_lib_path=ldp), 2, "bad_arch_stderr")
        expect_rc(run_cli(bin_path, ["plugin-pack", "--max-pool-kb", "0"], ld_lib_path=ldp), 2, "bad_pool_stderr")

        # 4g. plugin-pack --max-pool-kb 32768 without --arch honors user pool on 20 MiB .bss ELF,
        # and plugin-check --max-pool-kb 4096 rejects the resulting package manifest!
        big_elf = bytearray(0x2000)
        big_elf[0:4] = b"\x7fELF"
        big_elf[4], big_elf[5], big_elf[6] = 2, 1, 1
        struct.pack_into("<HHI", big_elf, 16, 3, 183, 1)
        struct.pack_into("<Q", big_elf, 32, 64)
        struct.pack_into("<HHH", big_elf, 52, 64, 56, 1)
        struct.pack_into("<IIQQQQQQ", big_elf, 64, 1, 6, 0x1000, 0x1000, 0x1000, 0x1000, 20 * 1024 * 1024, 0x1000)
        big_elf_p = work / "big_bss.so"
        big_pkg_p = work / "big_bss.xvdp"
        big_elf_p.write_bytes(big_elf)
        expect_rc(run_cli(bin_path, [
            "plugin-pack", "--in", str(big_elf_p), "--out", str(big_pkg_p),
            "--op-id", "0x80000009", "--name", "big_bss_test", "--max-pool-kb", "32768", "--json",
        ], ld_lib_path=ldp), 0, "plugin_pack_auto_arch_honors_max_pool")
        expect_rc(run_cli(bin_path, [
            "plugin-check", "--in", str(big_pkg_p), "--max-pool-kb", "4096",
        ], ld_lib_path=ldp), 1, "plugin_check_rejects_manifest_over_policy")
        expect_rc(run_cli(bin_path, [
            "plugin-check", "--in", str(big_pkg_p), "--max-pool-kb", "32768", "--json",
        ], ld_lib_path=ldp), 0, "plugin_check_accepts_matching_policy")

        # 4h. 64^3 non-unit-domain .cube -> tile8x8 must honor --interp trilinear vs tetrahedral
        nu64_lines = [
            'TITLE "NONUNIT_64_NONLIN"\n',
            "DOMAIN_MIN 0.1 0.1 0.1\n",
            "DOMAIN_MAX 0.9 0.9 0.9\n",
            "LUT_3D_SIZE 64\n",
        ]
        # Checkerboard/parity lattice produces sharp difference between trilinear and tetrahedral!
        for b in range(64):
            for g in range(64):
                for r in range(64):
                    v = 1.0 if ((r & 1) and (g & 1) and not (b & 1)) else 0.0
                    nu64_lines.append(f"{v:.1f} {v:.1f} {v:.1f}\n")
        nu64_cube = work / "nu64.cube"
        nu64_cube.write_text("".join(nu64_lines), encoding="utf-8")
        t_tri = work / "nu64_tri.raw"
        t_tet = work / "nu64_tet.raw"
        expect_rc(run_cli(bin_path, [
            "lut-convert", "--in", str(nu64_cube), "--out", str(t_tri),
            "--out-format", "tile8x8", "--interp", "trilinear",
        ], ld_lib_path=ldp), 0, "nu64_tile8x8_trilinear")
        expect_rc(run_cli(bin_path, [
            "lut-convert", "--in", str(nu64_cube), "--out", str(t_tet),
            "--out-format", "tile8x8", "--interp", "tetrahedral",
        ], ld_lib_path=ldp), 0, "nu64_tile8x8_tetrahedral")
        check(sha256_file(t_tri) != sha256_file(t_tet), "64^3 non-unit tile8x8 ignored --interp!")
        passed += 21

        # 5. RPMSG encode / inspect round-trip + tamper + invalid CANCEL_PID rejection
        rp_f = work / "cancel_pid.xrpm"
        p = run_cli(bin_path, [
            "rpmsg-encode", "--out", str(rp_f), "--format", "frame",
            "--channel", "0", "--seq", "42", "--dir", "req",
            "--pid", "1234", "--tid", "1234", "--cmd", "100", "--msg-id", "0x1001",
            "--payload-hex", "d2040000", "--json",
        ], ld_lib_path=ldp)
        expect_rc(p, 0, "rpmsg_encode_frame")
        p = run_cli(bin_path, ["rpmsg-inspect", "--in", str(rp_f), "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "rpmsg_inspect_frame")
        rj = json.loads(p.stdout)
        check(rj["valid"] and rj["cmd"] == 100 and rj["seq_no"] == 42 and rj["payload_len"] == 4, 'rj["valid"] and rj["cmd"] == 100 and rj["seq_no"] == 42 and rj["payload_len"] == 4')

        bad_rp = work / "cancel_pid_bad.xrpm"
        raw_rp = bytearray(rp_f.read_bytes())
        raw_rp[10] ^= 0x01
        bad_rp.write_bytes(raw_rp)
        expect_rc(run_cli(bin_path, ["rpmsg-inspect", "--in", str(bad_rp)], ld_lib_path=ldp), 1, "rpmsg_tamper_rejected")

        # CANCEL_PID with 2-byte payload must fail
        expect_rc(run_cli(bin_path, [
            "rpmsg-encode", "--out", str(work / "bad_cancel.xrpm"),
            "--pid", "1", "--tid", "1", "--cmd", "100", "--msg-id", "0x1001",
            "--payload-hex", "0102",
        ], ld_lib_path=ldp), 1, "rpmsg_cancel_bad_len_rejected")
        passed += 4

        # 6. Hardened I/O negative tests (symlink leaf, symlink parent dir, FIFO, 0-byte file)
        empty_f = work / "empty.cube"
        empty_f.write_bytes(b"")
        expect_rc(run_cli(bin_path, ["lut-validate", "--in", str(empty_f)], ld_lib_path=ldp), 2, "empty_file_rc2")

        leaf_lnk = work / "leaf.cube"
        os.symlink(c1, leaf_lnk)
        expect_rc(run_cli(bin_path, ["lut-validate", "--in", str(leaf_lnk)], ld_lib_path=ldp), 2, "leaf_symlink_rejected")

        sub_dir = work / "real_sub"
        sub_dir.mkdir()
        dir_lnk = work / "sym_sub"
        os.symlink(sub_dir, dir_lnk)
        expect_rc(run_cli(bin_path, [
            "rpmsg-encode", "--out", str(dir_lnk / "out.xrpm"),
            "--pid", "1", "--tid", "1", "--cmd", "1", "--msg-id", "1",
        ], ld_lib_path=ldp), 2, "parent_dir_symlink_write_rejected")

        fifo_p = work / "pipe.fifo"
        os.mkfifo(fifo_p)
        expect_rc(run_cli(bin_path, ["lut-validate", "--in", str(fifo_p)], ld_lib_path=ldp), 2, "fifo_nonblock_rejected")
        passed += 4

        # 6b. probe-dev subcommand (mock + POSIX hardened fail-closed cases)
        p = run_cli(bin_path, ["probe-dev", "--dev", "/dev/xvp_queue", "--mock", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "probe_dev_mock_json")
        pdj = json.loads(p.stdout)
        check(
            pdj["ok"] is True
            and pdj["probed"] is True
            and pdj["mock"] is True
            and pdj["errno"] == 0
            and pdj["node"]["is_chr"] is True
            and pdj["node"]["major"] == 10
            and pdj["node"]["minor"] == 299
            and pdj["ioctls"]["unmap_noop_cmd"] == "0xc0185805"
            and pdj["ioctls"]["unmap_noop_attempted"] is True
            and pdj["ioctls"]["unmap_noop_rc"] == 0
            and pdj["ioctls"]["cancel_bounds_cmd"] == "0xc00c5802"
            and pdj["ioctls"]["cancel_bounds_attempted"] is True
            and pdj["ioctls"]["cancel_bounds_rc"] == -22
            and pdj["queue_state"]["detected_queues"] == 4
            and pdj["queue_state"]["max_priority"] == 3
            and pdj["queue_state"]["exception_active"] is False
            and pdj["limits"]["open_op_id_min"] == "0x80000000",
            'pdj["ok"] is True and pdj["probed"] is True and pdj["mock"] is True and pdj["errno"] == 0 and pdj...',
        )

        p = run_cli(bin_path, ["probe-dev", "--mock"], ld_lib_path=ldp)
        expect_rc(p, 0, "probe_dev_mock_text")
        check("queues=4" in p.stdout and "max_prio=3" in p.stdout, '"queues=4" in p.stdout and "max_prio=3" in p.stdout')

        p = run_cli(bin_path, ["probe-dev", "--mock", "--mdr-dev", "/dev/xrp-mdr", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "probe_dev_mock_mdr_absent")
        pdj_mdr = json.loads(p.stdout)
        check(pdj_mdr["ok"] is True and pdj_mdr["mdr"]["checked"] is True and pdj_mdr["mdr"]["present"] is False, 'pdj_mdr["ok"] is True and pdj_mdr["mdr"]["checked"] is True and pdj_mdr["mdr"]["present"] is False')

        p = run_cli(bin_path, ["probe-dev", "--mock", "--mdr-dev", "/dev/custom_mdr", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "probe_dev_mock_custom_mdr_absent")
        pdj_cmdr = json.loads(p.stdout)
        check(
            pdj_cmdr["ok"] is True
            and pdj_cmdr["mdr"]["checked"] is True
            and pdj_cmdr["mdr"]["present"] is False
            and pdj_cmdr["mdr"]["rc"] == -2,
            'pdj_cmdr["ok"] is True and pdj_cmdr["mdr"]["checked"] is True and pdj_cmdr["mdr"]["present"] is F...',
        )

        p = run_cli(
            bin_path,
            ["probe-dev", "--mock", "--dev", "/dev/xvp_queue", "--mdr-dev", "/dev/xvp_queue", "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "probe_dev_mock_aliased_mdr_enotty")
        pdj_alias = json.loads(p.stdout)
        check(pdj_alias["ok"] is False and pdj_alias["stage"] == "mdr_query" and pdj_alias["neg_errno"] == -25, 'pdj_alias["ok"] is False and pdj_alias["stage"] == "mdr_query" and pdj_alias["neg_errno"] == -25')

        # POSIX fail-closed checks: regular file (-ENODEV), leaf symlink (-ELOOP), parent symlink (-ELOOP),
        # FIFO (-ENODEV), missing node (-ENOENT), real /dev/null char dev (-ENOTTY)
        p = run_cli(bin_path, ["probe-dev", "--dev", str(c1), "--json"], ld_lib_path=ldp)
        expect_rc(p, 1, "probe_dev_rejects_regfile")
        rj_reg = json.loads(p.stdout)
        check(
            rj_reg["ok"] is False
            and rj_reg["node"]["is_chr"] is False
            and rj_reg["neg_errno"] == -19
            and rj_reg["ioctls"]["unmap_noop_attempted"] is False
            and rj_reg["ioctls"]["unmap_noop_rc"] is None
            and rj_reg["ioctls"]["cancel_bounds_attempted"] is False
            and rj_reg["ioctls"]["cancel_bounds_rc"] is None,
            'rj_reg["ok"] is False and rj_reg["node"]["is_chr"] is False and rj_reg["neg_errno"] == -19 and rj...',
        )

        p = run_cli(bin_path, ["probe-dev", "--dev", str(leaf_lnk), "--json"], ld_lib_path=ldp)
        expect_rc(p, 1, "probe_dev_rejects_leaf_symlink")
        rj_lnk = json.loads(p.stdout)
        check(rj_lnk["ok"] is False and rj_lnk["node"]["is_symlink"] is True and rj_lnk["neg_errno"] == -40, 'rj_lnk["ok"] is False and rj_lnk["node"]["is_symlink"] is True and rj_lnk["neg_errno"] == -40')

        p = run_cli(bin_path, ["probe-dev", "--dev", str(dir_lnk / "xvp_queue"), "--json"], ld_lib_path=ldp)
        expect_rc(p, 1, "probe_dev_rejects_parent_symlink")
        rj_pdir = json.loads(p.stdout)
        check(rj_pdir["ok"] is False and rj_pdir["neg_errno"] == -40, 'rj_pdir["ok"] is False and rj_pdir["neg_errno"] == -40')

        p = run_cli(bin_path, ["probe-dev", "--dev", str(fifo_p), "--json"], ld_lib_path=ldp)
        expect_rc(p, 1, "probe_dev_rejects_fifo")
        rj_fifo = json.loads(p.stdout)
        check(rj_fifo["ok"] is False and rj_fifo["neg_errno"] == -19, 'rj_fifo["ok"] is False and rj_fifo["neg_errno"] == -19')

        p = run_cli(bin_path, ["probe-dev", "--dev", str(work / "nonexistent_xvp"), "--json"], ld_lib_path=ldp)
        expect_rc(p, 1, "probe_dev_missing_enoent")
        rj_miss = json.loads(p.stdout)
        check(
            rj_miss["ok"] is False
            and rj_miss["node"]["exists"] is False
            and rj_miss["neg_errno"] == -2
            and rj_miss["ioctls"]["unmap_noop_rc"] is None
            and rj_miss["ioctls"]["cancel_bounds_rc"] is None,
            'rj_miss["ok"] is False and rj_miss["node"]["exists"] is False and rj_miss["neg_errno"] == -2 and ...',
        )

        p = run_cli(bin_path, ["probe-dev", "--dev", "/dev/null", "--json"], ld_lib_path=ldp)
        expect_rc(p, 1, "probe_dev_devnull_enotty")
        rj_null = json.loads(p.stdout)
        check(
            rj_null["ok"] is False
            and rj_null["node"]["is_chr"] is True
            and rj_null["device_opened"] is True
            and rj_null["ioctls"]["unmap_noop_attempted"] is True
            and rj_null["ioctls"]["unmap_noop_rc"] == -25
            and rj_null["ioctls"]["cancel_bounds_attempted"] is False
            and rj_null["ioctls"]["cancel_bounds_rc"] is None
            and rj_null["neg_errno"] == -25,
            'rj_null["ok"] is False and rj_null["node"]["is_chr"] is True and rj_null["device_opened"] is True...',
        )

        # CLI usage errors for probe-dev -> rc=2 + non-empty stderr
        expect_rc(run_cli(bin_path, ["probe-dev", "--dev", ""], ld_lib_path=ldp), 2, "probe_dev_empty_dev_rc2")
        expect_rc(run_cli(bin_path, ["probe-dev", "--dev", "/a", "--dev", "/b"], ld_lib_path=ldp), 2, "probe_dev_dup_dev_rc2")
        expect_rc(run_cli(bin_path, ["probe-dev", "--bogus"], ld_lib_path=ldp), 2, "probe_dev_unknown_opt_rc2")
        passed += 14

        # 6b. submit-xrp full DMA-BUF & XRP queue lifecycle E2E checks (Mock + POSIX fail-closed)
        sub_in = work / "xrp_submit_in.bin"
        sub_out = work / "xrp_submit_out.bin"
        sub_timeout_out = work / "xrp_submit_timeout_out.bin"
        sub_payload = bytes(((idx * 53 + 17) & 0xFF) for idx in range(193))
        sub_in.write_bytes(sub_payload)
        nsid_hex = bytes(range(16)).hex()
        nsid_uuid = "80000001-1234-5678-9abc-def011223344"

        p = run_cli(
            bin_path,
            [
                "submit-xrp", "--mock", "--dev", "/dev/xvp_queue",
                "--nsid", nsid_hex, "--in", str(sub_in), "--out", str(sub_out),
                "--timeout-ms", "500", "--priority", "2", "--json",
            ],
            ld_lib_path=ldp,
        )
        expect_rc(p, 0, "submit_xrp_mock_json")
        sj = json.loads(p.stdout)
        check(
            sj["ok"] is True
            and sj["submitted"] is True
            and sj["mock"] is True
            and sj["neg_errno"] == 0
            and sj["stage"] == "ok"
            and sj["node"]["exists"] is True
            and sj["node"]["is_chr"] is True
            and sj["node"]["major"] == 10
            and sj["nsid"] == nsid_hex
            and sj["priority"] == 2
            and sj["op_id"] == "0x80000000"
            and sj["msg_id"] >= 1
            and sj["total_cycle"] > 0
            and sj["inline_out_size"] == 16
            and len(sj["inline_out_hex"]) == 32
            and sj["dmabuf"]["in_bytes"] == len(sub_payload)
            and sj["dmabuf"]["out_bytes"] == len(sub_payload)
            and sj["dmabuf"]["map_count"] == 2
            and sj["dmabuf"]["unmap_count"] == 2
            and sj["dmabuf"]["sync_count"] == 6
            and sj["dmabuf"]["in_crc32"] == sj["dmabuf"]["out_crc32"]
            and sj["lifecycle"]["enqueued"] is True
            and sj["lifecycle"]["wait_completed"] is True
            and sj["lifecycle"]["timed_out"] is False
            and sj["lifecycle"]["cancel_attempted"] is False
            and sj["lifecycle"]["cancel_rc"] is None
            and sj["lifecycle"]["cancel_busy"] is False
            and sj["lifecycle"]["drain_completed"] is False
            and sj["lifecycle"]["unmap_deferred_to_release"] is False
            and sj["ioctls"]["heap_alloc_cmd"] == "0xc0184800"
            and sj["ioctls"]["dmabuf_sync_cmd"] == "0x40086200"
            and sj["ioctls"]["map_cmd"] == "0xc0185804"
            and sj["ioctls"]["unmap_cmd"] == "0xc0185805"
            and sj["ioctls"]["enqueue_cmd"] == "0xcdf85801"
            and sj["ioctls"]["wait_cmd"] == "0xcdf85803"
            and sj["ioctls"]["cancel_cmd"] == "0xc00c5802",
            'sj["ok"] is True and sj["submitted"] is True and sj["mock"] is True and sj["neg_errno"] == 0 and ...',
        )
        check(sub_out.read_bytes() == sub_payload, 'sub_out.read_bytes() == sub_payload')

        # Text mode with UUID-formatted --nsid
        p = run_cli(
            bin_path,
            ["submit-xrp", "--mock", "--nsid", nsid_uuid, "--in", str(sub_in), "--timeout-ms", "250"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 0, "submit_xrp_mock_text")
        check("OK dev=/dev/xvp_queue mock=1" in p.stdout and "map=2 unmap=2 sync=6" in p.stdout, '"OK dev=/dev/xvp_queue mock=1" in p.stdout and "map=2 unmap=2 sync=6" in p.stdout')

        # Mock timeout -> automatic XRP_IOCTL_CANCEL + symmetric UNMAP + --out NOT created!
        p = run_cli(
            bin_path,
            [
                "submit-xrp", "--mock", "--mock-timeout",
                "--nsid", nsid_hex, "--in", str(sub_in), "--out", str(sub_timeout_out),
                "--timeout-ms", "50", "--json",
            ],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_mock_timeout_cancel")
        tj = json.loads(p.stdout)
        check(
            tj["ok"] is False
            and tj["neg_errno"] == -110
            and tj["stage"] == "wait_timeout"
            and tj["dmabuf"]["map_count"] == 2
            and tj["dmabuf"]["unmap_count"] == 2
            and tj["lifecycle"]["enqueued"] is True
            and tj["lifecycle"]["timed_out"] is True
            and tj["lifecycle"]["cancel_attempted"] is True
            and tj["lifecycle"]["cancel_rc"] == 0
            and tj["lifecycle"]["cancel_busy"] is False
            and tj["lifecycle"]["unmap_deferred_to_release"] is False,
            'tj["ok"] is False and tj["neg_errno"] == -110 and tj["stage"] == "wait_timeout" and tj["dmabuf"][...',
        )
        check(not sub_timeout_out.exists(), 'not sub_timeout_out.exists()')

        # Mock timeout + in-flight CANCEL -EBUSY -> SMMU-safe close(xvp_fd) deferred release (zero leak)
        p = run_cli(
            bin_path,
            [
                "submit-xrp", "--mock", "--mock-timeout", "--mock-cancel-busy",
                "--nsid", nsid_hex, "--in", str(sub_in), "--out", str(sub_timeout_out),
                "--timeout-ms", "50", "--json",
            ],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_mock_timeout_cancel_busy")
        bj = json.loads(p.stdout)
        check(
            bj["ok"] is False
            and bj["neg_errno"] == -110
            and bj["stage"] == "wait_timeout"
            and bj["dmabuf"]["map_count"] == 2
            and bj["dmabuf"]["unmap_count"] == 0
            and bj["lifecycle"]["enqueued"] is True
            and bj["lifecycle"]["timed_out"] is True
            and bj["lifecycle"]["cancel_attempted"] is True
            and bj["lifecycle"]["cancel_rc"] == -16
            and bj["lifecycle"]["cancel_status"] == 1
            and bj["lifecycle"]["cancel_busy"] is True
            and bj["lifecycle"]["drain_completed"] is False
            and bj["lifecycle"]["unmap_deferred_to_release"] is True,
            'bj["ok"] is False and bj["neg_errno"] == -110 and bj["stage"] == "wait_timeout" and bj["dmabuf"][...',
        )
        check(not sub_timeout_out.exists(), 'not sub_timeout_out.exists()')

        # Out-of-bounds priority > 3 and stock op_id < 0x80000000 rejected fail-closed
        p = run_cli(
            bin_path,
            ["submit-xrp", "--mock", "--in", str(sub_in), "--priority", "4", "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_priority_oob")
        check(json.loads(p.stdout)["neg_errno"] == -34, 'json.loads(p.stdout)["neg_errno"] == -34')

        p = run_cli(
            bin_path,
            ["submit-xrp", "--mock", "--in", str(sub_in), "--op-id", "0x00000001", "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_stock_op_id_rejected")
        check(json.loads(p.stdout)["neg_errno"] == -1, 'json.loads(p.stdout)["neg_errno"] == -1')

        # Aliased --heap == --dev in mock fails closed with -ENOTTY
        p = run_cli(
            bin_path,
            [
                "submit-xrp", "--mock", "--dev", "/dev/xvp_queue",
                "--heap", "/dev/xvp_queue", "--in", str(sub_in), "--json",
            ],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_mock_aliased_heap_enotty")
        check(json.loads(p.stdout)["neg_errno"] == -25, 'json.loads(p.stdout)["neg_errno"] == -25')

        # POSIX fail-closed checks: /dev/null (-ENOTTY), regfile (-ENODEV), symlink (-ELOOP), missing (-ENOENT)
        p = run_cli(
            bin_path,
            ["submit-xrp", "--dev", "/dev/null", "--in", str(sub_in), "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_devnull_enotty")
        check(json.loads(p.stdout)["neg_errno"] == -25 and json.loads(p.stdout)["stage"] == "abi_check", 'json.loads(p.stdout)["neg_errno"] == -25 and json.loads(p.stdout)["stage"] == "abi_check"')

        p = run_cli(
            bin_path,
            ["submit-xrp", "--dev", str(c1), "--in", str(sub_in), "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_regfile_enodev")
        check(json.loads(p.stdout)["neg_errno"] == -19, 'json.loads(p.stdout)["neg_errno"] == -19')

        p = run_cli(
            bin_path,
            ["submit-xrp", "--dev", str(leaf_lnk), "--in", str(sub_in), "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_symlink_eloop")
        check(json.loads(p.stdout)["neg_errno"] == -40, 'json.loads(p.stdout)["neg_errno"] == -40')

        p = run_cli(
            bin_path,
            ["submit-xrp", "--dev", str(work / "missing_xvp_sub"), "--in", str(sub_in), "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_missing_enoent")
        check(json.loads(p.stdout)["neg_errno"] == -2, 'json.loads(p.stdout)["neg_errno"] == -2')

        # --out targeting symlink must be refused fail-closed (-ELOOP)
        out_sym = work / "submit_out_symlink"
        if out_sym.exists() or out_sym.is_symlink():
            out_sym.unlink()
        out_sym.symlink_to(sub_out)
        p = run_cli(
            bin_path,
            ["submit-xrp", "--mock", "--in", str(sub_in), "--out", str(out_sym), "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_out_symlink_eloop")
        check(json.loads(p.stdout)["neg_errno"] == -40 and json.loads(p.stdout)["stage"] == "write_out", 'json.loads(p.stdout)["neg_errno"] == -40 and json.loads(p.stdout)["stage"] == "write_out"')

        # Usage errors -> rc=2
        expect_rc(run_cli(bin_path, ["submit-xrp", "--mock"], ld_lib_path=ldp), 2, "submit_xrp_missing_in_rc2")
        expect_rc(run_cli(bin_path, ["submit-xrp", "--in", str(sub_in), "--mock-timeout"], ld_lib_path=ldp), 2, "submit_xrp_mock_timeout_without_mock_rc2")
        expect_rc(run_cli(bin_path, ["submit-xrp", "--mock", "--in", str(sub_in), "--mock-cancel-busy"], ld_lib_path=ldp), 2, "submit_xrp_mock_cancel_busy_without_timeout_rc2")
        expect_rc(run_cli(bin_path, ["submit-xrp", "--mock", "--in", str(sub_in), "--nsid", "deadbeef"], ld_lib_path=ldp), 2, "submit_xrp_bad_nsid_rc2")
        expect_rc(run_cli(bin_path, ["submit-xrp", "--mock", "--in", str(sub_in), "--timeout-ms", "0"], ld_lib_path=ldp), 2, "submit_xrp_zero_timeout_rc2")
        # P1-02: stock sram.bin cmd_type redirected to handshake / pil-run (rc=2) and strict sram backend refused (-EOPNOTSUPP)
        for stock_ct, expect_hint in (("0x21", "handshake"), ("0x31", "pil-run"), ("0x41", "pil-run"), ("0x51", "pil-run")):
            p_sc = run_cli(
                bin_path,
                ["submit-xrp", "--mock", "--in", str(sub_in), "--cmd-type", stock_ct],
                ld_lib_path=ldp,
            )
            expect_rc(p_sc, 2, f"submit_xrp_reject_stock_cmd_{stock_ct}")
            check(expect_hint in p_sc.stderr, f"missing '{expect_hint}' guidance in {p_sc.stderr!r}")
        p_ss = run_cli(
            bin_path,
            ["submit-xrp", "--mock", "--mock-strict-sram", "--in", str(sub_in), "--out", str(work / "strict_out.bin"), "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p_ss, 1, "submit_xrp_strict_sram_refused")
        ssj = json.loads(p_ss.stdout)
        check(
            ssj["ok"] is False and ssj["stage"] == "backend_compat" and ssj["neg_errno"] == -95
            and ssj["lifecycle"]["enqueued"] is False and not (work / "strict_out.bin").exists(),
            f"P1-02 strict sram backend not cleanly blocked: {ssj}",
        )
        # P1-01: submit-xrp out-size < in_len rejected without creating output
        p_trunc = run_cli(
            bin_path,
            ["submit-xrp", "--mock", "--in", str(sub_in), "--out-size", "16", "--out", str(work / "trunc_out.bin"), "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p_trunc, 1, "submit_xrp_out_size_lt_in_rejected")
        check(not (work / "trunc_out.bin").exists(), "trunc_out.bin must not be created")
        passed += 23

        # 6c. handshake (0x21 -> 0x22) CLI E2E checks (Mock + POSIX fail-closed)
        p = run_cli(bin_path, ["handshake", "--mock", "--priority", "1", "--timeout-ms", "500", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "handshake_mock_json")
        hsj = json.loads(p.stdout)
        check(
            hsj["ok"] is True
            and hsj["handshake"] is True
            and hsj["mock"] is True
            and hsj["req_cmd_type"] == "0x21"
            and hsj["resp_cmd_type"] == "0x22"
            and hsj["total_cycle"] == 256
            and hsj["lifecycle"]["wait_completed"] is True,
            'hsj["ok"] is True and hsj["handshake"] is True and hsj["mock"] is True and hsj["req_cmd_type"] ==...',
        )

        p = run_cli(bin_path, ["handshake", "--mock", "--mock-timeout", "--mock-cancel-busy", "--json"], ld_lib_path=ldp)
        expect_rc(p, 1, "handshake_mock_timeout_busy")
        hsb = json.loads(p.stdout)
        check(
            hsb["ok"] is False
            and hsb["neg_errno"] == -110
            and hsb["lifecycle"]["timed_out"] is True
            and hsb["lifecycle"]["cancel_rc"] == -16
            and hsb["lifecycle"]["cancel_busy"] is True,
            'hsb["ok"] is False and hsb["neg_errno"] == -110 and hsb["lifecycle"]["timed_out"] is True and hsb...',
        )

        p = run_cli(bin_path, ["handshake", "--dev", "/dev/null", "--json"], ld_lib_path=ldp)
        expect_rc(p, 1, "handshake_devnull_enotty")
        check(json.loads(p.stdout)["neg_errno"] == -25 and json.loads(p.stdout)["stage"] == "abi_check", 'json.loads(p.stdout)["neg_errno"] == -25 and json.loads(p.stdout)["stage"] == "abi_check"')

        expect_rc(run_cli(bin_path, ["handshake", "--mock-timeout"], ld_lib_path=ldp), 2, "handshake_mock_timeout_without_mock_rc2")
        expect_rc(run_cli(bin_path, ["pil-run", "--mock"], ld_lib_path=ldp), 2, "pil_run_missing_elf_rc2")
        passed += 5

        # 7. Plugin template .so / .xvdp validation + single-byte tamper + runtime ctypes check + PIL lifecycle E2E
        # P1-10C: Strictly consume current-round PLUGIN-MANIFEST.json (reject missing/stale/unmanifested files).
        if args.plugin_dir:
            pdir = Path(args.plugin_dir).resolve()
            pmanifest = load_and_verify_plugin_manifest(
                pdir,
                Path(args.plugin_manifest) if args.plugin_manifest else None,
                args.expected_plugin_manifest_sha256,
            )
            passed += 1
            xvdp_names = sorted(k for k in pmanifest["files"] if k.endswith(".xvdp"))
            check(len(xvdp_names) > 0, "PLUGIN-MANIFEST.json contains zero .xvdp entries")
            for xvdp_name in xvdp_names:
                xvdp = pdir / xvdp_name
                p = run_cli(bin_path, ["plugin-check", "--in", str(xvdp), "--json"], ld_lib_path=ldp)
                expect_rc(p, 0, f"plugin_check_{xvdp.name}")
                pj = json.loads(p.stdout)
                if pj["arch"] == "xtensa":
                    check(pmanifest["xtensa_built"] is True, f"unexpected xtensa .xvdp {xvdp.name} when xtensa_built=False")
                    check(pj["valid"] and pj["wx_segs"] == 2 and pj["sram_xtlib_compat"] is True and pj["mmio_clean"], 'pj["valid"] and pj["wx_segs"] == 2 and pj["sram_xtlib_compat"] is True and pj["mmio_clean"]')
                else:
                    check(pj["valid"] and pj["wx_segs"] == 0 and pj["mmio_clean"], 'pj["valid"] and pj["wx_segs"] == 0 and pj["mmio_clean"]')
                    # R2 P1-1: --xtensa-xtlib-compat MUST reject non-Xtensa .xvdp fail-closed!
                    expect_rc(
                        run_cli(bin_path, ["plugin-check", "--in", str(xvdp), "--xtensa-xtlib-compat"], ld_lib_path=ldp),
                        1, f"plugin_check_xtlib_rejects_non_xtensa_{xvdp.name}",
                    )
                passed += 1
            # R2 P1-2: --allow-xtensa-legacy-wx and --xtensa-xtlib-compat are mutually exclusive (rc=2)
            sample_xvdp = pdir / xvdp_names[0]
            expect_rc(
                run_cli(
                    bin_path,
                    ["plugin-check", "--in", str(sample_xvdp), "--allow-xtensa-legacy-wx", "--xtensa-xtlib-compat"],
                    ld_lib_path=ldp,
                ),
                2, "plugin_check_mutually_exclusive_flags_rc2",
            )
            passed += 1
            bad_pkg = work / "bad_plugin.xvdp"
            raw_pkg = bytearray(sample_xvdp.read_bytes())
            raw_pkg[-3] ^= 0x10
            bad_pkg.write_bytes(raw_pkg)
            expect_rc(run_cli(bin_path, ["plugin-check", "--in", str(bad_pkg)], ld_lib_path=ldp), 1, "xvdp_tamper_rejected")
            passed += 1
            has_host_x64 = "linux-x86_64" in pmanifest["cross_targets_built"]
            passed += verify_plugin_so_runtime(pdir, t1, require_all=has_host_x64)

            # 7b. Real freshly-built Xtensa PIL ELF full lifecycle (0x21->0x31->0x41->0x51) & #451 regression!
            # Strictly driven by current-round manifest xtensa_built flag (zero silent skip or stale reuse).
            if pmanifest["xtensa_built"]:
                smoke_elf = pdir / "open_pil_smoke-xtensa.elf"
                check(
                    smoke_elf.name in pmanifest["files"] and smoke_elf.is_file(),
                    "xtensa_built=True but open_pil_smoke-xtensa.elf missing from current-round manifest",
                )
                pil_in = work / "pil_smoke_in.bin"
                pil_out = work / "pil_smoke_out.bin"
                pil_payload = bytes(((idx * 41 + 9) & 0xFF) for idx in range(128))
                pil_in.write_bytes(pil_payload)

                p = run_cli(
                    bin_path,
                    [
                        "pil-run", "--mock", "--elf", str(smoke_elf),
                        "--entry-name", "open_pil_smoke", "--seed", "0x12345678",
                        "--in", str(pil_in), "--out", str(pil_out), "--json",
                    ],
                    ld_lib_path=ldp,
                )
                expect_rc(p, 0, "pil_run_smoke_xtensa_mock_ok")
                prj = json.loads(p.stdout)
                check(
                    prj["ok"] is True
                    and prj["elf_precheck_passed"] is True
                    and prj["xtlib"]["compat_ok"] is True
                    and prj["handshake"]["ok"] is True
                    and prj["handshake"]["resp_cmd_type"] == "0x22"
                    and prj["register"]["ok"] is True
                    and prj["register"]["func_id"] == 1000
                    and prj["exec"]["ok"] is True
                    and prj["exec"]["xvps_magic_ok"] is True
                    and prj["unload"]["ok"] is True
                    and prj["dmabuf"]["map_count"] == 3
                    and prj["dmabuf"]["unmap_count"] == 3,
                    'prj["ok"] is True and prj["elf_precheck_passed"] is True and prj["xtlib"]["compat_ok"] is True an...',
                )
                exp_out = bytes((pil_payload[idx] ^ ((0x78 + idx) & 0xFF)) for idx in range(len(pil_payload)))
                check(pil_out.read_bytes() == exp_out, 'pil_out.read_bytes() == exp_out')

                # R2 P2-1: explicit --seed 0 must honor key=0x00 verbatim (not default 0xA55A0001)
                pil_out_zero = work / "pil_smoke_out_seed0.bin"
                p = run_cli(
                    bin_path,
                    [
                        "pil-run", "--mock", "--elf", str(smoke_elf),
                        "--seed", "0", "--in", str(pil_in), "--out", str(pil_out_zero), "--json",
                    ],
                    ld_lib_path=ldp,
                )
                expect_rc(p, 0, "pil_run_smoke_seed0_ok")
                exp_out_zero = bytes((pil_payload[idx] ^ (idx & 0xFF)) for idx in range(len(pil_payload)))
                check(pil_out_zero.read_bytes() == exp_out_zero, 'pil_out_zero.read_bytes() == exp_out_zero')
                passed += 1

                # 7c. 256B SMMU prefetch tail guard boundary check (4096B->8192B, 3840B->4096B)
                for req_sz, exp_al in ((4096, 8192), (3840, 4096)):
                    g_in = work / f"pil_guard_{req_sz}_in.bin"
                    g_out = work / f"pil_guard_{req_sz}_out.bin"
                    g_pay = bytes(((idx * 37 + 11) & 0xFF) for idx in range(req_sz))
                    g_in.write_bytes(g_pay)
                    p = run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(smoke_elf),
                            "--seed", "0x12345678", "--in", str(g_in), "--out", str(g_out), "--json",
                        ],
                        ld_lib_path=ldp,
                    )
                    expect_rc(p, 0, f"pil_run_guard_{req_sz}_ok")
                    gj = json.loads(p.stdout)
                    check(
                        gj["ok"] is True
                        and gj["dmabuf"]["prefetch_guard_bytes"] == 256
                        and gj["exec"]["in_bytes"] == req_sz
                        and gj["exec"]["out_bytes"] == req_sz
                        and gj["exec"]["in_aligned_size"] == exp_al
                        and gj["exec"]["out_aligned_size"] == exp_al,
                        'gj["ok"] is True and gj["dmabuf"]["prefetch_guard_bytes"] == 256 and gj["exec"]["in_bytes"] == re...',
                    )
                    g_exp = bytes((g_pay[idx] ^ ((0x78 + idx) & 0xFF)) for idx in range(req_sz))
                    check(g_out.read_bytes() == g_exp, 'g_out.read_bytes() == g_exp')
                    passed += 1

                # 7d. One-stop --kernel-args regression: open_denoise_3x3-xtensa.elf vs host .so golden
                dn_elf = pdir / "open_denoise_3x3-xtensa.elf"
                dn_so = pdir / "open_denoise_3x3-linux-x86_64.so"
                check(
                    dn_elf.name in pmanifest["files"] and dn_elf.is_file(),
                    "xtensa_built=True but open_denoise_3x3-xtensa.elf missing from current-round manifest",
                )
                if has_host_x64:
                    check(
                        dn_so.name in pmanifest["files"] and dn_so.is_file(),
                        "linux-x86_64 target present but open_denoise_3x3-linux-x86_64.so missing",
                    )
                if dn_so.is_file():
                    dw, dh = 128, 128
                    dn_pay = bytearray(dw * dh)
                    for dy in range(dh):
                        for dx in range(dw):
                            base_v = (40 + (dy & 31)) if dx < 64 else (200 - (dy & 31))
                            delta_v = ((dx * 17 + dy * 31) % 29) - 14
                            dn_pay[dy * dw + dx] = max(0, min(255, base_v + delta_v))
                    dn_in_f = work / "pil_denoise_in.bin"
                    dn_out_f = work / "pil_denoise_out.bin"
                    dn_in_f.write_bytes(dn_pay)

                    p = run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(dn_elf),
                            "--entry-name", "open_denoise_3x3",
                            "--kernel-args", "128,128,128,24,0",
                            "--in", str(dn_in_f), "--out", str(dn_out_f), "--json",
                        ],
                        ld_lib_path=ldp,
                    )
                    expect_rc(p, 0, "pil_run_denoise_3x3_onestop_ok")
                    dj = json.loads(p.stdout)
                    check(
                        dj["ok"] is True
                        and dj["exec"]["used_kernel_args"] is True
                        and dj["exec"]["kernel_args"] == [128, 128, 128, 24, 0]
                        and dj["exec"]["out_op_id"] == "0x80000002"
                        and dj["exec"]["out_rc"] == 0
                        and dj["exec"]["in_bytes"] == 16384
                        and dj["exec"]["in_aligned_size"] == 20480
                        and dj["exec"]["out_bytes"] == 16384
                        and dj["exec"]["out_aligned_size"] == 20480
                        and dj["dmabuf"]["map_count"] == 3
                        and dj["dmabuf"]["unmap_count"] == 3
                        and dj["dmabuf"]["prefetch_guard_bytes"] == 256,
                        'dj["ok"] is True and dj["exec"]["used_kernel_args"] is True and dj["exec"]["kernel_args"] == [128...',
                    )
                    # Cross-check bit-exact vs freshly built open_denoise_3x3-linux-x86_64.so
                    dn_lib = ctypes.CDLL(str(dn_so))
                    dn_lib.xring_vdsp_plugin_exec.argtypes = [ctypes.POINTER(PluginArgs)]
                    dn_lib.xring_vdsp_plugin_exec.restype = ctypes.c_int
                    dn_in_arr = (ctypes.c_ubyte * len(dn_pay)).from_buffer_copy(dn_pay)
                    dn_ref_arr = (ctypes.c_ubyte * len(dn_pay))()
                    dn_args = PluginArgs(
                        in_buf=ctypes.addressof(dn_in_arr),
                        in_bytes=len(dn_pay),
                        out_buf=ctypes.addressof(dn_ref_arr),
                        out_bytes=len(dn_pay),
                        aux_buf=0,
                        aux_bytes=0,
                        width=dw,
                        height=dh,
                        stride=dw,
                        param0=24,
                        param1=0,
                    )
                    check(dn_lib.xring_vdsp_plugin_exec(ctypes.byref(dn_args)) == 0, 'dn_lib.xring_vdsp_plugin_exec(ctypes.byref(dn_args)) == 0')
                    check(dn_out_f.read_bytes() == bytes(dn_ref_arr), 'dn_out_f.read_bytes() == bytes(dn_ref_arr)')

                    # Missing --kernel-args fails cleanly at exec_status (rc=1, real plugin ERR_RANGE=-34)
                    p = run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(dn_elf),
                            "--entry-name", "open_denoise_3x3",
                            "--in", str(dn_in_f), "--json",
                        ],
                        ld_lib_path=ldp,
                    )
                    expect_rc(p, 1, "pil_run_denoise_missing_kernel_args_fail")
                    dj_miss = json.loads(p.stdout)
                    check(dj_miss["stage"] == "exec_status" and dj_miss["exec"]["cmd_status"] == 4294967262, 'dj_miss["stage"] == "exec_status" and dj_miss["exec"]["cmd_status"] == 4294967262')

                    # Undersized input for 128x128 denoise returns real plugin out_rc == -34
                    dn_small_f = work / "pil_denoise_small.bin"
                    dn_small_f.write_bytes(bytes(2296))
                    p = run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(dn_elf),
                            "--entry-name", "open_denoise_3x3",
                            "--kernel-args", "128,128,128,24,0",
                            "--in", str(dn_small_f), "--json",
                        ],
                        ld_lib_path=ldp,
                    )
                    expect_rc(p, 1, "pil_run_denoise_undersized_err_range_34")
                    dj_sm = json.loads(p.stdout)
                    check(
                        dj_sm["stage"] == "exec_status"
                        and dj_sm["exec"]["cmd_status"] == 4294967262
                        and dj_sm["exec"]["out_op_id"] == "0x80000002"
                        and dj_sm["exec"]["out_rc"] == -34,
                        'dj_sm["stage"] == "exec_status" and dj_sm["exec"]["cmd_status"] == 4294967262 and dj_sm["exec"]["...',
                    )
                    passed += 3

                # 7e. One-stop --kernel-args + --aux (.xl3d auto-decode & raw tile) regression: open_lut3d_tile8x8
                lut_elf = pdir / "open_lut3d_tile8x8-xtensa.elf"
                lut_so = pdir / "open_lut3d_tile8x8-linux-x86_64.so"
                check(
                    lut_elf.name in pmanifest["files"] and lut_elf.is_file(),
                    "xtensa_built=True but open_lut3d_tile8x8-xtensa.elf missing from current-round manifest",
                )
                if has_host_x64:
                    check(
                        lut_so.name in pmanifest["files"] and lut_so.is_file(),
                        "linux-x86_64 target present but open_lut3d_tile8x8-linux-x86_64.so missing",
                    )
                if lut_so.is_file():
                    lw, lh = 64, 64
                    lut_in_bytes = bytearray(lw * lh * 3)
                    for idx in range(lw * lh):
                        lut_in_bytes[idx * 3 + 0] = (idx * 13 + 5) & 0xFF
                        lut_in_bytes[idx * 3 + 1] = (idx * 29 + 71) & 0xFF
                        lut_in_bytes[idx * 3 + 2] = (idx * 53 + 149) & 0xFF
                    lut_in_f = work / "pil_lut3d_in.bin"
                    lut_in_f.write_bytes(lut_in_bytes)

                    warm_xl3d = work / "pil_warm_64.xl3d"
                    warm_raw = work / "pil_warm_64.raw"
                    id_raw = work / "pil_identity_64.raw"
                    expect_rc(
                        run_cli(
                            bin_path,
                            [
                                "lut-convert", "--gen-preset", "warm", "--src-dim", "64",
                                "--out-format", "bin", "--layout", "tile8x8", "--sample-fmt", "u16",
                                "--out", str(warm_xl3d),
                            ],
                            ld_lib_path=ldp,
                        ),
                        0, "gen_pil_warm_xl3d",
                    )
                    expect_rc(
                        run_cli(
                            bin_path,
                            [
                                "lut-convert", "--in", str(warm_xl3d),
                                "--out-format", "tile8x8", "--out", str(warm_raw),
                            ],
                            ld_lib_path=ldp,
                        ),
                        0, "gen_pil_warm_raw",
                    )
                    expect_rc(
                        run_cli(
                            bin_path,
                            [
                                "lut-convert", "--gen-preset", "identity", "--src-dim", "64",
                                "--out-format", "tile8x8", "--out", str(id_raw),
                            ],
                            ld_lib_path=ldp,
                        ),
                        0, "gen_pil_identity_raw",
                    )

                    # Case A: --aux <warm.xl3d> auto CRC-verified unpack to 786,432 B tile8x8
                    lut_out_warm = work / "pil_lut3d_warm_out.bin"
                    p = run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(lut_elf),
                            "--entry-name", "open_lut3d_tile8x8",
                            "--kernel-args", "64,64,192,0,0",
                            "--in", str(lut_in_f), "--out", str(lut_out_warm),
                            "--aux", str(warm_xl3d), "--json",
                        ],
                        ld_lib_path=ldp,
                    )
                    expect_rc(p, 0, "pil_run_lut3d_xl3d_onestop_ok")
                    lj = json.loads(p.stdout)
                    check(
                        lj["ok"] is True
                        and lj["exec"]["used_kernel_args"] is True
                        and lj["exec"]["kernel_args"] == [64, 64, 192, 0, 0]
                        and lj["exec"]["out_op_id"] == "0x80000001"
                        and lj["exec"]["out_rc"] == 0
                        and lj["exec"]["in_bytes"] == 12288
                        and lj["exec"]["in_aligned_size"] == 16384
                        and lj["exec"]["out_bytes"] == 12288
                        and lj["exec"]["out_aligned_size"] == 16384
                        and lj["exec"]["aux_bytes"] == 786432
                        and lj["exec"]["aux_aligned_size"] == 790528
                        and lj["exec"]["aux_format"] == "xl3d_decoded_tile8x8"
                        and lj["dmabuf"]["map_count"] == 4
                        and lj["dmabuf"]["unmap_count"] == 4
                        and lj["dmabuf"]["prefetch_guard_bytes"] == 256,
                        'lj["ok"] is True and lj["exec"]["used_kernel_args"] is True and lj["exec"]["kernel_args"] == [64,...',
                    )
                    # Cross-check bit-exact vs freshly built open_lut3d_tile8x8-linux-x86_64.so
                    lut_lib = ctypes.CDLL(str(lut_so))
                    lut_lib.xring_vdsp_plugin_exec.argtypes = [ctypes.POINTER(PluginArgs)]
                    lut_lib.xring_vdsp_plugin_exec.restype = ctypes.c_int
                    l_in_arr = (ctypes.c_ubyte * len(lut_in_bytes)).from_buffer_copy(lut_in_bytes)
                    l_ref_arr = (ctypes.c_ubyte * len(lut_in_bytes))()
                    w_tile = warm_raw.read_bytes()
                    w_aux_arr = (ctypes.c_ubyte * len(w_tile)).from_buffer_copy(w_tile)
                    l_args = PluginArgs(
                        in_buf=ctypes.addressof(l_in_arr),
                        in_bytes=len(lut_in_bytes),
                        out_buf=ctypes.addressof(l_ref_arr),
                        out_bytes=len(lut_in_bytes),
                        aux_buf=ctypes.addressof(w_aux_arr),
                        aux_bytes=len(w_tile),
                        width=lw,
                        height=lh,
                        stride=lw * 3,
                        param0=0,
                        param1=0,
                    )
                    check(lut_lib.xring_vdsp_plugin_exec(ctypes.byref(l_args)) == 0, 'lut_lib.xring_vdsp_plugin_exec(ctypes.byref(l_args)) == 0')
                    check(lut_out_warm.read_bytes() == bytes(l_ref_arr), 'lut_out_warm.read_bytes() == bytes(l_ref_arr)')

                    # Case B: --aux <identity.raw> raw pass-through produces bit-exact identity frame
                    lut_out_id = work / "pil_lut3d_id_out.bin"
                    p = run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(lut_elf),
                            "--entry-name", "open_lut3d_tile8x8",
                            "--kernel-args", "64,64,192,0,0",
                            "--in", str(lut_in_f), "--out", str(lut_out_id),
                            "--aux", str(id_raw), "--json",
                        ],
                        ld_lib_path=ldp,
                    )
                    expect_rc(p, 0, "pil_run_lut3d_raw_identity_ok")
                    lj_id = json.loads(p.stdout)
                    check(
                        lj_id["ok"] is True
                        and lj_id["exec"]["aux_format"] == "raw"
                        and lj_id["exec"]["aux_bytes"] == 786432
                        and lj_id["exec"]["aux_aligned_size"] == 790528,
                        'lj_id["ok"] is True and lj_id["exec"]["aux_format"] == "raw" and lj_id["exec"]["aux_bytes"] == 78...',
                    )
                    check(lut_out_id.read_bytes() == bytes(lut_in_bytes), 'lut_out_id.read_bytes() == bytes(lut_in_bytes)')

                    # Case C: Tampered .xl3d aux & symlink aux rejected fail-closed
                    bad_xl3d = work / "pil_tampered.xl3d"
                    tb = bytearray(warm_xl3d.read_bytes())
                    tb[-5] ^= 0x55
                    bad_xl3d.write_bytes(tb)
                    p = run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(lut_elf),
                            "--entry-name", "open_lut3d_tile8x8",
                            "--kernel-args", "64,64,192,0,0",
                            "--in", str(lut_in_f), "--aux", str(bad_xl3d), "--json",
                        ],
                        ld_lib_path=ldp,
                    )
                    expect_rc(p, 1, "pil_run_tampered_xl3d_aux_fail")
                    check(json.loads(p.stdout)["stage"] == "decode_aux_xl3d", 'json.loads(p.stdout)["stage"] == "decode_aux_xl3d"')

                    aux_sym = work / "pil_aux_symlink"
                    if aux_sym.exists() or aux_sym.is_symlink():
                        aux_sym.unlink()
                    aux_sym.symlink_to(id_raw)
                    p = run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(lut_elf),
                            "--entry-name", "open_lut3d_tile8x8",
                            "--kernel-args", "64,64,192,0,0",
                            "--in", str(lut_in_f), "--aux", str(aux_sym), "--json",
                        ],
                        ld_lib_path=ldp,
                    )
                    expect_rc(p, 1, "pil_run_aux_symlink_eloop")
                    check(json.loads(p.stdout)["neg_errno"] == -40 and json.loads(p.stdout)["stage"] == "read_aux", 'json.loads(p.stdout)["neg_errno"] == -40 and json.loads(p.stdout)["stage"] == "read_aux"')

                    # Missing --aux for open_lut3d_tile8x8 fails cleanly at exec_status (ERR_RANGE=-34)
                    p = run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(lut_elf),
                            "--entry-name", "open_lut3d_tile8x8",
                            "--kernel-args", "64,64,192,0,0",
                            "--in", str(lut_in_f), "--json",
                        ],
                        ld_lib_path=ldp,
                    )
                    expect_rc(p, 1, "pil_run_lut3d_missing_aux_fail")
                    lj_miss = json.loads(p.stdout)
                    check(lj_miss["stage"] == "exec_status" and lj_miss["exec"]["cmd_status"] == 4294967262, 'lj_miss["stage"] == "exec_status" and lj_miss["exec"]["cmd_status"] == 4294967262')

                    # Case D: Non-64D (17^3 cube) .xl3d auto-resamples to 786,432 B tile8x8 & matches .so bit-exact
                    cube17_xl3d = work / "pil_cool_17_cube.xl3d"
                    cube17_raw = work / "pil_cool_17_tile64.raw"
                    lut_out_c17 = work / "pil_lut3d_c17_out.bin"
                    expect_rc(
                        run_cli(
                            bin_path,
                            [
                                "lut-convert", "--gen-preset", "cool", "--src-dim", "17",
                                "--out-format", "bin", "--layout", "cube", "--sample-fmt", "u16",
                                "--out", str(cube17_xl3d),
                            ],
                            ld_lib_path=ldp,
                        ),
                        0, "gen_pil_cool_17_xl3d",
                    )
                    expect_rc(
                        run_cli(
                            bin_path,
                            [
                                "lut-convert", "--in", str(cube17_xl3d),
                                "--out-format", "tile8x8", "--out", str(cube17_raw),
                            ],
                            ld_lib_path=ldp,
                        ),
                        0, "gen_pil_cool_17_raw64",
                    )
                    p = run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(lut_elf),
                            "--entry-name", "open_lut3d_tile8x8",
                            "--kernel-args", "64,64,192,0,0",
                            "--in", str(lut_in_f), "--out", str(lut_out_c17),
                            "--aux", str(cube17_xl3d), "--json",
                        ],
                        ld_lib_path=ldp,
                    )
                    expect_rc(p, 0, "pil_run_lut3d_17d_xl3d_resample_ok")
                    lj_c17 = json.loads(p.stdout)
                    check(
                        lj_c17["ok"] is True
                        and lj_c17["exec"]["aux_format"] == "xl3d_decoded_tile8x8"
                        and lj_c17["exec"]["aux_bytes"] == 786432
                        and lj_c17["exec"]["aux_aligned_size"] == 790528,
                        'lj_c17["ok"] is True and lj_c17["exec"]["aux_format"] == "xl3d_decoded_tile8x8" and lj_c17["exec"...',
                    )
                    c17_tile = cube17_raw.read_bytes()
                    c17_aux_arr = (ctypes.c_ubyte * len(c17_tile)).from_buffer_copy(c17_tile)
                    c17_ref_arr = (ctypes.c_ubyte * len(lut_in_bytes))()
                    c17_args = PluginArgs(
                        in_buf=ctypes.addressof(l_in_arr),
                        in_bytes=len(lut_in_bytes),
                        out_buf=ctypes.addressof(c17_ref_arr),
                        out_bytes=len(lut_in_bytes),
                        aux_buf=ctypes.addressof(c17_aux_arr),
                        aux_bytes=len(c17_tile),
                        width=lw,
                        height=lh,
                        stride=lw * 3,
                        param0=0,
                        param1=0,
                    )
                    check(lut_lib.xring_vdsp_plugin_exec(ctypes.byref(c17_args)) == 0, 'lut_lib.xring_vdsp_plugin_exec(ctypes.byref(c17_args)) == 0')
                    check(lut_out_c17.read_bytes() == bytes(c17_ref_arr), 'lut_out_c17.read_bytes() == bytes(c17_ref_arr)')
                    passed += 6

                # 7f. Strict CLI usage rejection (rc=2) for malformed/overflow --kernel-args & conflicts
                for bad_ka in (
                    "128,128,128,24",
                    "128,128,128,24,0,1",
                    "-1,128,128,24,0",
                    "4294967296,128,128,24,0",
                    "128, 128,128,24,0",
                    "128,128x,128,24,0",
                    "",
                ):
                    expect_rc(
                        run_cli(
                            bin_path,
                            ["pil-run", "--mock", "--elf", str(smoke_elf), "--kernel-args", bad_ka],
                            ld_lib_path=ldp,
                        ),
                        2, f"pil_run_bad_kernel_args_{bad_ka}",
                    )
                expect_rc(
                    run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(smoke_elf),
                            "--seed", "1", "--kernel-args", "8,8,8,0,0",
                        ],
                        ld_lib_path=ldp,
                    ),
                    2, "pil_run_seed_and_kernel_args_conflict_rc2",
                )
                expect_rc(
                    run_cli(
                        bin_path,
                        [
                            "pil-run", "--mock", "--elf", str(smoke_elf),
                            "--seed", "0", "--kernel-args", "8,8,8,0,0",
                        ],
                        ld_lib_path=ldp,
                    ),
                    2, "pil_run_seed0_and_kernel_args_conflict_rc2",
                )
                expect_rc(
                    run_cli(
                        bin_path,
                        ["pil-run", "--mock", "--elf", str(smoke_elf), "--out-size", "67108864"],
                        ld_lib_path=ldp,
                    ),
                    2, "pil_run_out_size_64mib_exceeds_guarded_ceiling_rc2",
                )
                expect_rc(
                    run_cli(
                        bin_path,
                        ["submit-xrp", "--mock", "--in", str(pil_in), "--out-size", "67108864"],
                        ld_lib_path=ldp,
                    ),
                    2, "submit_xrp_out_size_64mib_exceeds_guarded_ceiling_rc2",
                )
                expect_rc(
                    run_cli(
                        bin_path,
                        ["pil-run", "--mock", "--elf", str(smoke_elf), "--aux", str(pil_in)],
                        ld_lib_path=ldp,
                    ),
                    2, "pil_run_aux_without_in_rc2",
                )
                # R2 P1-3: open_pil_smoke + --kernel-args must not misdecode "XVPS" magic as out_op_id/out_rc
                p = run_cli(
                    bin_path,
                    [
                        "pil-run", "--mock", "--elf", str(smoke_elf),
                        "--kernel-args", "8,8,8,0,0", "--json",
                    ],
                    ld_lib_path=ldp,
                )
                expect_rc(p, 0, "pil_run_smoke_with_kernel_args_no_xvps_misdecode")
                skj = json.loads(p.stdout)
                check(
                    skj["ok"] is True
                    and skj["exec"]["xvps_magic_ok"] is True
                    and skj["exec"]["out_op_id"] == "0x00000000"
                    and skj["exec"]["out_rc"] == 0,
                    'skj["ok"] is True and skj["exec"]["xvps_magic_ok"] is True and skj["exec"]["out_op_id"] == "0x000...',
                )
                # P1-03: smoke 65536B passes, 65537B rejected (no silent truncation!), unequal/1-buf rejected
                s65536_in = work / "smoke_65536.bin"
                s65536_out = work / "smoke_65536_out.bin"
                s65537_in = work / "smoke_65537.bin"
                s65537_out = work / "smoke_65537_out.bin"
                s65536_pay = bytes(((idx * 17 + 3) & 0xFF) for idx in range(65536))
                s65536_in.write_bytes(s65536_pay)
                s65537_in.write_bytes(s65536_pay + b"\xAB")

                p_s64 = run_cli(
                    bin_path,
                    [
                        "pil-run", "--mock", "--elf", str(smoke_elf),
                        "--seed", "0x55", "--in", str(s65536_in), "--out", str(s65536_out), "--json",
                    ],
                    ld_lib_path=ldp,
                )
                expect_rc(p_s64, 0, "pil_run_smoke_65536_ok")
                check(
                    len(s65536_out.read_bytes()) == 65536
                    and s65536_out.read_bytes()[65535] == (s65536_pay[65535] ^ ((0x55 + 255) & 0xFF)),
                    "P1-03 smoke 65536B output mismatch",
                )

                p_s65 = run_cli(
                    bin_path,
                    [
                        "pil-run", "--mock", "--elf", str(smoke_elf),
                        "--seed", "0x55", "--in", str(s65537_in), "--out", str(s65537_out), "--json",
                    ],
                    ld_lib_path=ldp,
                )
                expect_rc(p_s65, 1, "pil_run_smoke_65537_rejected")
                check(
                    json.loads(p_s65.stdout)["ok"] is False
                    and json.loads(p_s65.stdout)["neg_errno"] == -34
                    and not s65537_out.exists(),
                    f"P1-03 smoke 65537B must fail closed without creating output: {p_s65.stdout}",
                )

                p_smis = run_cli(
                    bin_path,
                    [
                        "pil-run", "--mock", "--elf", str(smoke_elf),
                        "--in", str(pil_in), "--out-size", "32", "--out", str(work / "smoke_mis.bin"), "--json",
                    ],
                    ld_lib_path=ldp,
                )
                expect_rc(p_smis, 1, "pil_run_smoke_mismatch_len_rejected")
                check(not (work / "smoke_mis.bin").exists(), "smoke_mis.bin must not be created")

                p_s1b = run_cli(
                    bin_path,
                    [
                        "pil-run", "--mock", "--elf", str(smoke_elf),
                        "--out-size", "64", "--out", str(work / "smoke_1buf.bin"), "--json",
                    ],
                    ld_lib_path=ldp,
                )
                expect_rc(p_s1b, 1, "pil_run_smoke_1buf_rejected")
                check(not (work / "smoke_1buf.bin").exists(), "smoke_1buf.bin must not be created")
                passed += 17

                # Reproduce #451 Bug #1 (PH[1].p_flags mutated 7 -> 6):
                # 1) default fails locally at elf_precheck (-71 -EPROTO) before device open
                # 2) --skip-precheck hits mock sram.bin 0x31 hang (-110 / -16 / defer_unmap=True)
                raw_elf = bytearray(smoke_elf.read_bytes())
                phoff = struct.unpack_from("<I", raw_elf, 28)[0]
                ph1_flags_off = phoff + 32 + 24
                check(struct.unpack_from("<I", raw_elf, ph1_flags_off)[0] == 7, 'struct.unpack_from("<I", raw_elf, ph1_flags_off)[0] == 7')
                struct.pack_into("<I", raw_elf, ph1_flags_off, 6)
                bad_ph1 = work / "open_pil_smoke_bad_ph1.elf"
                bad_ph1.write_bytes(raw_elf)

                p = run_cli(bin_path, ["pil-run", "--mock", "--elf", str(bad_ph1), "--json"], ld_lib_path=ldp)
                expect_rc(p, 1, "pil_run_bad_ph1_local_precheck")
                bp1 = json.loads(p.stdout)
                check(bp1["ok"] is False and bp1["stage"] == "elf_precheck" and bp1["neg_errno"] == -71, 'bp1["ok"] is False and bp1["stage"] == "elf_precheck" and bp1["neg_errno"] == -71')

                p = run_cli(
                    bin_path,
                    ["pil-run", "--mock", "--skip-precheck", "--elf", str(bad_ph1), "--json"],
                    ld_lib_path=ldp,
                )
                expect_rc(p, 1, "pil_run_bad_ph1_repro_451_hang")
                bp1h = json.loads(p.stdout)
                check(
                    bp1h["ok"] is False
                    and bp1h["handshake"]["ok"] is True
                    and bp1h["stage"] == "register_timeout"
                    and bp1h["neg_errno"] == -110
                    and bp1h["lifecycle"]["cancel_rc"] == -16
                    and bp1h["lifecycle"]["cancel_busy"] is True
                    and bp1h["lifecycle"]["unmap_deferred_to_release"] is True,
                    'bp1h["ok"] is False and bp1h["handshake"]["ok"] is True and bp1h["stage"] == "register_timeout" a...',
                )
                passed += 3

                # P1-04 L3: --no-unload defers pil_map cleanly to queue_release with zero violations
                p_nu = run_cli(
                    bin_path,
                    ["pil-run", "--mock", "--no-unload", "--elf", str(smoke_elf), "--json"],
                    ld_lib_path=ldp,
                )
                expect_rc(p_nu, 0, "pil_run_no_unload_deferred_clean")
                nu_j = json.loads(p_nu.stdout)
                check(
                    nu_j["ok"] is True
                    and nu_j["register"]["ok"] is True
                    and nu_j["unload"]["attempted"] is False
                    and nu_j["lifecycle"]["unmap_deferred_to_release"] is True
                    and nu_j["lifecycle"]["deferred_release_pending"] is False
                    and nu_j["lifecycle"]["cleanup_error_code"] == 0,
                    f"pil_run --no-unload deferred lifecycle mismatch: {nu_j}",
                )
                passed += 1

                # P1-06 L3: Unified host precheck & template xtlib simulator reject mutated dynamic/reloc ELFs
                import importlib.util
                spec_bt = importlib.util.spec_from_file_location(
                    "build_plugin_templates_p106",
                    Path(__file__).resolve().parent.parent / "plugin_templates" / "build_plugin_templates.py",
                )
                check(spec_bt is not None and spec_bt.loader is not None, "load build_plugin_templates module")
                bt_mod = importlib.util.module_from_spec(spec_bt)
                spec_bt.loader.exec_module(bt_mod)
                smoke_raw = smoke_elf.read_bytes()
                check(bt_mod._verify_xtlib_relocation_simulation(smoke_raw)["xtlib_sim_pass"] is True,
                      "baseline smoke_elf passes template xtlib simulator")

                e_phoff = struct.unpack_from("<I", smoke_raw, 28)[0]
                ph0 = struct.unpack_from("<IIIIIIII", smoke_raw, e_phoff + 0 * 32)
                ph1 = struct.unpack_from("<IIIIIIII", smoke_raw, e_phoff + 1 * 32)
                ph2 = struct.unpack_from("<IIIIIIII", smoke_raw, e_phoff + 2 * 32)
                ph3 = struct.unpack_from("<IIIIIIII", smoke_raw, e_phoff + 3 * 32)
                text_end_vaddr = ph0[2] + ph0[4]
                data_end_vaddr = ph1[2] + ph1[5]
                dyn_foff, dyn_fsz = ph3[1], ph3[4]
                dt_rela_v = 0
                dt_relasz_v = 0
                for d_off in range(dyn_foff, dyn_foff + dyn_fsz, 8):
                    d_tag, d_val = struct.unpack_from("<II", smoke_raw, d_off)
                    if d_tag == 0:
                        break
                    if d_tag == 7:
                        dt_rela_v = d_val
                    elif d_tag == 8:
                        dt_relasz_v = d_val
                rela_foff = ph2[1] + (dt_rela_v - ph2[2])

                p106_mutations: list[tuple[str, bytes]] = []
                m_nonull = bytearray(smoke_raw)
                struct.pack_into("<II", m_nonull, dyn_foff + dyn_fsz - 8, 0x6FFFFFFF, 0)
                p106_mutations.append(("missing_dt_null", bytes(m_nonull)))

                m_dup = bytearray(smoke_raw)
                dt_init_val = struct.unpack_from("<I", smoke_raw, dyn_foff + 4)[0]
                for d_off in range(dyn_foff, dyn_foff + dyn_fsz, 8):
                    d_tag = struct.unpack_from("<I", smoke_raw, d_off)[0]
                    if d_tag == 10:
                        struct.pack_into("<II", m_dup, d_off, 12, dt_init_val)
                        break
                p106_mutations.append(("duplicate_dt_init", bytes(m_dup)))

                if dt_relasz_v >= 12:
                    m_badtype = bytearray(smoke_raw)
                    struct.pack_into("<I", m_badtype, rela_foff + 4, 1)
                    p106_mutations.append(("bad_reloc_type", bytes(m_badtype)))

                    m_badtarget = bytearray(smoke_raw)
                    struct.pack_into("<I", m_badtarget, rela_foff + 0, 0x04000000)
                    p106_mutations.append(("bad_reloc_offset", bytes(m_badtarget)))

                    # B4: Exact end-boundary target == base + size MUST be rejected by BOTH
                    # template xtlib simulator AND C host elf_precheck (strict half-open [base, base+size)).
                    rela_cnt_s = dt_relasz_v // 12
                    const16_pair_idx: tuple[int, int] | None = None
                    rel_idx: int | None = None
                    for ri in range(rela_cnt_s):
                        ro, rinfo, _ra = struct.unpack_from("<III", smoke_raw, rela_foff + ri * 12)
                        rt = rinfo & 0xFF
                        if rt == 35 and ri + 1 < rela_cnt_s and const16_pair_idx is None:
                            _, rinfo2, _ = struct.unpack_from("<III", smoke_raw, rela_foff + (ri + 1) * 12)
                            if (rinfo2 & 0xFF) == 20:
                                const16_pair_idx = (ri, ri + 1)
                        elif rt == 5 and rel_idx is None:
                            rel_idx = ri
                    check(const16_pair_idx is not None, "B4 L3: expected CONST16 pair in smoke_elf")
                    if const16_pair_idx is not None:
                        ia, io = const16_pair_idx
                        for bname, bad_va in (
                            ("const16_target_eq_text_end", text_end_vaddr),
                            ("const16_target_eq_data_end", data_end_vaddr),
                        ):
                            mb = bytearray(smoke_raw)
                            struct.pack_into("<I", mb, rela_foff + ia * 12 + 8, bad_va)
                            struct.pack_into("<I", mb, rela_foff + io * 12 + 8, bad_va)
                            p106_mutations.append((bname, bytes(mb)))
                    if rel_idx is not None:
                        r_off_rel = struct.unpack_from("<I", smoke_raw, rela_foff + rel_idx * 12)[0]
                        rel_file_off = ph1[1] + (r_off_rel - ph1[2])
                        for bname, bad_va in (
                            ("relative_target_eq_text_end", text_end_vaddr),
                            ("relative_target_eq_data_end", data_end_vaddr),
                        ):
                            mb = bytearray(smoke_raw)
                            struct.pack_into("<I", mb, rel_file_off, bad_va)
                            p106_mutations.append((bname, bytes(mb)))

                for mname, mbytes in p106_mutations:
                    mpath = work / f"p106_{mname}.elf"
                    mpath.write_bytes(mbytes)
                    sim_failed = False
                    try:
                        bt_mod._verify_xtlib_relocation_simulation(mbytes)
                    except AssertionError:
                        sim_failed = True
                    check(sim_failed, f"P1-06 template simulator must reject {mname}")
                    pm = run_cli(
                        bin_path,
                        ["pil-run", "--mock", "--elf", str(mpath), "--json"],
                        ld_lib_path=ldp,
                    )
                    expect_rc(pm, 1, f"p106_host_precheck_reject_{mname}")
                    pmj = json.loads(pm.stdout)
                    check(
                        pmj["ok"] is False and pmj["stage"] == "elf_precheck",
                        f"P1-06 host precheck must reject {mname} at elf_precheck: {pmj}",
                    )
                    passed += 1

        # 7g. Output path overwrite protection (ALL-P0-23)
        prot_dir = work / "out_prot"
        prot_dir.mkdir()
        prot_in = prot_dir / "in_cube.cube"
        orig_cube_bytes = c1.read_bytes()
        prot_in.write_bytes(orig_cube_bytes)
        prot_in_hl = prot_dir / "in_cube_hl.cube"
        os.link(prot_in, prot_in_hl)
        prot_out = prot_dir / "ordinary.cube"
        prot_out.write_bytes(b"KEEP_EXISTING_CUBE")

        # Existing ordinary output refused without --force, allowed with --force
        expect_rc(
            run_cli(
                bin_path,
                ["lut-convert", "--in", str(prot_in), "--out", str(prot_out), "--out-format", "cube"],
                ld_lib_path=ldp,
            ),
            2, "vdsp_refuse_overwrite_without_force",
        )
        check(prot_out.read_bytes() == b"KEEP_EXISTING_CUBE", "vdsp ordinary file altered without --force")

        expect_rc(
            run_cli(
                bin_path,
                ["lut-convert", "--in", str(prot_in), "--out", str(prot_out), "--out-format", "cube", "--force"],
                ld_lib_path=ldp,
            ),
            0, "vdsp_allow_overwrite_with_force",
        )
        check(prot_out.read_bytes() == orig_cube_bytes, "vdsp --force output mismatch")

        # Duplicate --force -> rc=2
        expect_rc(
            run_cli(
                bin_path,
                [
                    "lut-convert", "--in", str(prot_in), "--out", str(prot_out),
                    "--out-format", "cube", "--force", "--force",
                ],
                ld_lib_path=ldp,
            ),
            2, "vdsp_dup_force_rc2",
        )

        # Output colliding with input (exact, ./ alias, hardlink) refused even with --force
        for lbl, bad_out in (
            ("vdsp_out_eq_in_exact", str(prot_in)),
            ("vdsp_out_eq_in_alias", f"{prot_dir}/./in_cube.cube"),
            ("vdsp_out_eq_in_hl", str(prot_in_hl)),
        ):
            expect_rc(
                run_cli(
                    bin_path,
                    ["lut-convert", "--in", str(prot_in), "--out", bad_out, "--out-format", "cube", "--force"],
                    ld_lib_path=ldp,
                ),
                2, lbl,
            )
            check(prot_in.read_bytes() == orig_cube_bytes, f"vdsp input altered by {lbl}")

        # Base firmware targets (.wmfw, sram.bin, renamed WMFW/ELF) refused even with --force
        base_wmfw = prot_dir / "base.wmfw"
        base_wmfw.write_bytes(b"WMFW" + b"\x00" * 28)
        base_sram = prot_dir / "sram.bin"
        base_sram.write_bytes(b"SRAM_BASE_DATA")
        renamed_elf = prot_dir / "renamed_elf.bin"
        renamed_elf.write_bytes(b"\x7fELF" + b"\x00" * 28)
        for lbl, bad_base in (
            ("vdsp_refuse_wmfw", base_wmfw),
            ("vdsp_refuse_sram", base_sram),
            ("vdsp_refuse_renamed_elf", renamed_elf),
        ):
            expect_rc(
                run_cli(
                    bin_path,
                    [
                        "rpmsg-encode", "--out", str(bad_base),
                        "--pid", "1", "--tid", "1", "--cmd", "1", "--msg-id", "1", "--force",
                    ],
                    ld_lib_path=ldp,
                ),
                2, lbl,
            )
        check(base_wmfw.read_bytes()[:4] == b"WMFW", "vdsp base.wmfw altered")
        check(base_sram.read_bytes() == b"SRAM_BASE_DATA", "vdsp sram.bin altered")
        check(renamed_elf.read_bytes()[:4] == b"\x7fELF", "vdsp renamed ELF altered")

        # submit-xrp output protection: existing file without --force (-EEXIST), input collision (-EPERM), --force ok
        p = run_cli(
            bin_path,
            ["submit-xrp", "--mock", "--in", str(sub_in), "--out", str(sub_out), "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_refuse_existing_without_force")
        sj_eexist = json.loads(p.stdout)
        check(
            sj_eexist["stage"] == "write_out" and sj_eexist["neg_errno"] == -17,
            f"expected -EEXIST (-17) on write_out, got {sj_eexist}",
        )

        p = run_cli(
            bin_path,
            ["submit-xrp", "--mock", "--in", str(sub_in), "--out", str(sub_in), "--force", "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 1, "submit_xrp_refuse_input_even_with_force")
        sj_eperm = json.loads(p.stdout)
        check(
            sj_eperm["stage"] == "write_out" and sj_eperm["neg_errno"] == -1,
            f"expected -EPERM (-1) on input collision, got {sj_eperm}",
        )

        p = run_cli(
            bin_path,
            ["submit-xrp", "--mock", "--in", str(sub_in), "--out", str(sub_out), "--force", "--json"],
            ld_lib_path=ldp,
        )
        expect_rc(p, 0, "submit_xrp_allow_ordinary_with_force")
        check(sub_out.read_bytes() == sub_payload, "submit_xrp --force bytes mismatch")
        passed += 12

        # 7h. P1-10C: Current-round production manifest consumption check (if passed by pipeline)
        if args.prod_manifest or args.artifacts_dir:
            check(
                bool(args.prod_manifest) and bool(args.artifacts_dir),
                "--prod-manifest and --artifacts-dir must be provided together",
            )
            adir = Path(args.artifacts_dir).resolve()
            prod_m = verify_stage_artifact_manifest(
                Path(args.prod_manifest),
                adir,
                expected_manifest_sha256=args.expected_prod_manifest_sha256,
                allowed_unhashed={
                    "PRODUCTION-MANIFEST.json",
                    "SHA256SUMS",
                    "L1-host-5mode-fortify3.log",
                    "L2-build-elf-hygiene.log",
                    "L3-e2e-golden-replay.log",
                    "build-gate-report.json",
                    "plugin_templates/PLUGIN-MANIFEST.json",
                    "plugin_templates/SHA256SUMS.plugins",
                },
                label="vdsp_l3_prod_manifest",
            )
            check(
                prod_m.get("station") == "F-2",
                f"unexpected station in VDSP PRODUCTION-MANIFEST.json: {prod_m.get('station')!r}",
            )
            for ex_name in prod_m.get("production_example_artifacts", []):
                check(ex_name in prod_m["files"], f"example artifact missing from manifest files: {ex_name}")
            p_ex_rp = run_cli(
                bin_path,
                ["rpmsg-inspect", "--in", str(adir / "open_rpmsg_cancel_pid_sample.xrpm"), "--format", "frame", "--json"],
                ld_lib_path=ldp,
            )
            expect_rc(p_ex_rp, 0, "current_round_rpmsg_example_inspect")
            rp_ex_j = json.loads(p_ex_rp.stdout)
            check(
                rp_ex_j.get("valid") is True and rp_ex_j.get("cmd") == 100 and rp_ex_j.get("msg_id") == 0x1001,
                f"unexpected current-round rpmsg example inspect JSON: {rp_ex_j}",
            )
            p_ex_lut = run_cli(
                bin_path,
                ["lut-validate", "--in", str(adir / "open_warm_filmic_tile8x8_64.xl3d"), "--format", "bin", "--json"],
                ld_lib_path=ldp,
            )
            expect_rc(p_ex_lut, 0, "current_round_lut_example_validate")
            lut_ex_j = json.loads(p_ex_lut.stdout)
            check(
                lut_ex_j.get("valid") is True and lut_ex_j.get("dim") == 64,
                f"unexpected current-round lut example validate JSON: {lut_ex_j}",
            )
            passed += 3

        # 8. Optional read-only stock header compatibility check (zero copy into repo)
        if args.stock_vdsp_lut3d and Path(args.stock_vdsp_lut3d).is_file():
            sv = Path(args.stock_vdsp_lut3d)
            # Strict mode must catch legacy Xtensa RWE segments (rc=1)
            expect_rc(run_cli(bin_path, ["plugin-check", "--in", str(sv), "--arch", "xtensa"], ld_lib_path=ldp),
                      1, "stock_vdsp_lut3d_strict_catches_wx")
            # Compatibility audit mode must pass bounds, alignment, MMIO, and IOVA checks!
            p = run_cli(bin_path, [
                "plugin-check", "--in", str(sv), "--arch", "xtensa",
                "--allow-xtensa-legacy-wx", "--json",
            ], ld_lib_path=ldp)
            expect_rc(p, 0, "stock_vdsp_lut3d_ro_compat")
            sj = json.loads(p.stdout)
            check(sj["valid"] and sj["elf_class"] == 1 and sj["arch"] == "xtensa" and sj["mmio_clean"] and sj["iova_clean"], 'sj["valid"] and sj["elf_class"] == 1 and sj["arch"] == "xtensa" and sj["mmio_clean"] and sj["iova...')
            stock_ro_checked += 1
            passed += 2

        if args.stock_npu_fw and Path(args.stock_npu_fw).is_file():
            sn = Path(args.stock_npu_fw)
            hdr8 = sn.read_bytes()[:32]
            msp, reset_vec = struct.unpack("<II", hdr8[:8])
            # Verify ARMv8-M vector table inside imgmem [0x60000000..0x60A00000] & Thumb bit
            check(0x60000000 <= msp < 0x60A00000, '0x60000000 <= msp < 0x60A00000')
            check(0x60000000 <= reset_vec < 0x60A00000 and (reset_vec & 1) == 1, '0x60000000 <= reset_vec < 0x60A00000 and (reset_vec & 1) == 1')
            stock_ro_checked += 1
            passed += 1

        print(f"VDSP_XRP_L3_E2E_ALL_PASS ({passed}/{passed} checks, stock_ro_checked={stock_ro_checked})")
        return 0
    finally:
        if work.exists():
            shutil.rmtree(work)


if __name__ == "__main__":
    raise SystemExit(main())
