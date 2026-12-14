#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""L3 end-to-end CLI golden-vector and negative rc=2 test suite for xring-isp-ovl-ctl."""
from __future__ import annotations

import argparse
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


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def run_cli(
    bin_path: Path,
    args: list[str | Path],
    env: dict[str, str],
    expect_rc: int,
) -> tuple[str, str]:
    proc = subprocess.run(
        [str(bin_path), *[str(a) for a in args]],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != expect_rc:
        raise AssertionError(
            f"Expected rc={expect_rc}, got {proc.returncode} for {args}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout, proc.stderr


def main() -> int:
    ap = argparse.ArgumentParser(description="Run L3 CLI E2E replay for xring-isp-ovl-ctl.")
    ap.add_argument("--bin", required=True, help="Path to xring-isp-ovl-ctl binary.")
    ap.add_argument("--work-dir", required=True, help="NVMe scratch directory.")
    ap.add_argument("--stub-elf", help="Path to built xring_r82_research_stub.elf.")
    ap.add_argument("--stub-manifest", help="Optional current-round RESEARCH-MANIFEST.json path.")
    ap.add_argument(
        "--expected-stub-manifest-sha256",
        help="Optional expected SHA-256 digest of current-round RESEARCH-MANIFEST.json.",
    )
    ap.add_argument("--artifacts-dir", help="Optional current-round production staging dir.")
    ap.add_argument("--prod-manifest", help="Optional current-round PRODUCTION-MANIFEST.json path.")
    ap.add_argument(
        "--expected-prod-manifest-sha256",
        help="Optional expected SHA-256 digest of current-round PRODUCTION-MANIFEST.json.",
    )
    ap.add_argument(
        "--nested-research-rel",
        help="Optional relative path of nested research dir inside --artifacts-dir.",
    )
    ap.add_argument("--ld-library-path", help="Optional LD_LIBRARY_PATH for dynamic .so binary.")
    ap.add_argument("--stock-isp-fw", help="Optional temporary read-only stock isp_firmware path.")
    args = ap.parse_args()

    mod_dir = Path(__file__).resolve().parent.parent
    presets_dir = mod_dir / "presets"
    bin_path = Path(args.bin).resolve()
    work_dir = Path(args.work_dir).resolve()
    wstr = str(work_dir)
    if wstr == "/tmp" or wstr.startswith("/tmp/") or wstr == "/dev/shm" or wstr.startswith("/dev/shm/"):
        raise SystemExit("Refusing /tmp or /dev/shm; pass NVMe --work-dir.")
    if work_dir.exists() and not work_dir.is_dir():
        raise SystemExit(f"--work-dir exists and is not a directory: {work_dir}")
    work_dir.mkdir(parents=True, exist_ok=True)
    td = Path(tempfile.mkdtemp(prefix="isp_l3_", dir=str(work_dir)))

    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    if args.ld_library_path:
        env["LD_LIBRARY_PATH"] = args.ld_library_path

    checks = 0
    stock_checked = 0

    def ok(cond: bool, msg: str) -> None:
        nonlocal checks
        checks += 1
        if not cond:
            raise AssertionError(f"L3 check failed: {msg}")

    try:
        # 1. --version, --help, selftest
        so, _ = run_cli(bin_path, ["--version"], env, 0)
        ok("1.0.0" in so, "--version output")
        so, _ = run_cli(bin_path, ["--help"], env, 0)
        ok("export-colorcube" in so and "r82-audit" in so and "fw-locate" in so, "--help output")
        so, _ = run_cli(bin_path, ["selftest", "--json"], env, 0)
        st = json.loads(so)
        ok(st["ok"] is True and st["passed"] == st["total"] == 6, "selftest --json")

        # 2. Build deterministic XISO from .conf & .json presets + validate + inspect
        for pname, pfile, expect_wm in [
            ("neutral", presets_dir / "open_neutral_baseline.conf", 0),
            ("warm", presets_dir / "open_warm_editorial.conf", 21),
            ("cool", presets_dir / "open_cool_cinema.json", len("OPEN CINEMA LUT | 开源叠加".encode("utf-8"))),
        ]:
            out1 = td / f"{pname}_1.xiso"
            out2 = td / f"{pname}_2.xiso"
            so1, _ = run_cli(bin_path, ["preset-build", "--in", pfile, "--out", out1, "--json"], env, 0)
            so2, _ = run_cli(bin_path, ["preset-build", "--in", pfile, "--out", out2, "--json"], env, 0)
            j1, j2 = json.loads(so1), json.loads(so2)
            ok(out1.read_bytes() == out2.read_bytes(), f"{pname} deterministic build")
            ok(j1["package_sha256"] == j2["package_sha256"], f"{pname} sha256 stable")
            ok(j1["watermark_bytes"] == expect_wm, f"{pname} watermark bytes")

            sv, _ = run_cli(bin_path, ["preset-validate", "--in", out1, "--json"], env, 0)
            jv = json.loads(sv)
            ok(jv["ok"] and jv["header_crc_ok"] and jv["payload_crc_ok"] and jv["sha256_ok"], f"{pname} validate")

            si, _ = run_cli(bin_path, ["preset-inspect", "--in", out1, "--json"], env, 0)
            ji = json.loads(si)
            ok(ji["ok"] and len(ji["ccm"]) == 9 and len(ji["wb_gain"]) == 3, f"{pname} inspect")

            # Single-byte tamper interception
            tampered = bytearray(out1.read_bytes())
            tampered[len(tampered) // 2] ^= 0x80
            tp = td / f"{pname}_tampered.xiso"
            tp.write_bytes(bytes(tampered))
            st_out, _ = run_cli(bin_path, ["preset-validate", "--in", tp, "--json"], env, 1)
            ok(json.loads(st_out)["ok"] is False, f"{pname} tamper rejected")

        # 3. Export V1_7::SetColorCube 786,432 B RGB24 (cube & tile8x8, baked & raw)
        warm_xiso = td / "warm_1.xiso"
        c_baked = td / "warm_cube_baked.raw"
        t_baked = td / "warm_tile_baked.raw"
        c_raw = td / "warm_cube_raw.raw"
        so, _ = run_cli(bin_path, ["export-colorcube", "--in", warm_xiso, "--out", c_baked, "--layout", "cube", "--bake-params", "--json"], env, 0)
        jc = json.loads(so)
        ok(jc["bytes"] == 786432 and jc["setcolorcube_direct"] is True, "export cube baked")
        ok(sha256_bytes(c_baked.read_bytes()) == jc["sha256"], "export cube sha256 matches hashlib")

        so, _ = run_cli(bin_path, ["export-colorcube", "--in", warm_xiso, "--out", t_baked, "--layout", "tile8x8", "--bake-params", "--json"], env, 0)
        jt = json.loads(so)
        ok(jt["bytes"] == 786432 and jt["setcolorcube_direct"] is False, "export tile8x8 baked")
        ok(c_baked.read_bytes() != t_baked.read_bytes(), "tile8x8 vs cube_packed differ in permutation")

        so, _ = run_cli(bin_path, ["export-colorcube", "--in", warm_xiso, "--out", c_raw, "--layout", "cube", "--raw-lut", "--json"], env, 0)
        ok(c_raw.read_bytes() != c_baked.read_bytes(), "baked params visibly differ from raw LUT")

        # Cross-verify neutral baseline exports exact 1:1 identity
        neu_cube = td / "neutral_cube.raw"
        run_cli(bin_path, ["export-colorcube", "--in", td / "neutral_1.xiso", "--out", neu_cube, "--layout", "cube"], env, 0)
        nb = neu_cube.read_bytes()
        ok(len(nb) == 786432 and nb[0:3] == b"\x00\x00\x00" and nb[-3:] == b"\xff\xff\xff", "neutral identity endpoints")

        # 4. External .cube and raw tile8x8 attachment round-trip
        tiny_cube = td / "tiny.cube"
        tiny_cube.write_text(
            "# " + ("c" * 5000) + "\n"
            'TITLE "tiny_l3"\nLUT_3D_SIZE 2\n'
            "0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n",
            encoding="utf-8",
        )
        attached_xiso = td / "attached.xiso"
        so, _ = run_cli(
            bin_path,
            ["preset-build", "--in", presets_dir / "open_neutral_baseline.conf",
             "--attach-cube", tiny_cube, "--lut-layout", "tile8x8", "--lut-strength", "0.9",
             "--out", attached_xiso, "--json"],
            env, 0,
        )
        ok(json.loads(so)["lut_dim"] == 64, "attach-cube resampled to 64")

        attached_raw = td / "attached_raw.xiso"
        run_cli(
            bin_path,
            ["preset-build", "--in", presets_dir / "open_neutral_baseline.conf",
             "--attach-tile8x8", t_baked, "--lut-layout", "cube", "--out", attached_raw],
            env, 0,
        )
        reexp = td / "reexp_cube.raw"
        run_cli(bin_path, ["export-colorcube", "--in", attached_raw, "--out", reexp, "--raw-lut", "--layout", "cube"], env, 0)
        ok(reexp.read_bytes() == c_baked.read_bytes(), "tile8x8 -> attach -> cube lossless round-trip")

        # 5. Negative format/security attacks (rc=1)
        bad_bidi = td / "bidi.json"
        bad_bidi.write_text('{"name":"bad","watermark":{"text":"hi\\u202E"}}', encoding="utf-8")
        run_cli(bin_path, ["preset-validate", "--in", bad_bidi], env, 1)

        bad_ccm = td / "bad_ccm.conf"
        bad_ccm.write_text("name = sing\nccm = 0,0,0, 0,1,0, 0,0,1\n", encoding="utf-8")
        run_cli(bin_path, ["preset-validate", "--in", bad_ccm], env, 1)

        # Symlink parent, leaf symlink, FIFO rejection, and NAME_MAX (255 vs 256)
        sub = td / "realdir"
        sub.mkdir()
        dirlink = td / "linkdir"
        os.symlink("realdir", dirlink)
        leaflink = sub / "leaf.xiso"
        os.symlink(warm_xiso, leaflink)
        fifo = sub / "in.fifo"
        os.mkfifo(fifo)
        run_cli(bin_path, ["preset-validate", "--in", leaflink], env, 1)
        run_cli(bin_path, ["preset-build", "--in", presets_dir / "open_neutral_baseline.conf", "--out", dirlink / "o.xiso"], env, 1)
        run_cli(bin_path, ["preset-validate", "--in", fifo], env, 1)

        out_255 = sub / ("x" * 250 + ".xiso")  # exactly 255 bytes
        out_256 = sub / ("x" * 251 + ".xiso")  # 256 bytes -> ENAMETOOLONG
        run_cli(bin_path, ["preset-build", "--in", presets_dir / "open_neutral_baseline.conf", "--out", out_255], env, 0)
        ok(out_255.is_file(), "NAME_MAX=255 atomic write")
        run_cli(bin_path, ["preset-build", "--in", presets_dir / "open_neutral_baseline.conf", "--out", out_256], env, 1)

        # 6. Cortex-R82 stub ELF audit & handshake simulations
        if args.stub_elf:
            stub_p = Path(args.stub_elf).resolve()
            if args.stub_manifest:
                rm_p = Path(args.stub_manifest).resolve()
                rm_data = verify_stage_artifact_manifest(
                    rm_p,
                    stub_p.parent,
                    expected_manifest_sha256=args.expected_stub_manifest_sha256,
                    allowed_unhashed={"RESEARCH-MANIFEST.json", "SHA256SUMS.research"},
                    label="isp_l3_research_manifest",
                )
                ok(
                    rm_data.get("classification") == "RESEARCH_ONLY_ISOLATED"
                    and rm_data.get("excluded_from_production_sha256sums") is True
                    and rm_data.get("artifact") == stub_p.name,
                    "current-round RESEARCH-MANIFEST.json matches stub_elf",
                )
            so, _ = run_cli(bin_path, ["r82-audit", "--in", stub_p, "--require-rsc", "--json"], env, 0)
            ja = json.loads(so)
            ok(ja["ok"] and ja["format"] == "elf64" and ja["wx_clean"] and ja["mmio_clean"] and ja["rsc_xring_layout"], "stub r82-audit")
            ok(ja["entry"] == "0x0000000080000000" and ja["rvbar_low"] == "0x20000000", "stub entry/rvbar")

            # Mutate stub ELF e_shnum -> 0 (extended section trap) -> must reject rc=1
            eb = bytearray(stub_p.read_bytes())
            struct.pack_into("<H", eb, 60, 0)
            bad_elf = td / "bad_shnum0.elf"
            bad_elf.write_bytes(bytes(eb))
            run_cli(bin_path, ["r82-audit", "--in", bad_elf, "--json"], env, 1)

            so, _ = run_cli(bin_path, ["r82-sim", "--scenario", "research-ok", "--fw", stub_p, "--json"], env, 0)
            ok(json.loads(so)["ok"] is True, "r82-sim with real stub ELF")

            # Mutate .resource_table to SHT_NULL with OOB sh_off -> must return rc=1 cleanly (no SIGSEGV)
            eb_null = bytearray(stub_p.read_bytes())
            e_shoff = struct.unpack_from("<Q", eb_null, 40)[0]
            e_shnum = struct.unpack_from("<H", eb_null, 60)[0]
            e_shstrndx = struct.unpack_from("<H", eb_null, 62)[0]
            str_off = struct.unpack_from("<Q", eb_null, e_shoff + e_shstrndx * 64 + 24)[0]
            str_sz = struct.unpack_from("<Q", eb_null, e_shoff + e_shstrndx * 64 + 32)[0]
            shstr = bytes(eb_null[str_off:str_off + str_sz])
            for si in range(1, e_shnum):
                soff = e_shoff + si * 64
                nm_off = struct.unpack_from("<I", eb_null, soff)[0]
                if shstr[nm_off:shstr.index(0, nm_off)] == b".resource_table":
                    struct.pack_into("<I", eb_null, soff + 4, 0)
                    struct.pack_into("<Q", eb_null, soff + 24, 0x40000000)
                    break
            p_null = td / "bad_rsc_sht_null.elf"
            p_null.write_bytes(bytes(eb_null))
            so_null, _ = run_cli(bin_path, ["r82-audit", "--in", p_null, "--require-rsc", "--json"], env, 1)
            ok(json.loads(so_null)["ok"] is False, "SHT_NULL .resource_table OOB rejected without crash")

            # --fw rejected with rc=2 on scenarios that do not consume firmware
            _, se_fw = run_cli(bin_path, ["r82-sim", "--scenario", "tee-reject", "--fw", stub_p], env, 2)
            ok(len(se_fw.strip()) > 0, "r82-sim tee-reject --fw rc=2 stderr")

        for scen in ["normal", "research-ok", "research-fail-rollback", "tee-reject", "timeout-rollback", "clock-poison"]:
            so, _ = run_cli(bin_path, ["r82-sim", "--scenario", scen, "--json"], env, 0)
            ok(json.loads(so)["ok"] is True, f"r82-sim {scen}")
        so, _ = run_cli(bin_path, ["r82-sim", "--scenario", "tee-reject", "--scene", "aon", "--json"], env, 0)
        ok(json.loads(so)["ok"] is True, "r82-sim tee-reject aon")
        # --json emits structured JSON on rc=1 read/runtime errors across ALL commands
        so_miss, _ = run_cli(bin_path, ["r82-audit", "--in", td / "does_not_exist.elf", "--json"], env, 1)
        ok(json.loads(so_miss)["ok"] is False, "r82-audit --json read error payload")
        so_pb, _ = run_cli(bin_path, ["preset-build", "--in", td / "missing.conf", "--out", td / "x.xiso", "--json"], env, 1)
        ok(json.loads(so_pb)["ok"] is False, "preset-build --json read error payload")
        so_ec, _ = run_cli(bin_path, ["export-colorcube", "--in", td / "missing.xiso", "--out", td / "x.raw", "--json"], env, 1)
        ok(json.loads(so_ec)["ok"] is False, "export-colorcube --json read error payload")
        so_sim_fw, _ = run_cli(bin_path, ["r82-sim", "--scenario", "research-ok", "--fw", td / "missing.elf", "--json"], env, 1)
        ok(json.loads(so_sim_fw)["ok"] is False, "r82-sim --json --fw read error payload")

        # Tier 4/5 XRING_CONT rejected even with --allow-raw-bin
        xcont = td / "fake_xring_cont.bin"
        xcont.write_bytes(b"XRING_CONT\x00\x00\x00\x00\x00\x00")
        so, _ = run_cli(bin_path, ["r82-audit", "--in", xcont, "--allow-raw-bin", "--json"], env, 1)
        ok(json.loads(so)["format"] == "xring_cont_forbidden", "XRING_CONT refused")

        # 6b. Dual-path stock firmware discovery (fw-locate & r82-audit --auto --sysroot)
        loc_root = td / "mock_sysroot"
        v_dir = loc_root / "vendor/firmware"
        o_dir = loc_root / "odm/firmware"
        v_dir.mkdir(parents=True)
        o_dir.mkdir(parents=True)
        v_fw = v_dir / "isp_firmware"
        o_fw = o_dir / "isp_firmware"
        dummy_raw = b"\x00" * 4096
        # Missing both -> rc=1
        so_loc, _ = run_cli(bin_path, ["fw-locate", "--sysroot", loc_root, "--json"], env, 1)
        ok(json.loads(so_loc)["ok"] is False and json.loads(so_loc)["source"] == "none", "fw-locate missing both")
        # /odm only -> odm_fallback
        o_fw.write_bytes(dummy_raw)
        so_loc, _ = run_cli(bin_path, ["fw-locate", "--sysroot", loc_root, "--json"], env, 0)
        jloc = json.loads(so_loc)
        ok(jloc["ok"] and jloc["source"] == "odm_fallback" and jloc["logical_path"] == "/odm/firmware/isp_firmware",
           "fw-locate odm fallback")
        # Both present -> vendor_primary wins
        v_fw.write_bytes(dummy_raw + b"\x00" * 4096)
        so_loc, _ = run_cli(bin_path, ["fw-locate", "--sysroot", loc_root, "--json"], env, 0)
        jloc = json.loads(so_loc)
        ok(jloc["ok"] and jloc["source"] == "vendor_primary" and jloc["file_size"] == 8192,
           "fw-locate vendor primary wins")
        so_auto, _ = run_cli(bin_path, ["r82-audit", "--auto", "--sysroot", loc_root, "--allow-raw-bin", "--json"], env, 0)
        jauto = json.loads(so_auto)
        ok(jauto["ok"] and jauto["located_source"] == "vendor_primary" and jauto["file_size"] == 8192,
           "r82-audit --auto vendor_primary")
        # /vendor leaf symlink -> safe fallback to /odm
        v_fw.unlink()
        os.symlink(o_fw, v_fw)
        so_loc, _ = run_cli(bin_path, ["fw-locate", "--sysroot", loc_root, "--json"], env, 0)
        jloc = json.loads(so_loc)
        ok(jloc["ok"] and jloc["source"] == "odm_fallback" and jloc["primary_rc"] != 0,
           "fw-locate vendor symlink falls back to odm")
        so_auto_fb, _ = run_cli(bin_path, ["r82-audit", "--auto", "--sysroot", loc_root, "--allow-raw-bin", "--json"], env, 0)
        jauto_fb = json.loads(so_auto_fb)
        ok(jauto_fb["ok"] and jauto_fb["located_source"] == "odm_fallback" and jauto_fb["file_size"] == 4096,
           "r82-audit --auto vendor symlink falls back atomically to odm")
        # Dual symlinks -> fail-closed rc=1
        o_fw.unlink()
        os.symlink(xcont, o_fw)
        so_loc, _ = run_cli(bin_path, ["fw-locate", "--sysroot", loc_root, "--json"], env, 1)
        ok(json.loads(so_loc)["ok"] is False, "fw-locate dual symlink rejected")
        # FIFO / directory -> fail-closed rc=1 (non-blocking)
        v_fw.unlink()
        o_fw.unlink()
        os.mkfifo(v_fw)
        o_fw.mkdir()
        so_loc, _ = run_cli(bin_path, ["fw-locate", "--sysroot", loc_root, "--json"], env, 1)
        ok(json.loads(so_loc)["ok"] is False, "fw-locate FIFO + dir rejected")
        so_auto_fail, _ = run_cli(bin_path, ["r82-audit", "--auto", "--sysroot", loc_root, "--allow-raw-bin", "--json"], env, 1)
        jauto_fail = json.loads(so_auto_fail)
        ok(jauto_fail["ok"] is False and jauto_fail["located_source"] == "none"
           and jauto_fail["primary_rc"] != 0 and jauto_fail["fallback_rc"] != 0,
           "r82-audit --auto fails closed on FIFO + dir with diagnostics")
        # sysroot '..' escape rejected rc=1
        so_esc, _ = run_cli(bin_path, ["fw-locate", "--sysroot", str(loc_root) + "/../mock_sysroot", "--json"], env, 1)
        ok(json.loads(so_esc)["ok"] is False, "fw-locate rejects sysroot .. escape")

        # 7. Strict rc=2 CLI argument diagnostics (all must print to stderr!)
        rc2_cases = [
            [],
            ["nonexistent-cmd"],
            ["--version", "extra"],
            ["--help", "extra"],
            ["preset-build"],
            ["preset-build", "--in", presets_dir / "open_neutral_baseline.conf"],
            ["preset-build", "--in", "a", "--in", "b", "--out", "c"],
            ["preset-build", "--in", "a", "--out", "c", "--in-format", "xiso"],
            ["preset-build", "--in", "a", "--out", "c", "--attach-cube", "x", "--attach-tile8x8", "y"],
            ["preset-build", "--in", "a", "--out", "c", "--lut-strength", "0.5"],
            ["preset-build", "--in", "a", "--out", "c", "--attach-cube", "x", "--lut-strength", "1.5"],
            ["preset-validate"],
            ["preset-validate", "--in", "a", "--format", "bogus"],
            ["preset-validate", "--in", "a", "--json", "--json"],
            ["preset-inspect", "--bogus"],
            ["export-colorcube", "--in", "a", "--out", "b", "--bake-params", "--raw-lut"],
            ["export-colorcube", "--in", "a", "--out", "b", "--layout", "hald8"],
            ["r82-audit"],
            ["r82-audit", "--in", "a", "--auto"],
            ["r82-audit", "--in", "a", "--sysroot", str(td)],
            ["r82-audit", "--auto", "--auto"],
            ["r82-audit", "--in", "a", "--require-rsc", "--allow-raw-bin"],
            ["r82-audit", "--in", "a", "--max-mem-mb", "8", "--max-mem-bytes", "4096"],
            ["r82-audit", "--in", "a", "--max-mem-mb", "99"],
            ["fw-locate", "--unknown"],
            ["fw-locate", "--json", "--json"],
            ["fw-locate", "--sysroot"],
            ["r82-sim", "--scenario", "invalid"],
            ["r82-sim", "--scenario", "invalid", "--fw", td / "does_not_exist.elf"],
            ["r82-sim", "--scenario", "clock-poison", "--fw", td / "any.elf"],
            ["r82-sim", "--scene", "bogus"],
            ["r82-sim", "--scenario", "tee-reject", "--scene", "norm"],
            ["r82-sim", "--scenario", "clock-poison", "--boot-ms", "10"],
            ["r82-sim", "--scenario", "timeout-rollback", "--scene", "norm"],
            ["selftest", "--unknown"],
        ]
        for argv in rc2_cases:
            _, se = run_cli(bin_path, argv, env, 2)
            ok(len(se.strip()) > 0, f"stderr diagnostic on rc=2 for {argv}")

        # 7b. Output path overwrite protection (ALL-P0-23)
        prot_dir = td / "out_prot"
        prot_dir.mkdir()
        prot_in = prot_dir / "recipe.conf"
        orig_in_bytes = (presets_dir / "open_neutral_baseline.conf").read_bytes()
        prot_in.write_bytes(orig_in_bytes)
        prot_in_hl = prot_dir / "recipe_hl.conf"
        os.link(prot_in, prot_in_hl)
        prot_out = prot_dir / "existing.xiso"
        prot_out.write_bytes(b"KEEP_EXISTING_XISO")

        so_no_frc, _ = run_cli(
            bin_path, ["preset-build", "--in", prot_in, "--out", prot_out, "--json"], env, 1
        )
        ok("EEXIST" in json.loads(so_no_frc)["error"], "preset-build refuses existing file without --force")
        ok(prot_out.read_bytes() == b"KEEP_EXISTING_XISO", "existing file untouched without --force")

        run_cli(bin_path, ["preset-build", "--in", prot_in, "--out", prot_out, "--force", "--json"], env, 0)
        ok(prot_out.read_bytes()[:4] == b"XISO", "preset-build --force overwrites ordinary file")
        run_cli(bin_path, ["preset-build", "--in", prot_in, "--out", prot_out, "--force", "--force"], env, 2)

        for lbl, bad_out in (
            ("same_in", prot_in),
            ("alias_in", Path(f"{prot_dir}/./recipe.conf")),
            ("hl_in", prot_in_hl),
        ):
            so_in, _ = run_cli(
                bin_path, ["preset-build", "--in", prot_in, "--out", bad_out, "--force", "--json"], env, 1
            )
            ok("EPERM" in json.loads(so_in)["error"], f"preset-build refuses {lbl} even with --force")
        ok(prot_in.read_bytes() == orig_in_bytes, "input recipe untouched after overwrite attempts")

        base_isp = prot_dir / "isp_firmware"
        base_isp.write_bytes(b"XRING_CONT" + b"\x00" * 22)
        base_wmfw = prot_dir / "base.wmfw"
        base_wmfw.write_bytes(b"WMFW" + b"\x00" * 28)
        renamed_xcont = prot_dir / "renamed_base.raw"
        renamed_xcont.write_bytes(b"XRING_CONT" + b"\x00" * 22)
        for bad_base in (base_isp, base_wmfw, renamed_xcont):
            so_b, _ = run_cli(
                bin_path, ["export-colorcube", "--in", prot_out, "--out", bad_base, "--force", "--json"], env, 1
            )
            ok("EPERM" in json.loads(so_b)["error"], f"export-colorcube refuses protected base {bad_base.name}")
        ok(base_isp.read_bytes()[:10] == b"XRING_CONT", "isp_firmware untouched")
        ok(base_wmfw.read_bytes()[:4] == b"WMFW", "base.wmfw untouched")
        ok(renamed_xcont.read_bytes()[:10] == b"XRING_CONT", "renamed XRING_CONT untouched")

        # 7b. P1-10C: Current-round production manifest strict consumption check (if passed by pipeline)
        if args.prod_manifest or args.artifacts_dir:
            ok(
                bool(args.prod_manifest) and bool(args.artifacts_dir),
                "--prod-manifest and --artifacts-dir must be provided together",
            )
            adir = Path(args.artifacts_dir).resolve()
            excl_set = {args.nested_research_rel} if args.nested_research_rel else set()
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
                },
                excluded_prefixes=excl_set,
                label="isp_l3_prod_manifest",
            )
            ok(
                prod_m.get("station") == "F-3"
                and prod_m.get("r82_stub_excluded_from_production_manifest") is True,
                "current-round ISP PRODUCTION-MANIFEST.json enforces F-3 & R82 exclusion",
            )
            ok(
                not any(
                    ("r82" in k.lower() or "stub" in k.lower() or "research" in k.lower())
                    for k in prod_m["files"]
                ),
                "current-round ISP production files contain zero R82/research entries",
            )
            for ex_name in prod_m.get("production_example_artifacts", []):
                ok(ex_name in prod_m["files"], f"example artifact in manifest: {ex_name}")
                if ex_name.endswith(".xiso"):
                    so_ev, _ = run_cli(bin_path, ["preset-validate", "--in", adir / ex_name, "--json"], env, 0)
                    ok(json.loads(so_ev)["ok"] is True, f"current-round xiso validate: {ex_name}")

        # 8. Optional read-only stock /vendor/firmware/isp_firmware (fallback /odm/firmware/isp_firmware) header audit
        if args.stock_isp_fw:
            sp = Path(args.stock_isp_fw).resolve()
            ok(sp.is_file(), "stock isp_firmware exists")
            # Default strict mode MUST reject flat non-ELF stock firmware
            so_strict, _ = run_cli(bin_path, ["r82-audit", "--in", sp, "--json"], env, 1)
            ok(json.loads(so_strict)["format"] == "raw_bin", "stock isp_firmware strict ELF rejects raw_bin")
            # Read-only --allow-raw-bin mode verifies alignment, rproc-boot-da bound, non-XRING_CONT
            so_raw, _ = run_cli(bin_path, ["r82-audit", "--in", sp, "--allow-raw-bin", "--json"], env, 0)
            jr = json.loads(so_raw)
            ok(jr["ok"] and jr["file_size"] == 3678208 and jr["mmio_clean"] and jr["wx_clean"] is False,
               "stock isp_firmware RO metadata match")
            stock_checked += 1

        print(f"ISP_OVL_L3_E2E_ALL_PASS ({checks}/{checks} checks, stock_ro_checked={stock_checked})")
        return 0
    finally:
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())
