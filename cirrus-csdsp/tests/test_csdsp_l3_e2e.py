#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""L3 end-to-end CLI verification harness for xring-csdsp-ctl.

Tests generation, determinism (R1 == R2), validation, JSON inspection, single-byte
tampering interception, re-signed VBST > 64% rejection, malformed container rejection,
FIFO non-blocking rejection, symlink rejection, and optional read-only header
compatibility inspection of locally provided stock Cirrus files.
"""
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
import zlib
from pathlib import Path

sys.dont_write_bytecode = True

REPO_SCRIPTS_DIR = Path(__file__).resolve().parent.parent.parent / "scripts"
if str(REPO_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_SCRIPTS_DIR))

from publish_staging import verify_stage_artifact_manifest  # noqa: E402


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_cli(
    bin_path: Path,
    args: list[str],
    *,
    ld_lib_path: str | None = None,
    timeout: float = 5.0,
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


def resign_open_meta_crc(buf: bytearray) -> None:
    idx = buf.find(b"crc32=0x")
    check(idx >= 0, "crc32=0x marker not found")
    buf[idx + 8:idx + 16] = b"00000000"
    crc = zlib.crc32(buf) & 0xFFFFFFFF
    buf[idx + 8:idx + 16] = f"{crc:08x}".encode("ascii")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run L3 E2E CLI checks for xring-csdsp-ctl.")
    ap.add_argument("--bin", required=True, help="Path to xring-csdsp-ctl executable.")
    ap.add_argument("--presets-dir", required=True, help="Path to cirrus-csdsp/presets directory.")
    ap.add_argument("--work-dir", required=True, help="NVMe scratch directory.")
    ap.add_argument("--ld-library-path", help="Optional LD_LIBRARY_PATH for dynamic .so testing.")
    ap.add_argument("--artifacts-dir", help="Optional current-round staging dir for strict manifest check.")
    ap.add_argument("--prod-manifest", help="Optional current-round PRODUCTION-MANIFEST.json path.")
    ap.add_argument(
        "--expected-prod-manifest-sha256",
        help="Optional expected SHA-256 digest of current-round PRODUCTION-MANIFEST.json.",
    )
    ap.add_argument(
        "--stock-dir",
        action="append",
        default=[],
        help="Optional read-only directory containing local .wmfw/.bin files for header inspect.",
    )
    args = ap.parse_args()

    bin_path = Path(args.bin).resolve()
    presets = Path(args.presets_dir).resolve()
    work_parent = Path(args.work_dir).resolve()
    wstr = str(work_parent)
    if wstr == "/tmp" or wstr.startswith("/tmp/") or wstr == "/dev/shm" or wstr.startswith("/dev/shm/"):
        raise SystemExit("Refusing RAM-backed /tmp or /dev/shm; pass an NVMe --work-dir.")
    if work_parent.exists() and not work_parent.is_dir():
        raise SystemExit(f"--work-dir exists and is not a directory: {work_parent}")
    work_parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="csdsp_l3_", dir=str(work_parent)))
    ldp = args.ld_library_path

    passed = 0

    try:
        # 1. --version, --help, limits --json
        p = run_cli(bin_path, ["--version"], ld_lib_path=ldp)
        expect_rc(p, 0, "version")
        check("xring-csdsp-ctl 1.0.0" in p.stdout, f"unexpected --version output: {p.stdout!r}")
        p = run_cli(bin_path, ["--help"], ld_lib_path=ldp)
        expect_rc(p, 0, "help")
        p = run_cli(bin_path, ["limits", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "limits_json")
        lim = json.loads(p.stdout)
        check(lim["vbst_max_pct"] == 64 and lim["vbst_max_mv"] == 7040, f"bad global VBST limits: {lim}")
        check(lim["cs35l43"]["vbst_max_reg"] == "0x2d", f"bad cs35l43 vbst_max_reg: {lim}")
        check(lim["cs40l26"]["vbst_max_reg"] == "0x5a", f"bad cs40l26 vbst_max_reg: {lim}")
        passed += 3

        # 2. Preset generation + R1 == R2 + validate + inspect JSON
        flat1 = work / "flat_r1.bin"
        flat2 = work / "flat_r2.bin"
        p = run_cli(bin_path, ["gen-cs35l43", "--config", str(presets / "cs35l43_safe_flat.conf"),
                               "--out", str(flat1), "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "gen_flat_r1")
        j_flat = json.loads(p.stdout)
        check(j_flat["container"] == "WMDR" and j_flat["target"] == "cs35l43", f"bad flat json: {j_flat}")
        check(j_flat["open_vbst_pct"] == 52 and j_flat["checksum_valid"] is True, f"bad flat vbst/crc: {j_flat}")
        p = run_cli(bin_path, ["gen-cs35l43", "--config", str(presets / "cs35l43_safe_flat.conf"),
                               "--out", str(flat2)], ld_lib_path=ldp)
        expect_rc(p, 0, "gen_flat_r2")
        check(flat1.read_bytes() == flat2.read_bytes(), "CS35L43 flat R1 != R2")

        p = run_cli(bin_path, ["validate", "--in", str(flat1), "--target", "cs35l43",
                               "--require-open-meta", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "val_flat")
        check(json.loads(p.stdout)["valid"] is True, "val_flat not valid")

        # Wrong target rejected with rc=2
        p = run_cli(bin_path, ["validate", "--in", str(flat1), "--target", "cs40l26"], ld_lib_path=ldp)
        expect_rc(p, 2, "val_flat_wrong_target")

        voice1 = work / "voice_r1.bin"
        p = run_cli(bin_path, ["gen-cs35l43", "--config", str(presets / "cs35l43_safe_voice.conf"),
                               "--out", str(voice1), "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "gen_voice")
        check(json.loads(p.stdout)["open_item_count"] == 4, "voice open_item_count != 4")

        vib1 = work / "vib_r1.bin"
        vib2 = work / "vib_r2.bin"
        p = run_cli(bin_path, ["gen-cs40l26", "--config", str(presets / "cs40l26a_safe_ui_clicks.conf"),
                               "--out", str(vib1), "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "gen_vib_r1")
        jv = json.loads(p.stdout)
        check(
            jv["target"] == "cs40l26" and jv["open_vbst_pct"] == 58 and jv["open_item_count"] == 4,
            f"bad cs40l26 summary: {jv}",
        )
        p = run_cli(bin_path, ["gen-cs40l26", "--config", str(presets / "cs40l26a_safe_ui_clicks.conf"),
                               "--out", str(vib2)], ld_lib_path=ldp)
        expect_rc(p, 0, "gen_vib_r2")
        check(vib1.read_bytes() == vib2.read_bytes(), "CS40L26A R1 != R2")

        p = run_cli(bin_path, ["inspect", "--in", str(vib1), "--strict-align", "--json"], ld_lib_path=ldp)
        expect_rc(p, 0, "inspect_vib")
        check(json.loads(p.stdout)["has_open_wavetable"] is True, "inspect_vib missing open wavetable")
        passed += 8

        # 3. JSON config parity with KV config
        js_cfg = work / "flat.json"
        js_cfg.write_text(json.dumps({
            "profile_name": "cs35l43_safe_flat",
            "sample_rate_hz": 48000,
            "fw_ver": "0x071602",
            "vbst_pct": 52,
            "master_gain_mdb": -1500,
            "calr_mohm": 7000,
            "max_temp_mc": 95000,
            "rms_limit_mw": 1800,
            "peak_limit_mdb": -1500,
            "drc_thresh_mdb": -12000,
            "drc_ratio_x100": 300,
            "drc_attack_us": 1500,
            "drc_release_us": 120000,
            "emit_vbst_reg": True,
            "bands": [
                {"type": "highpass", "freq_hz": 95.0, "q": 0.707, "gain_db": 0.0},
                {"type": "lowpass", "freq_hz": 18500.0, "q": 0.707, "gain_db": 0.0},
            ],
        }), encoding="utf-8")
        flat_js = work / "flat_js.bin"
        p = run_cli(bin_path, ["gen-cs35l43", "--config", str(js_cfg), "--out", str(flat_js)], ld_lib_path=ldp)
        expect_rc(p, 0, "gen_flat_json")
        check(flat_js.read_bytes() == flat1.read_bytes(), "JSON vs KV WMDR mismatch")
        passed += 1

        # 4. WMFW v1 / v2 / v3 deterministic generation + inspect + validate
        for core, ver in (("adsp1", "1"), ("adsp2", "2"), ("halo", "3")):
            w1 = work / f"fw_{core}_v{ver}_1.wmfw"
            w2 = work / f"fw_{core}_v{ver}_2.wmfw"
            cmd = [
                "gen-wmfw", "--core", core, "--ver", ver, "--name", f"open_{core}",
                "--alg-id", "0x5f210", "--timestamp", "1764806400", "--out", str(w1), "--json",
            ]
            p = run_cli(bin_path, cmd, ld_lib_path=ldp)
            expect_rc(p, 0, f"gen_wmfw_{core}")
            jw = json.loads(p.stdout)
            check(
                jw["container"] == "WMFW" and jw["format_ver"] == int(ver) and jw["checksum_valid"],
                f"bad wmfw summary for {core}: {jw}",
            )
            cmd[-2] = str(w2)
            expect_rc(run_cli(bin_path, cmd, ld_lib_path=ldp), 0, f"gen_wmfw_{core}_r2")
            check(w1.read_bytes() == w2.read_bytes(), f"WMFW R1 != R2 for {core}")
            expect_rc(run_cli(bin_path, ["validate", "--in", str(w1)], ld_lib_path=ldp), 0, f"val_wmfw_{core}")
            passed += 1

        # 5. Single-byte tamper tests across .bin and .wmfw
        raw_flat = bytearray(flat1.read_bytes())
        meta_idx = raw_flat.find(b"XRING_CSDSP_V1;")
        x35_idx = raw_flat.find(b"X35T")
        for label, off in (
            ("hdr", 8),
            ("x35_magic", x35_idx),
            ("x35_body", x35_idx + 20),
            ("meta_prefix_byte0", meta_idx),
            ("meta_crc_last", len(raw_flat) - 2),
        ):
            tampered = bytearray(raw_flat)
            tampered[off] ^= 0x01
            tp = work / f"tamper_{label}.bin"
            tp.write_bytes(tampered)
            p = run_cli(bin_path, ["validate", "--in", str(tp)], ld_lib_path=ldp)
            expect_rc(p, 2, f"tamper_{label}")
            passed += 1

        halo_w = bytearray((work / "fw_halo_v3_1.wmfw").read_bytes())
        for label, off in (("wmfw_hdr", 9), ("wmfw_csum", 36), ("wmfw_region", len(halo_w) - 3)):
            tw = bytearray(halo_w)
            tw[off] ^= 0x01
            tp = work / f"tamper_{label}.wmfw"
            tp.write_bytes(tw)
            expect_rc(run_cli(bin_path, ["validate", "--in", str(tp)], ld_lib_path=ldp), 2, label)
            passed += 1

        # 6. VBST=64% accepted vs VBST=65% rejected + re-signed VBST=65% tamper intercepted
        for chip, subcmd, body_tpl in (
            ("cs35l43", "gen-cs35l43", "profile_name = bnd\nvbst_pct = {pct}\ncalr_mohm = 7000\n"),
            ("cs40l26", "gen-cs40l26",
             "profile_name = bnd\nvbst_pct = {pct}\nf0_hz = 130.0\nredc_mohm = 8600\n"
             "[wave]\nid = 0\nkind = click\namplitude_pct = 50\nduty_cycle_pct = 50\nduration_ms = 10\n"),
        ):
            c64 = work / f"{chip}_64.conf"
            c65 = work / f"{chip}_65.conf"
            o64 = work / f"{chip}_64.bin"
            o65 = work / f"{chip}_65.bin"
            c64.write_text(body_tpl.format(pct=64), encoding="utf-8")
            c65.write_text(body_tpl.format(pct=65), encoding="utf-8")
            expect_rc(run_cli(bin_path, [subcmd, "--config", str(c64), "--out", str(o64)], ld_lib_path=ldp),
                      0, f"{chip}_vbst64")
            p65 = run_cli(bin_path, [subcmd, "--config", str(c65), "--out", str(o65)], ld_lib_path=ldp)
            expect_rc(p65, 2, f"{chip}_vbst65")
            check("64%" in p65.stderr and not o65.exists(), f"{chip}_vbst65 missing 64% diag or created output")
            passed += 2

        # Re-signed CS35L43 VBST=65% (0x2E) binary rejected by validate even with valid CRC-32!
        atk = bytearray((work / "cs35l43_64.bin").read_bytes())
        xi = atk.find(b"X35T")
        atk[xi + 8] = 65
        atk[xi + 9] = 0x2E
        struct.pack_into("<H", atk, xi + 10, 7150)
        pcrc = zlib.crc32(bytes(atk[xi:xi + 60]) + bytes(atk[xi + 64:xi + 64])) & 0xFFFFFFFF
        struct.pack_into("<I", atk, xi + 60, pcrc)
        atk_txt = atk.replace(b"vbst_pct=64;vbst_mv=7040;vbst_reg=0x2d",
                              b"vbst_pct=65;vbst_mv=7150;vbst_reg=0x2e")
        atk = bytearray(atk_txt)
        resign_open_meta_crc(atk)
        ap_path = work / "resigned_vbst65.bin"
        ap_path.write_bytes(atk)
        expect_rc(run_cli(bin_path, ["validate", "--in", str(ap_path)], ld_lib_path=ldp), 2, "resigned_vbst65")
        passed += 1

        # 6b. ALL-P0-08 cascaded EQ inter-pole peak counterexample (fs=48k, 970Hz & 1000Hz Q=24 LPF,
        # band gain 0 dB, master -51 dB -> +0.49255 dB at ~982.75 Hz) rejected on BOTH gen & validate!
        ce_tpl = (
            "profile_name = cascade_ce\n"
            "sample_rate_hz = 48000\n"
            "vbst_pct = 50\n"
            "master_gain_mdb = {mg}\n"
            "calr_mohm = 7000\n"
            "[band]\ntype = lowpass\nfreq_hz = 970.0\nq = 24.0\ngain_db = 0.0\n"
            "[band]\ntype = lowpass\nfreq_hz = 1000.0\nq = 24.0\ngain_db = 0.0\n"
        )
        ce_bad_cfg = work / "ce_cascade_51.conf"
        ce_bad_out = work / "ce_cascade_51.bin"
        ce_bad_cfg.write_text(ce_tpl.format(mg=-51000), encoding="utf-8")
        expect_rc(
            run_cli(bin_path, ["gen-cs35l43", "--config", str(ce_bad_cfg), "--out", str(ce_bad_out)],
                    ld_lib_path=ldp),
            2, "cascade_970_1000_q24_gen_reject",
        )
        if ce_bad_out.exists():
            raise AssertionError("Rejected cascaded EQ config unexpectedly created output file")

        ce_ok_cfg = work / "ce_cascade_52.conf"
        ce_ok_out = work / "ce_cascade_52.bin"
        ce_ok_cfg.write_text(ce_tpl.format(mg=-52000), encoding="utf-8")
        expect_rc(
            run_cli(bin_path, ["gen-cs35l43", "--config", str(ce_ok_cfg), "--out", str(ce_ok_out)],
                    ld_lib_path=ldp),
            0, "cascade_970_1000_q24_52db_ok",
        )
        ce_atk = bytearray(ce_ok_out.read_bytes())
        cxi = ce_atk.find(b"X35T")
        if cxi < 0:
            raise AssertionError("X35T marker missing in cascade WMDR")
        struct.pack_into("<i", ce_atk, cxi + 16, -51000)
        cplen = 64 + 2 * 40
        cpcrc = zlib.crc32(bytes(ce_atk[cxi:cxi + 60]) + bytes(ce_atk[cxi + 64:cxi + cplen])) & 0xFFFFFFFF
        struct.pack_into("<I", ce_atk, cxi + 60, cpcrc)
        resign_open_meta_crc(ce_atk)
        ce_atk_p = work / "resigned_cascade_51.bin"
        ce_atk_p.write_bytes(ce_atk)
        expect_rc(
            run_cli(bin_path, ["validate", "--in", str(ce_atk_p), "--require-open-meta"], ld_lib_path=ldp),
            2, "cascade_970_1000_q24_readback_reject",
        )
        passed += 3

        # 6c. Strict <= 0.0 dB millidecibel boundary (fs=48k, 970Hz & 1000Hz Q=24 LPF, 0 dB bands):
        #     -51.489 dB (+0.003545 dB peak) and -51.492 dB (+0.000545 dB peak) MUST reject on BOTH
        #     gen and WMDR readback, -51.493 dB (-0.000455 dB peak) MUST pass on BOTH gen and WMDR
        #     readback, and exact 0.0 dB flat preset MUST pass cleanly.
        for mg_val, mg_lbl in ((-51489, "51489"), (-51492, "51492")):
            mdb_rej_cfg = work / f"ce_cascade_{mg_lbl}.conf"
            mdb_rej_out = work / f"ce_cascade_{mg_lbl}.bin"
            mdb_rej_cfg.write_text(ce_tpl.format(mg=mg_val), encoding="utf-8")
            expect_rc(
                run_cli(bin_path, ["gen-cs35l43", "--config", str(mdb_rej_cfg), "--out", str(mdb_rej_out)],
                        ld_lib_path=ldp),
                2, f"cascade_mdb_{mg_lbl}_gen_reject",
            )
            check(not mdb_rej_out.exists(), f"Rejected -{mg_lbl} mdb cascade config created output file")

        mdb_ok_cfg = work / "ce_cascade_51493.conf"
        mdb_ok_out = work / "ce_cascade_51493.bin"
        mdb_ok_cfg.write_text(ce_tpl.format(mg=-51493), encoding="utf-8")
        expect_rc(
            run_cli(bin_path, ["gen-cs35l43", "--config", str(mdb_ok_cfg), "--out", str(mdb_ok_out)],
                    ld_lib_path=ldp),
            0, "cascade_mdb_51493_gen_pass",
        )
        expect_rc(
            run_cli(bin_path, ["validate", "--in", str(mdb_ok_out), "--require-open-meta"], ld_lib_path=ldp),
            0, "cascade_mdb_51493_readback_pass",
        )

        for mg_val, mg_lbl in ((-51489, "51489"), (-51492, "51492")):
            mdb_atk = bytearray(mdb_ok_out.read_bytes())
            mxi = mdb_atk.find(b"X35T")
            check(mxi >= 0, "X35T marker missing in -51.493 dB cascade WMDR")
            struct.pack_into("<i", mdb_atk, mxi + 16, mg_val)
            mplen = 64 + 2 * 40
            mpcrc = zlib.crc32(bytes(mdb_atk[mxi:mxi + 60]) + bytes(mdb_atk[mxi + 64:mxi + mplen])) & 0xFFFFFFFF
            struct.pack_into("<I", mdb_atk, mxi + 60, mpcrc)
            resign_open_meta_crc(mdb_atk)
            mdb_atk_p = work / f"resigned_cascade_{mg_lbl}.bin"
            mdb_atk_p.write_bytes(mdb_atk)
            expect_rc(
                run_cli(bin_path, ["validate", "--in", str(mdb_atk_p), "--require-open-meta"], ld_lib_path=ldp),
                2, f"cascade_mdb_{mg_lbl}_readback_reject",
            )

        flat_zero_cfg = work / "flat_zero_db.conf"
        flat_zero_out = work / "flat_zero_db.bin"
        flat_zero_cfg.write_text(
            "profile_name = flat_zero_db\nsample_rate_hz = 48000\nvbst_pct = 50\n"
            "master_gain_mdb = 0\ncalr_mohm = 7000\n"
            "[band]\ntype = flat\ngain_db = 0.0\n",
            encoding="utf-8",
        )
        expect_rc(
            run_cli(bin_path, ["gen-cs35l43", "--config", str(flat_zero_cfg), "--out", str(flat_zero_out)],
                    ld_lib_path=ldp),
            0, "flat_zero_db_gen_pass",
        )
        expect_rc(
            run_cli(bin_path, ["validate", "--in", str(flat_zero_out), "--require-open-meta"], ld_lib_path=ldp),
            0, "flat_zero_db_readback_pass",
        )
        passed += 8

        # 7. More negative config guardrails (+0.1 dB gain, calr=0, f0=400, dur=300)
        bad_cfgs = [
            ("gen-cs35l43", "pos_master", "master_gain_mdb = 100\n"),
            ("gen-cs35l43", "pos_band", "[band]\ntype = peaking\nfreq_hz = 1000\nq = 1.0\ngain_db = 0.5\n"),
            ("gen-cs35l43", "zero_calr", "calr_mohm = 0\n"),
            ("gen-cs40l26", "bad_f0", "f0_hz = 400.0\n[wave]\nid = 0\nkind = click\n"),
            ("gen-cs40l26", "bad_dur", "[wave]\nid = 0\nkind = click\nduration_ms = 300\n"),
            ("gen-cs40l26", "bad_amp", "[wave]\nid = 0\nkind = click\namplitude_pct = 65\n"),
            ("gen-cs40l26", "bad_duty", "[wave]\nid = 0\nkind = click\nduty_cycle_pct = 65\n"),
        ]
        for sc, tag, text in bad_cfgs:
            cp = work / f"bad_{tag}.conf"
            op = work / f"bad_{tag}.bin"
            cp.write_text(text, encoding="utf-8")
            expect_rc(run_cli(bin_path, [sc, "--config", str(cp), "--out", str(op)], ld_lib_path=ldp), 2, tag)
            check(not op.exists(), f"{tag} unexpectedly created output file")
            passed += 1

        # 8. Invalid CLI usage & malformed binary negative checks
        for tag, argv in (
            ("no_args", []),
            ("bad_subcmd", ["bogus"]),
            ("missing_in", ["validate"]),
            ("dup_in", ["validate", "--in", str(flat1), "--in", str(flat1)]),
            ("bad_target", ["validate", "--in", str(flat1), "--target", "unknown"]),
            ("dup_target", ["validate", "--in", str(flat1), "--target", "cs35l43", "--target", "cs35l43"]),
            ("conflict_vbst_flag", [
                "gen-cs35l43", "--config", str(presets / "cs35l43_safe_flat.conf"),
                "--emit-vbst-reg", "--no-vbst-reg", "--out", str(work / "c.bin"),
            ]),
            ("dup_core", [
                "gen-wmfw", "--core", "halo", "--core", "halo", "--ver", "3",
                "--name", "x", "--out", str(work / "x.wmfw"),
            ]),
            ("bad_wmfw_ver", ["gen-wmfw", "--core", "halo", "--ver", "2", "--name", "x", "--out", str(work / "x.wmfw")]),
        ):
            expect_rc(run_cli(bin_path, argv, ld_lib_path=ldp), 2, tag)
            passed += 1

        bad_magic = work / "bad_magic.bin"
        bad_magic.write_bytes(b"NOPE" + b"\x00" * 32)
        expect_rc(run_cli(bin_path, ["validate", "--in", str(bad_magic)], ld_lib_path=ldp), 2, "bad_magic")
        hdr_only = work / "hdr_only.bin"
        hdr_only.write_bytes(struct.pack("<4sIII", b"WMDR", 16, 0x01071602, 0x04030000))
        expect_rc(run_cli(bin_path, ["validate", "--in", str(hdr_only)], ld_lib_path=ldp), 2, "hdr_only_wmdr")
        unaligned_vbst = work / "unaligned_vbst.bin"
        unaligned_vbst.write_bytes(
            struct.pack("<4sIII", b"WMDR", 16, 0x01071602, 0x04030000)
            + struct.pack("<HHIIII", 0x37FE, 0xF000, 0x5F210, 0x07160200, 48000, 8)
            + b"\x00\x00\x00\x00\x00\xff\x00\x00"
        )
        expect_rc(run_cli(bin_path, ["validate", "--in", str(unaligned_vbst)], ld_lib_path=ldp), 2, "unaligned_vbst")
        ext_en_vbst = work / "ext_en_vbst.bin"
        ext_en_vbst.write_bytes(
            struct.pack("<4sIII", b"WMDR", 16, 0x01071602, 0x04030000)
            + struct.pack("<HHIIII", 0x3800, 0xF000, 0x5F210, 0x07160200, 48000, 4)
            + b"\x00\x00\x01\x2d"
        )
        expect_rc(run_cli(bin_path, ["validate", "--in", str(ext_en_vbst)], ld_lib_path=ldp), 2, "ext_en_vbst")
        empty_f = work / "empty.bin"
        empty_f.write_bytes(b"")
        expect_rc(run_cli(bin_path, ["validate", "--in", str(empty_f)], ld_lib_path=ldp), 2, "empty_bin")
        # Empty 0-byte config file also rejected with rc=2 (malformed config)
        expect_rc(run_cli(bin_path, ["gen-cs35l43", "--config", str(empty_f), "--out", str(work / "e35.bin")],
                          ld_lib_path=ldp), 2, "empty_cfg_cs35l43")
        expect_rc(run_cli(bin_path, ["gen-cs40l26", "--config", str(empty_f), "--out", str(work / "e40.bin")],
                          ld_lib_path=ldp), 2, "empty_cfg_cs40l26")
        # VBST_CTL_2 (0x3804) clearing BST_CTL_LIM_EN or setting BST_CTL_EXT_EN rejected
        ctl2_ext = work / "ctl2_ext.bin"
        ctl2_ext.write_bytes(
            struct.pack("<4sIII", b"WMDR", 16, 0x01071602, 0x04030000)
            + struct.pack("<HHIIII", 0x3804, 0xF000, 0x5F210, 0x07160200, 48000, 4)
            + struct.pack(">I", 0x00000100)
        )
        expect_rc(run_cli(bin_path, ["validate", "--in", str(ctl2_ext)], ld_lib_path=ldp), 2, "vbst_ctl2_ext_en")
        # WMFW zeroed CRC rejected under --require-open-meta
        w_zero = bytearray((work / "fw_halo_v3_1.wmfw").read_bytes())
        struct.pack_into("<I", w_zero, 36, 0)
        wz_p = work / "wmfw_zero_crc.wmfw"
        wz_p.write_bytes(w_zero)
        expect_rc(run_cli(bin_path, ["validate", "--in", str(wz_p), "--require-open-meta"],
                          ld_lib_path=ldp), 2, "wmfw_zero_crc_req")
        # WMFW mixed CS40L26 + CS35L43 alg IDs cannot hijack VBST ceiling to 0x5A
        alg40 = struct.pack("<I", 0x100BD) + b"\x01A\x00\x00\x00\x00\x00\x00" + struct.pack("<I", 0)
        alg35 = struct.pack("<I", 0x5F210) + b"\x01B\x00\x00\x00\x00\x00\x00" + struct.pack("<I", 0)
        wmix = work / "wmfw_mix.wmfw"
        wmix.write_bytes(
            struct.pack("<4sIHBB", b"WMFW", 40, 0x0300, 4, 3) + b"\x00" * 28
            + struct.pack("<II", 0xF2000000, len(alg40)) + alg40
            + struct.pack("<II", 0xF2000000, len(alg35)) + alg35
            + struct.pack("<II", 0xF0003800, 4) + struct.pack(">I", 0x5A)
        )
        expect_rc(run_cli(bin_path, ["validate", "--in", str(wmix)], ld_lib_path=ldp), 2, "wmfw_mix_hijack")
        # Invalid JSON literals rejected (bool as int, leading zero, leading +, bare hex)
        bad_json = work / "bad_lit.json"
        bad_json.write_text('{"emit_vbst_reg": 1, "vbst_pct": 050, "master_gain_mdb": +0}', encoding="utf-8")
        expect_rc(run_cli(bin_path, ["gen-cs35l43", "--config", str(bad_json), "--out", str(work / "bj.bin")],
                          ld_lib_path=ldp), 2, "bad_json_literals")
        # X35T forged coefficients inside FLAT band rejected
        forged = bytearray(flat1.read_bytes())
        fxi = forged.find(b"X35T")
        struct.pack_into("<IIII", forged, fxi + 64, 0, 0, 0, 0)
        fplen = 64 + 2 * 40
        struct.pack_into("<I", forged, fxi + 60,
                         zlib.crc32(bytes(forged[fxi:fxi + 60]) + bytes(forged[fxi + 64:fxi + fplen])) & 0xFFFFFFFF)
        resign_open_meta_crc(forged)
        fp_path = work / "forged_x35t.bin"
        fp_path.write_bytes(forged)
        expect_rc(run_cli(bin_path, ["validate", "--in", str(fp_path), "--require-open-meta"],
                          ld_lib_path=ldp), 2, "x35t_forged_coeffs")
        # X35T emit_vbst_reg=1 with stripped ABSOLUTE 0x3800 rejected
        raw_f = flat1.read_bytes()
        kept = bytearray(raw_f[:16])
        pos = 16
        while pos < len(raw_f):
            _, bt0, _, _, _, bl0 = struct.unpack_from("<HHIIII", raw_f, pos)
            end0 = pos + 20 + ((bl0 + 3) & ~3)
            if bt0 != 0xF000:
                kept += raw_f[pos:end0]
            pos = end0
        resign_open_meta_crc(kept)
        sp_path = work / "stripped_vbst.bin"
        sp_path.write_bytes(kept)
        expect_rc(run_cli(bin_path, ["validate", "--in", str(sp_path), "--require-open-meta"],
                          ld_lib_path=ldp), 2, "x35t_stripped_vbst")
        # X40W forged sample_count (1000 ms claimed as 1 ms) and active double-click gap rejected
        sr_x = 4000
        scnt_x = 4000
        pcm_x = [0] + [10000 if (i & 1) else -10000 for i in range(1, scnt_x - 1)] + [0]
        rms_x = int(((sum(v * v for v in pcm_x) / scnt_x) ** 0.5 / 32767.0) * 10000.0 + 0.5)
        xhdr = bytearray(struct.pack(
            "<4sHHIBBHIIIHHIIII",
            b"X40W", 1, 8, sr_x, 64, 0x5A, 7040, 64, 130000, 8600, 1, 0, scnt_x, 1, 0, 0,
        ))
        xdesc = struct.pack(
            "<HHBBHHHIIIIIiI", 0, 1, 64, 64, 1, 0, 0, 130000, 0, scnt_x, 10000, rms_x, 0, 0
        )
        xpay = xhdr + xdesc + struct.pack(f"<{scnt_x}h", *pcm_x)
        struct.pack_into("<I", xpay, 44, zlib.crc32(bytes(xpay[:44]) + bytes(xpay[48:])) & 0xFFFFFFFF)
        xmeta = b"XRING_CSDSP_V1;target=cs40l26;vbst_pct=64;vbst_mv=7040;vbst_reg=0x5a;crc32=0x00000000"
        xmeta_p = xmeta + b"\x00" * ((4 - (len(xmeta) & 3)) & 3)
        xw = bytearray(
            struct.pack("<4sIII", b"WMDR", 16, 0x0107024E, 0x04030000)
            + struct.pack("<HHIIII", 0, 5, 0x100BD, 0x07024E00, sr_x, len(xpay)) + xpay
            + struct.pack("<HHIIII", 0, 0xFF00, 0, 0, 0, len(xmeta_p)) + xmeta_p
        )
        resign_open_meta_crc(xw)
        xp_path = work / "x40w_long_scnt.bin"
        xp_path.write_bytes(xw)
        expect_rc(run_cli(bin_path, ["validate", "--in", str(xp_path), "--require-open-meta"],
                          ld_lib_path=ldp), 2, "x40w_forged_scnt")
        # X40W non-zero samples injected inside double-click silent gap rejected
        v_atk = bytearray(vib1.read_bytes())
        vxi = v_atk.find(b"X40W")
        v_tot = struct.unpack_from("<I", v_atk, vxi + 32)[0]
        v_plen = 48 + 4 * 40 + (((v_tot * 2) + 3) & ~3)
        w1_off = struct.unpack_from("<I", v_atk, vxi + 48 + 40 + 16)[0]
        gap_s = vxi + 48 + 4 * 40 + (w1_off + 120) * 2
        struct.pack_into("<hh", v_atk, gap_s, 100, -100)
        struct.pack_into(
            "<I", v_atk, vxi + 44,
            zlib.crc32(bytes(v_atk[vxi:vxi + 44]) + bytes(v_atk[vxi + 48:vxi + v_plen])) & 0xFFFFFFFF,
        )
        resign_open_meta_crc(v_atk)
        vg_path = work / "x40w_active_gap.bin"
        vg_path.write_bytes(v_atk)
        expect_rc(run_cli(bin_path, ["validate", "--in", str(vg_path), "--require-open-meta"],
                          ld_lib_path=ldp), 2, "x40w_active_gap")
        passed += 15

        # 9. Security I/O checks: FIFO non-blocking + leaf/parent symlink rejection
        sec_real = work / "sec_real"
        sec_real.mkdir()
        fifo_p = sec_real / "hang.fifo"
        os.mkfifo(fifo_p, 0o644)
        expect_rc(run_cli(bin_path, ["inspect", "--in", str(fifo_p)], ld_lib_path=ldp, timeout=2.0),
                  1, "fifo_inspect")
        expect_rc(run_cli(bin_path, ["gen-cs35l43", "--config", str(fifo_p), "--out", str(sec_real / "o.bin")],
                          ld_lib_path=ldp, timeout=2.0), 1, "fifo_config")

        leaf_sym = sec_real / "leaf.bin"
        os.symlink(flat1, leaf_sym)
        p_ls = run_cli(bin_path, ["validate", "--in", str(leaf_sym)], ld_lib_path=ldp)
        expect_rc(p_ls, 1, "leaf_symlink_read")
        check("symlink" in p_ls.stderr.lower(), f"missing symlink diag: {p_ls.stderr!r}")

        parent_sym = work / "sec_sym"
        os.symlink(sec_real, parent_sym)
        victim = sec_real / "victim.bin"
        victim.write_bytes(b"PROTECTED")
        p_pw = run_cli(bin_path, ["gen-cs35l43", "--config", str(presets / "cs35l43_safe_flat.conf"),
                                  "--out", str(parent_sym / "victim.bin")], ld_lib_path=ldp)
        expect_rc(p_pw, 1, "parent_symlink_write")
        check("symlink" in p_pw.stderr.lower(), f"missing symlink diag: {p_pw.stderr!r}")
        check(victim.read_bytes() == b"PROTECTED", "parent symlink write escaped!")
        p_pr = run_cli(bin_path, ["validate", "--in", str(parent_sym / "victim.bin")], ld_lib_path=ldp)
        expect_rc(p_pr, 1, "parent_symlink_read")
        passed += 5

        # 9b. Output path overwrite protection (ALL-P0-23):
        #     default refuses existing regular file, --force overwrites ordinary output,
        #     but input files (exact/alias/hardlink) and .wmfw/WMFW/ELF bases are ALWAYS refused!
        prot_dir = work / "out_prot"
        prot_dir.mkdir()
        prot_cfg = prot_dir / "cfg_copy.conf"
        orig_cfg_bytes = (presets / "cs35l43_safe_flat.conf").read_bytes()
        prot_cfg.write_bytes(orig_cfg_bytes)
        prot_cfg_hl = prot_dir / "cfg_hardlink.conf"
        os.link(prot_cfg, prot_cfg_hl)
        prot_out = prot_dir / "ordinary.bin"
        prot_out.write_bytes(b"EXISTING_ORDINARY_DATA")

        # Existing ordinary file refused without --force, allowed with --force
        p_ow_def = run_cli(
            bin_path, ["gen-cs35l43", "--config", str(prot_cfg), "--out", str(prot_out)], ld_lib_path=ldp
        )
        expect_rc(p_ow_def, 1, "refuse_overwrite_ordinary_without_force")
        check(prot_out.read_bytes() == b"EXISTING_ORDINARY_DATA", "ordinary file altered without --force")

        p_ow_frc = run_cli(
            bin_path, ["gen-cs35l43", "--config", str(prot_cfg), "--out", str(prot_out), "--force"], ld_lib_path=ldp
        )
        expect_rc(p_ow_frc, 0, "allow_overwrite_ordinary_with_force")
        check(prot_out.read_bytes() == flat1.read_bytes(), "--force output bytes mismatch")

        # Duplicate --force -> rc=2
        expect_rc(
            run_cli(
                bin_path,
                ["gen-cs35l43", "--config", str(prot_cfg), "--out", str(prot_out), "--force", "--force"],
                ld_lib_path=ldp,
            ),
            2, "dup_force_rc2",
        )

        # Output colliding with --config (exact, ./ alias, hardlink) refused even with --force
        for lbl, bad_out in (
            ("out_eq_cfg_exact", str(prot_cfg)),
            ("out_eq_cfg_alias", f"{prot_dir}/./cfg_copy.conf"),
            ("out_eq_cfg_hardlink", str(prot_cfg_hl)),
        ):
            expect_rc(
                run_cli(
                    bin_path, ["gen-cs35l43", "--config", str(prot_cfg), "--out", bad_out, "--force"], ld_lib_path=ldp
                ),
                1, lbl,
            )
            check(prot_cfg.read_bytes() == orig_cfg_bytes, f"input config altered by {lbl}")

        # .wmfw base file (existing or new for gen-cs35l43, existing for gen-wmfw) refused even with --force
        stock_wmfw = prot_dir / "cs35l43-dsp1-spk-prot.wmfw"
        stock_wmfw.write_bytes(b"WMFW" + b"\x00" * 28)
        renamed_wmfw = prot_dir / "renamed_stock.bin"
        renamed_wmfw.write_bytes(b"WMFW" + b"\x00" * 28)
        for lbl, argv_bad in (
            ("gen35_to_existing_wmfw", ["gen-cs35l43", "--config", str(prot_cfg), "--out", str(stock_wmfw), "--force"]),
            ("gen35_to_new_wmfw", ["gen-cs35l43", "--config", str(prot_cfg), "--out", str(prot_dir / "new.wmfw"), "--force"]),
            ("gen35_to_renamed_wmfw", ["gen-cs35l43", "--config", str(prot_cfg), "--out", str(renamed_wmfw), "--force"]),
            (
                "gen_wmfw_overwrite_existing_default",
                ["gen-wmfw", "--core", "halo", "--ver", "3", "--name", "x", "--out", str(stock_wmfw)],
            ),
            (
                "gen_wmfw_overwrite_existing_force",
                ["gen-wmfw", "--core", "halo", "--ver", "3", "--name", "x", "--out", str(stock_wmfw), "--force"],
            ),
        ):
            expect_rc(run_cli(bin_path, argv_bad, ld_lib_path=ldp), 1, lbl)
        check(stock_wmfw.read_bytes() == b"WMFW" + b"\x00" * 28, "existing .wmfw base was overwritten!")
        check(renamed_wmfw.read_bytes() == b"WMFW" + b"\x00" * 28, "renamed WMFW magic file was overwritten!")
        check(not (prot_dir / "new.wmfw").exists(), "gen-cs35l43 unexpectedly created .wmfw")

        # gen-wmfw still creates an independent brand-new .wmfw cleanly
        fresh_wmfw = prot_dir / "brand_new_scaffold.wmfw"
        expect_rc(
            run_cli(
                bin_path,
                ["gen-wmfw", "--core", "halo", "--ver", "3", "--name", "fresh_ok", "--out", str(fresh_wmfw)],
                ld_lib_path=ldp,
            ),
            0, "gen_wmfw_brand_new_allowed",
        )
        check(fresh_wmfw.is_file() and fresh_wmfw.read_bytes()[:4] == b"WMFW", "fresh .wmfw invalid")
        passed += 12

        # 9c. P1-07 empty config / empty [wave] rejection + existing output preservation + explicit --default-safe
        p107_dir = work / "p107_empty_cfg"
        p107_dir.mkdir()
        keep_35 = p107_dir / "keep_35.bin"
        keep_40 = p107_dir / "keep_40.bin"
        keep_35.write_bytes(b"KEEP_EXISTING_CS35")
        keep_40.write_bytes(b"KEEP_EXISTING_CS40")
        keep_35_ino = os.stat(keep_35).st_ino
        keep_40_ino = os.stat(keep_40).st_ino

        for tag, subcmd, body, keep_p, keep_bytes, keep_ino in (
            ("cs35_empty_json", "gen-cs35l43", "{}", keep_35, b"KEEP_EXISTING_CS35", keep_35_ino),
            ("cs35_comments_only", "gen-cs35l43", "# only comments\n  \n", keep_35, b"KEEP_EXISTING_CS35", keep_35_ino),
            ("cs35_empty_band", "gen-cs35l43", "profile_name = x\n[band]\n", keep_35, b"KEEP_EXISTING_CS35", keep_35_ino),
            ("cs35_empty_bands_json", "gen-cs35l43", '{"bands": []}', keep_35, b"KEEP_EXISTING_CS35", keep_35_ino),
            ("cs40_empty_json", "gen-cs40l26", "{}", keep_40, b"KEEP_EXISTING_CS40", keep_40_ino),
            ("cs40_empty_wave", "gen-cs40l26", "[wave]\n", keep_40, b"KEEP_EXISTING_CS40", keep_40_ino),
            ("cs40_empty_wave_json", "gen-cs40l26", '{"waves": [{}]}', keep_40, b"KEEP_EXISTING_CS40", keep_40_ino),
            ("cs40_partial_wave", "gen-cs40l26", "[wave]\nid = 0\nkind = click\n", keep_40, b"KEEP_EXISTING_CS40", keep_40_ino),
        ):
            cfg_p = p107_dir / f"{tag}.conf"
            new_p = p107_dir / f"{tag}_new.bin"
            cfg_p.write_text(body, encoding="utf-8")
            expect_rc(run_cli(bin_path, [subcmd, "--config", str(cfg_p), "--out", str(new_p)],
                              ld_lib_path=ldp), 2, f"p107_new_{tag}")
            check(not new_p.exists(), f"P1-07 {tag} created new output on invalid empty config")
            expect_rc(run_cli(bin_path, [subcmd, "--config", str(cfg_p), "--out", str(keep_p), "--force"],
                              ld_lib_path=ldp), 2, f"p107_keep_{tag}")
            check(keep_p.read_bytes() == keep_bytes and os.stat(keep_p).st_ino == keep_ino,
                  f"P1-07 {tag} altered or replaced existing output file")
            passed += 2

        # Explicit --default-safe works for gen-cs35l43 and conflicts with --config
        def_out = p107_dir / "default_safe_35.bin"
        p_def = run_cli(bin_path, ["gen-cs35l43", "--default-safe", "--out", str(def_out), "--json"],
                        ld_lib_path=ldp)
        expect_rc(p_def, 0, "p107_explicit_default_safe")
        check(json.loads(p_def.stdout)["name"] == "cs35l43_safe_default" and def_out.is_file(),
              "explicit --default-safe output invalid")
        expect_rc(
            run_cli(bin_path, ["gen-cs35l43", "--default-safe", "--config",
                               str(presets / "cs35l43_safe_flat.conf"),
                               "--out", str(p107_dir / "conflict.bin")], ld_lib_path=ldp),
            2, "p107_default_safe_config_conflict",
        )
        passed += 2

        # 9d. P1-08 outer WMDR alg_ver / sr tamper against X35T & X40W rejected even with re-signed CRC-32
        def find_wmdr_block_hdr(buf: bytes, want_type: int) -> int:
            pos = 16
            while pos + 20 <= len(buf):
                _, bt, _, _, _, bl = struct.unpack_from("<HHIIII", buf, pos)
                if bt == want_type:
                    return pos
                pos += 20 + ((bl + 3) & ~3)
            return -1

        x35_xm_off = find_wmdr_block_hdr(flat1.read_bytes(), 5)
        x40_xm_off = find_wmdr_block_hdr(vib1.read_bytes(), 5)
        check(x35_xm_off >= 16 and x40_xm_off >= 16, "failed to locate XM block headers for P1-08")
        for lbl, src_bytes, blk_off, field_off, bad_val in (
            ("p108_x35t_bad_ver", flat1.read_bytes(), x35_xm_off, 8, 0x07160300),
            ("p108_x35t_bad_ver_lo", flat1.read_bytes(), x35_xm_off, 8, 0x07160201),
            ("p108_x35t_bad_sr", flat1.read_bytes(), x35_xm_off, 12, 96000),
            ("p108_x40w_bad_ver", vib1.read_bytes(), x40_xm_off, 8, 0x07024F00),
            ("p108_x40w_bad_sr", vib1.read_bytes(), x40_xm_off, 12, 16000),
        ):
            mut = bytearray(src_bytes)
            struct.pack_into("<I", mut, blk_off + field_off, bad_val)
            resign_open_meta_crc(mut)
            mp = p107_dir / f"{lbl}.bin"
            mp.write_bytes(mut)
            expect_rc(run_cli(bin_path, ["validate", "--in", str(mp), "--require-open-meta"],
                              ld_lib_path=ldp), 2, f"validate_{lbl}")
            expect_rc(run_cli(bin_path, ["inspect", "--in", str(mp)],
                              ld_lib_path=ldp), 2, f"inspect_{lbl}")
            passed += 2

        # 9b. P1-10C: Current-round production manifest strict consumption check (if passed by pipeline)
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
                    "L1-host-6mode-pattern-init.log",
                    "L2-build-elf-hygiene.log",
                    "L3-e2e-golden-replay.log",
                    "build-gate-report.json",
                },
                label="csdsp_l3_prod_manifest",
            )
            check(
                prod_m.get("station") == "F-1",
                f"unexpected station in CSDSP PRODUCTION-MANIFEST.json: {prod_m.get('station')!r}",
            )
            for ex_name in prod_m.get("production_example_artifacts", []):
                check(ex_name in prod_m["files"], f"example firmware missing from manifest files: {ex_name}")
                p_val = run_cli(
                    bin_path,
                    ["validate", "--in", str(adir / ex_name), "--require-open-meta", "--json"],
                    ld_lib_path=ldp,
                )
                expect_rc(p_val, 0, f"current_round_validate:{ex_name}")
                vj = json.loads(p_val.stdout)
                check(vj.get("checksum_valid") is True, f"current-round example invalid checksum: {ex_name}")
                passed += 1
            passed += 1

        # 10. Optional pure read-only header compatibility inspect on local stock Cirrus files
        stock_checked = 0
        stock_stats: list[str] = []
        for sdir_s in args.stock_dir:
            sdir = Path(sdir_s)
            if not sdir.is_dir():
                continue
            for fp in sorted(sdir.iterdir()):
                if fp.suffix not in {".wmfw", ".bin"} or not fp.is_file() or fp.is_symlink():
                    continue
                if "cs35l43" not in fp.name and "cs40l26" not in fp.name:
                    continue
                p_st = run_cli(bin_path, ["inspect", "--in", str(fp), "--json"], ld_lib_path=ldp)
                expect_rc(p_st, 0, f"stock_ro_inspect:{fp.name}")
                js = json.loads(p_st.stdout)
                stock_checked += 1
                stock_stats.append(
                    f"  RO_STOCK {fp.name}: {js['container']} core={js['core']} v{js['format_ver']} "
                    f"size={js['file_size']} hdr={js['header_len']} blocks={js['block_count']} "
                    f"algs={js['alg_count']} coeffs={js['coeff_count']} "
                    f"unaligned_text={js['unaligned_text_blocks']}"
                )

        for ln in stock_stats:
            print(ln)
        print(
            f"CSDSP_L3_E2E_ALL_PASS checks={passed} stock_ro_headers={stock_checked} "
            f"flat_sha256={sha256_bytes(flat1.read_bytes())[:16]} "
            f"vib_sha256={sha256_bytes(vib1.read_bytes())[:16]}"
        )
        return 0
    finally:
        if work.exists():
            shutil.rmtree(work)


if __name__ == "__main__":
    raise SystemExit(main())
