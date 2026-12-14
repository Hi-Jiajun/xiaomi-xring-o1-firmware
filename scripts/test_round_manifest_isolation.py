#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""P1-10C regression tests for strict current-round manifest consumption and anti-reuse isolation.

Zero bare Python assert statements so verification stays identical under -B and -O -B.
Covers:
  1. Generic directory-closure & SHA256SUMS strict parser (stale/extra, missing, tampered,
     symlink, traversal, duplicate, cross-round manifest SHA-256 mismatch).
  2. VDSP PLUGIN-MANIFEST.json strict Xtensa target completeness and cross-round reuse blocking:
     - Missing PLUGIN-MANIFEST.json rejected;
     - Stale previous-round *-xtensa.elf in dir when xtensa_built=False rejected;
     - Missing *-xtensa.elf when xtensa_built=True rejected;
     - Extra unmanifested stale .xvdp file rejected;
     - Cross-round expected_sha256 mismatch rejected;
     - Valid current-round 9-plugin (no-xtensa) and 12-plugin (with-xtensa) manifests accepted.
  3. Staging isolation against pre-existing poisoned --out-dir: staging verification rejects
     cross-directory manifests and atomic publish cleanly replaces poisoned out-dir with zero residue.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "vdsp-xrp/tests"))

import publish_staging as ps  # noqa: E402
import test_vdsp_xrp_l3_e2e as vdsp_l3  # noqa: E402


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def expect_fail(fn, label: str) -> None:
    failed = False
    try:
        fn()
    except (AssertionError, ValueError, RuntimeError, FileNotFoundError, json.JSONDecodeError):
        failed = True
    check(failed, f"[{label}] expected strict manifest failure but succeeded")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _build_fake_plugin_dir(dst: Path, *, include_xtensa: bool, salt: str) -> tuple[Path, str]:
    dst.mkdir(parents=True, exist_ok=True)
    plugins = ["open_lut3d_tile8x8", "open_denoise_3x3", "open_pil_smoke"]
    targets = ["ohos-aarch64", "linux-aarch64", "linux-x86_64"]
    if include_xtensa:
        targets.append("xtensa")
    files: dict[str, str] = {}
    for pname in plugins:
        for tgt in targets:
            bin_name = f"{pname}-xtensa.elf" if tgt == "xtensa" else f"{pname}-{tgt}.so"
            pkg_name = f"{pname}-{tgt}.xvdp"
            for fn in (bin_name, pkg_name):
                payload = f"{salt}:{fn}\n".encode("utf-8")
                (dst / fn).write_bytes(payload)
                files[fn] = sha256_bytes(payload)

    sums_lines = [f"{files[k]}  {k}" for k in sorted(files)]
    (dst / "SHA256SUMS.plugins").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    manifest = {
        "schema_version": 1,
        "passed": True,
        "xtensa_toolchain": "~/.local/opt/xtensa-xring-vdsp/bin/xtensa-xring-vdsp-gcc"
        if include_xtensa
        else "XTENSA_TC=NOT_INSTALLED",
        "xtensa_built": include_xtensa,
        "cross_targets_built": targets,
        "expected_plugins": plugins,
        "plugins_verified": len(plugins) * len(targets),
        "sha256sums_file": "SHA256SUMS.plugins",
        "files": files,
    }
    mpath = dst / "PLUGIN-MANIFEST.json"
    mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return mpath, ps.sha256_file_bytes(mpath)


def run_tests(work_base: Path) -> None:
    wb = Path(work_base).resolve()
    wstr = str(wb)
    if wstr == "/tmp" or wstr.startswith("/tmp/") or wstr == "/dev/shm" or wstr.startswith("/dev/shm/"):
        raise SystemExit("Refusing RAM-backed /tmp or /dev/shm; pass NVMe --work-dir.")
    wb.mkdir(parents=True, exist_ok=True)
    td = Path(tempfile.mkdtemp(prefix="p110c_manifest_", dir=str(wb)))
    try:
        # 1. Valid 12-plugin (with Xtensa) and 9-plugin (no Xtensa) manifests pass strictly
        d_xt = td / "round_with_xtensa"
        m_xt, sha_xt = _build_fake_plugin_dir(d_xt, include_xtensa=True, salt="r1")
        got_xt = vdsp_l3.load_and_verify_plugin_manifest(d_xt, m_xt, sha_xt)
        check(got_xt["xtensa_built"] is True and len(got_xt["files"]) == 24, "12-plugin Xtensa manifest valid")

        d_noxt = td / "round_without_xtensa"
        m_noxt, sha_noxt = _build_fake_plugin_dir(d_noxt, include_xtensa=False, salt="r2")
        got_noxt = vdsp_l3.load_and_verify_plugin_manifest(d_noxt, m_noxt, sha_noxt)
        check(got_noxt["xtensa_built"] is False and len(got_noxt["files"]) == 18, "9-plugin host manifest valid")

        # 2. Cross-round manifest SHA-256 mismatch rejected immediately
        expect_fail(
            lambda: vdsp_l3.load_and_verify_plugin_manifest(d_xt, m_xt, sha_noxt),
            "cross_round_manifest_sha256_mismatch",
        )

        # 3. Cross-directory manifest rejected (manifest from d_noxt paired with d_xt)
        expect_fail(
            lambda: vdsp_l3.load_and_verify_plugin_manifest(d_xt, m_noxt, sha_noxt),
            "cross_directory_manifest_rejected",
        )

        # 4. Missing PLUGIN-MANIFEST.json rejected
        d_nom = td / "no_manifest"
        shutil.copytree(d_xt, d_nom)
        (d_nom / "PLUGIN-MANIFEST.json").unlink()
        expect_fail(
            lambda: vdsp_l3.load_and_verify_plugin_manifest(d_nom, None, None),
            "missing_plugin_manifest",
        )

        # 5. Stale previous-round Xtensa ELF dropped into a non-Xtensa round dir rejected!
        d_stale_xt = td / "stale_xtensa_leak"
        shutil.copytree(d_noxt, d_stale_xt)
        (d_stale_xt / "open_pil_smoke-xtensa.elf").write_bytes(b"STALE_OLD_XTENSA_ELF")
        expect_fail(
            lambda: vdsp_l3.load_and_verify_plugin_manifest(
                d_stale_xt, d_stale_xt / "PLUGIN-MANIFEST.json", sha_noxt
            ),
            "stale_xtensa_elf_in_non_xtensa_round",
        )

        # 6. Extra unmanifested stale .xvdp file rejected!
        d_stale_xvdp = td / "stale_xvdp_leak"
        shutil.copytree(d_xt, d_stale_xvdp)
        (d_stale_xvdp / "old_round_plugin.xvdp").write_bytes(b"STALE_XVDP")
        expect_fail(
            lambda: vdsp_l3.load_and_verify_plugin_manifest(
                d_stale_xvdp, d_stale_xvdp / "PLUGIN-MANIFEST.json", sha_xt
            ),
            "stale_extra_xvdp_rejected",
        )

        # 7. Missing Xtensa ELF when xtensa_built=True rejected (even if dropped from manifest)!
        d_miss_xt = td / "missing_xtensa_elf"
        shutil.copytree(d_xt, d_miss_xt)
        (d_miss_xt / "open_pil_smoke-xtensa.elf").unlink()
        expect_fail(
            lambda: vdsp_l3.load_and_verify_plugin_manifest(
                d_miss_xt, d_miss_xt / "PLUGIN-MANIFEST.json", sha_xt
            ),
            "missing_xtensa_elf_on_disk",
        )
        # Also remove from manifest & SHA256SUMS to prove completeness check catches omitted Xtensa target
        m_obj = json.loads((d_miss_xt / "PLUGIN-MANIFEST.json").read_text(encoding="utf-8"))
        m_obj["files"].pop("open_pil_smoke-xtensa.elf")
        (d_miss_xt / "PLUGIN-MANIFEST.json").write_text(json.dumps(m_obj, indent=2) + "\n", encoding="utf-8")
        (d_miss_xt / "SHA256SUMS.plugins").write_text(
            "\n".join(f"{m_obj['files'][k]}  {k}" for k in sorted(m_obj["files"])) + "\n",
            encoding="utf-8",
        )
        expect_fail(
            lambda: vdsp_l3.load_and_verify_plugin_manifest(
                d_miss_xt, d_miss_xt / "PLUGIN-MANIFEST.json", None
            ),
            "incomplete_xtensa_manifest_rejected",
        )

        # 8. Single-byte tampered file in current round rejected
        d_tamper = td / "tampered_file"
        shutil.copytree(d_xt, d_tamper)
        target_f = d_tamper / "open_denoise_3x3-xtensa.elf"
        raw = bytearray(target_f.read_bytes())
        raw[0] ^= 0x01
        target_f.write_bytes(bytes(raw))
        expect_fail(
            lambda: vdsp_l3.load_and_verify_plugin_manifest(
                d_tamper, d_tamper / "PLUGIN-MANIFEST.json", sha_xt
            ),
            "tampered_current_round_file_rejected",
        )

        # 9. Symlink inside artifact dir rejected
        d_sym = td / "symlink_poison"
        shutil.copytree(d_xt, d_sym)
        os.symlink(m_xt, d_sym / "evil_link.bin")
        expect_fail(
            lambda: vdsp_l3.load_and_verify_plugin_manifest(
                d_sym, d_sym / "PLUGIN-MANIFEST.json", sha_xt
            ),
            "symlink_in_artifact_dir_rejected",
        )

        # 10. Unsafe path traversal / duplicate entries in SHA256SUMS rejected
        bad_sums = td / "SHA256SUMS.bad"
        h0 = sha256_bytes(b"x")
        bad_sums.write_text(f"{h0}  ../escape.bin\n", encoding="utf-8")
        expect_fail(lambda: ps.parse_sha256sums_strict(bad_sums), "sha256sums_traversal_rejected")
        bad_sums.write_text(f"{h0}  a.bin\n{h0}  a.bin\n", encoding="utf-8")
        expect_fail(lambda: ps.parse_sha256sums_strict(bad_sums), "sha256sums_duplicate_rejected")

        # 11. Poisoned pre-existing --out-dir is never read during staging and is completely replaced on publish
        pub_out = td / "published_plugins"
        pub_out.mkdir()
        (pub_out / "STALE_POISON_PREV_ROUND.elf").write_bytes(b"OLD_POISON")
        (pub_out / "open_pil_smoke-xtensa.elf").write_bytes(b"OLD_STALE_SMOKE")
        st = ps.create_staging_dir(pub_out)
        try:
            st_m, st_sha = _build_fake_plugin_dir(st, include_xtensa=True, salt="fresh_round_3")
            vdsp_l3.load_and_verify_plugin_manifest(st, st_m, st_sha)
            ps.atomic_publish_dir(st, pub_out)
            st = None
        finally:
            ps.cleanup_staging_dir(st)
        check(not (pub_out / "STALE_POISON_PREV_ROUND.elf").exists(), "stale poison file survived atomic publish")
        vdsp_l3.load_and_verify_plugin_manifest(pub_out, pub_out / "PLUGIN-MANIFEST.json", st_sha)
    finally:
        if td.exists():
            shutil.rmtree(td)


def main() -> int:
    ap = argparse.ArgumentParser(description="Run P1-10C current-round manifest isolation tests.")
    ap.add_argument("--work-dir", required=True, help="NVMe scratch directory.")
    args = ap.parse_args()
    run_tests(Path(args.work_dir))
    print("ROUND_MANIFEST_ISOLATION_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
