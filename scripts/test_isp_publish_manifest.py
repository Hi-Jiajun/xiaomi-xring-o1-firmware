#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Fault-injection regression suite for ISP dual-target atomic publish and manifest paths.

Covers all B2 invariants end-to-end against isp-overlay/scripts/build_and_verify_isp_ovl.py
and scripts/publish_staging.py (with zero bare Python assert statements so -O stays strict):
  1. Second target (external research dir) switch failure -> first target (production dir)
     automatically rolls back via the same RENAME_EXCHANGE, preserving exact v1 content & inodes.
  2. Post-exchange cleanup failure -> never aborts second target or triggers false publish failure;
     both published directories remain consistent v2 and warnings are emitted.
  3. Unsupported RENAME_EXCHANGE -> default fail-closed AtomicPublishUnsupportedError rejection.
  4. External --research-out-dir (sibling and multi-level nested) -> PRODUCTION-MANIFEST.json
     stores an unambiguous relative path resolving directly to RESEARCH-MANIFEST.json.
"""
from __future__ import annotations

import argparse
import errno
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "isp-overlay/scripts"))

import build_and_verify_isp_ovl as isp_build  # noqa: E402
import publish_staging as ps  # noqa: E402


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _write_fake_isp_pair(
    st_prod: Path,
    prod_out: Path,
    st_res: Path | None,
    res_out: Path | None,
    res_rel: Path,
    tag: str,
) -> dict:
    res_ref = isp_build.resolve_research_dir_ref(prod_out, res_out, res_rel)
    manifest = {
        "passed": True,
        "tag": tag,
        "isolated_research_subdir": res_ref,
        "isolated_research_manifest": f"{res_ref}/RESEARCH-MANIFEST.json",
        "isolated_research_sha256sums": f"{res_ref}/SHA256SUMS.research",
    }
    (st_prod / "PRODUCTION-MANIFEST.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    (st_prod / "SHA256SUMS").write_text(f"deadbeef  prod_{tag}.bin\n", encoding="utf-8")

    res_stage = st_res if st_res is not None else (st_prod / res_rel)
    res_stage.mkdir(parents=True, exist_ok=True)
    res_manifest = {"passed": True, "tag": tag, "artifact": "xring_r82_research_stub.elf"}
    (res_stage / "RESEARCH-MANIFEST.json").write_text(
        json.dumps(res_manifest, indent=2) + "\n", encoding="utf-8"
    )
    (res_stage / "SHA256SUMS.research").write_text(
        f"cafebabe  r82_{tag}.elf\n", encoding="utf-8"
    )
    return manifest


def run_tests(work_base: Path) -> None:
    wb = Path(work_base).resolve()
    wstr = str(wb)
    if wstr == "/tmp" or wstr.startswith("/tmp/") or wstr == "/dev/shm" or wstr.startswith("/dev/shm/"):
        raise SystemExit("Refusing RAM-backed /tmp or /dev/shm; pass NVMe --work-dir.")
    wb.mkdir(parents=True, exist_ok=True)
    td = Path(tempfile.mkdtemp(prefix="isp_pub_reg_", dir=str(wb)))
    try:
        # Case A: External research path resolution across sibling and multi-level layouts
        layouts = [
            ("default_nested", td / "l_def/prod_out", None, Path("research-only/r82_stub"), "research-only/r82_stub"),
            ("custom_nested", td / "l_cn/prod_out", None, Path("isolated/r82"), "isolated/r82"),
            ("external_sibling", td / "l_sib/prod_out", td / "l_sib/ext_r82", Path("research-only/r82_stub"), "../ext_r82"),
            (
                "external_multilevel",
                td / "l_ml/release/f3_prod",
                td / "l_ml/research_tree/nested/r82_stub_out",
                Path("research-only/r82_stub"),
                "../../research_tree/nested/r82_stub_out",
            ),
        ]
        for label, prod_out, res_out, res_rel, expected_ref in layouts:
            got_ref = isp_build.resolve_research_dir_ref(prod_out, res_out, res_rel)
            check(got_ref == expected_ref, f"[{label}] expected relpath {expected_ref!r}, got {got_ref!r}")
            st_p = ps.create_staging_dir(prod_out)
            st_r = ps.create_staging_dir(res_out) if res_out is not None else None
            try:
                _write_fake_isp_pair(st_p, prod_out, st_r, res_out, res_rel, f"v1_{label}")
                isp_build.publish_isp_outputs(st_p, prod_out, st_r, res_out)
                st_p = None
                st_r = None
            finally:
                ps.cleanup_staging_dir(st_r)
                ps.cleanup_staging_dir(st_p)

            pm = json.loads((prod_out / "PRODUCTION-MANIFEST.json").read_text(encoding="utf-8"))
            resolved_rm = (prod_out / pm["isolated_research_manifest"]).resolve()
            resolved_rs = (prod_out / pm["isolated_research_sha256sums"]).resolve()
            expected_base = res_out.resolve() if res_out is not None else (prod_out / res_rel).resolve()
            check(resolved_rm == (expected_base / "RESEARCH-MANIFEST.json"),
                  f"[{label}] manifest ref resolved to wrong path: {resolved_rm}")
            check(resolved_rm.is_file() and resolved_rs.is_file(),
                  f"[{label}] resolved research files missing: {resolved_rm}, {resolved_rs}")
            rm = json.loads(resolved_rm.read_text(encoding="utf-8"))
            check(rm["tag"] == f"v1_{label}", f"[{label}] resolved wrong RESEARCH-MANIFEST content: {rm}")

        # Case B: Fault injection via publish_isp_outputs -- 2nd target switch fails -> 1st rolls back
        prod_out = td / "l_ml/release/f3_prod"
        res_out = td / "l_ml/research_tree/nested/r82_stub_out"
        prod_v1_ino = (prod_out / "PRODUCTION-MANIFEST.json").stat().st_ino
        res_v1_ino = (res_out / "RESEARCH-MANIFEST.json").stat().st_ino

        st_p = ps.create_staging_dir(prod_out)
        st_r = ps.create_staging_dir(res_out)
        _write_fake_isp_pair(st_p, prod_out, st_r, res_out, Path("research-only/r82_stub"), "v2_abort")
        calls: list[Path] = []

        def fault_on_research(src: Path, dst: Path) -> int:
            calls.append(dst)
            if dst == res_out.resolve():
                return errno.EIO
            return ps._rename_exchange_linux(src, dst)

        caught_eio = False
        try:
            isp_build.publish_isp_outputs(st_p, prod_out, st_r, res_out, rename_exchange_fn=fault_on_research)
        except OSError as exc:
            caught_eio = exc.errno == errno.EIO
        finally:
            ps.cleanup_staging_dir(st_r)
            ps.cleanup_staging_dir(st_p)

        check(caught_eio, "expected EIO when research_out_dir switch fails")
        check(calls == [prod_out.resolve(), res_out.resolve(), prod_out.resolve()],
              f"expected forward-prod, fail-research, rollback-prod; got {calls}")
        pm_after = json.loads((prod_out / "PRODUCTION-MANIFEST.json").read_text(encoding="utf-8"))
        rm_after = json.loads((res_out / "RESEARCH-MANIFEST.json").read_text(encoding="utf-8"))
        check(pm_after["tag"] == "v1_external_multilevel" and rm_after["tag"] == "v1_external_multilevel",
              f"split publish detected after rollback: prod={pm_after}, res={rm_after}")
        check((prod_out / "PRODUCTION-MANIFEST.json").stat().st_ino == prod_v1_ino,
              "prod_out inode changed after rollback")
        check((res_out / "RESEARCH-MANIFEST.json").stat().st_ino == res_v1_ino,
              "res_out inode changed after rollback")

        # Case C: Fault injection -- RENAME_EXCHANGE unsupported fails closed with zero split state
        st_p = ps.create_staging_dir(prod_out)
        st_r = ps.create_staging_dir(res_out)
        _write_fake_isp_pair(st_p, prod_out, st_r, res_out, Path("research-only/r82_stub"), "v2_enosys")
        caught_unsup = False
        try:
            isp_build.publish_isp_outputs(
                st_p, prod_out, st_r, res_out,
                rename_exchange_fn=lambda _s, _d: errno.EOPNOTSUPP,
            )
        except ps.AtomicPublishUnsupportedError as exc:
            caught_unsup = exc.errno == errno.EOPNOTSUPP
        finally:
            ps.cleanup_staging_dir(st_r)
            ps.cleanup_staging_dir(st_p)
        check(caught_unsup, "expected AtomicPublishUnsupportedError on EOPNOTSUPP")
        check((prod_out / "PRODUCTION-MANIFEST.json").stat().st_ino == prod_v1_ino,
              "prod_out mutated when RENAME_EXCHANGE unsupported")
        check((res_out / "RESEARCH-MANIFEST.json").stat().st_ino == res_v1_ino,
              "res_out mutated when RENAME_EXCHANGE unsupported")

        # Case D: Fault injection -- post-exchange cleanup failure does not corrupt consistency
        st_p = ps.create_staging_dir(prod_out)
        st_r = ps.create_staging_dir(res_out)
        _write_fake_isp_pair(st_p, prod_out, st_r, res_out, Path("research-only/r82_stub"), "v2_clean_ok")
        leftovers: list[Path] = []
        wbuf = io.StringIO()

        def fail_cleanup(p: Path) -> None:
            leftovers.append(p)
            raise PermissionError("injected cleanup failure")

        warns = isp_build.publish_isp_outputs(
            st_p, prod_out, st_r, res_out,
            rmtree_fn=fail_cleanup,
            warning_stream=wbuf,
        )
        check(len(warns) == 2 and len(leftovers) == 2, f"expected 2 cleanup warnings, got {warns}")
        pm_v2 = json.loads((prod_out / "PRODUCTION-MANIFEST.json").read_text(encoding="utf-8"))
        rm_v2 = json.loads((prod_out / pm_v2["isolated_research_manifest"]).resolve().read_text(encoding="utf-8"))
        check(pm_v2["tag"] == "v2_clean_ok" and rm_v2["tag"] == "v2_clean_ok",
              f"inconsistent v2 publish after cleanup fault: prod={pm_v2}, res={rm_v2}")
        for lp in leftovers:
            if lp.exists():
                shutil.rmtree(lp)
    finally:
        if td.exists():
            shutil.rmtree(td)


def main() -> int:
    ap = argparse.ArgumentParser(description="Run B2 ISP dual-target publish and manifest regression tests.")
    ap.add_argument("--work-dir", required=True, help="NVMe scratch directory.")
    args = ap.parse_args()
    run_tests(Path(args.work_dir))
    print("ISP_PUBLISH_MANIFEST_REGRESSION_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
