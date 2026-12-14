#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Atomic directory staging and publish helper for verification pipelines.

Ensures verification runs write exclusively to a sibling temporary staging
directory on the same filesystem and publish to --out-dir only after 100% of
checks succeed. On Linux, replacing an existing output directory uses atomic
renameat2(..., RENAME_EXCHANGE) so existing valid outputs are never left
partially overwritten or missing on failure.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TextIO

sys.dont_write_bytecode = True

AT_FDCWD = -100
RENAME_EXCHANGE = 2


class AtomicPublishUnsupportedError(OSError):
    """Raised when the target filesystem lacks atomic RENAME_EXCHANGE support."""


class AtomicPublishRollbackError(RuntimeError):
    """Raised when a multi-target publish fails and rollback also encounters an error."""


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _is_ram_backed(path: Path) -> bool:
    ps = str(path)
    return ps == "/tmp" or ps.startswith("/tmp/") or ps == "/dev/shm" or ps.startswith("/dev/shm/")


def validate_publish_target(out_dir: Path) -> Path:
    raw = Path(out_dir)
    if _is_ram_backed(raw):
        raise SystemExit(f"Refusing RAM-backed /tmp or /dev/shm output path: {raw}")
    if raw.is_symlink():
        raise SystemExit(f"Refusing symlink output directory: {raw}")
    resolved = raw.resolve()
    if _is_ram_backed(resolved):
        raise SystemExit(f"Refusing RAM-backed /tmp or /dev/shm output path: {resolved}")
    if resolved == Path("/"):
        raise SystemExit("Refusing filesystem root '/' as output directory.")
    if resolved.exists() and not resolved.is_dir():
        raise SystemExit(f"Output path exists and is not a directory: {resolved}")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return resolved


def create_staging_dir(out_dir: Path, prefix: str | None = None) -> Path:
    target = validate_publish_target(out_dir)
    pfx = prefix if prefix else f".{target.name}.staging_"
    return Path(tempfile.mkdtemp(prefix=pfx, dir=str(target.parent)))


def cleanup_staging_dir(staging_dir: Path | None) -> None:
    if staging_dir is not None and staging_dir.exists():
        shutil.rmtree(staging_dir)


def _rename_exchange_linux(src: Path, dst: Path) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    fn = getattr(libc, "renameat2", None)
    if fn is None:
        return errno.ENOSYS
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    ctypes.set_errno(0)
    rc = fn(AT_FDCWD, os.fsencode(str(src)), AT_FDCWD, os.fsencode(str(dst)), RENAME_EXCHANGE)
    if rc == 0:
        return 0
    return ctypes.get_errno() or errno.EIO


def _validate_staging_pair(staging_dir: Path, out_dir: Path) -> tuple[Path, Path]:
    target = validate_publish_target(out_dir)
    staging = Path(staging_dir)
    if not staging.is_dir() or staging.is_symlink():
        raise RuntimeError(f"Staging directory invalid: {staging}")
    staging_res = staging.resolve()
    if staging_res.parent != target.parent:
        raise RuntimeError(f"Staging dir {staging} must share parent with {target}")
    if staging_res == target:
        raise RuntimeError(f"Staging dir {staging} must differ from target {target}")
    return staging_res, target


def _paths_overlap(a: Path, b: Path) -> bool:
    if a == b:
        return True
    try:
        a.relative_to(b)
        return True
    except ValueError:
        pass
    try:
        b.relative_to(a)
        return True
    except ValueError:
        return False


def atomic_publish_dirs(
    pairs: Sequence[tuple[Path, Path]],
    *,
    allow_non_atomic_fallback: bool = False,
    rename_exchange_fn: Callable[[Path, Path], int] | None = None,
    rmtree_fn: Callable[[Path], None] | None = None,
    warning_stream: TextIO | None = None,
) -> list[str]:
    """Transactionally publish one or more (staging_dir, out_dir) directory pairs.

    Phase 0 validates every staging/target pair up front before touching any target.
    Phase 1 switches all targets via atomic rename (fresh target) or Linux
    renameat2(RENAME_EXCHANGE) (existing target), holding superseded directories
    until every target succeeds. If any target fails, all previously switched
    targets are immediately rolled back in reverse order (using the same
    RENAME_EXCHANGE for exchanged targets) so callers never observe a split
    partial-publish state.
    Phase 2 cleans up superseded directories only after all targets have switched;
    cleanup failures emit explicit warnings without aborting or falsifying publish
    failure.

    When RENAME_EXCHANGE is unsupported (ENOSYS/EINVAL/EOPNOTSUPP), this function
    fails closed with AtomicPublishUnsupportedError by default rather than silently
    degrading to a racy two-step rename. Callers running tests on unsupported
    filesystems may pass allow_non_atomic_fallback=True explicitly, which logs a
    prominent NON-ATOMIC FALLBACK warning.
    """
    if not pairs:
        raise ValueError("atomic_publish_dirs requires at least one (staging_dir, out_dir) pair")

    validated: list[tuple[Path, Path]] = []
    for st, dst in pairs:
        validated.append(_validate_staging_pair(st, dst))

    for i in range(len(validated)):
        st_i, dst_i = validated[i]
        for j in range(i + 1, len(validated)):
            st_j, dst_j = validated[j]
            if _paths_overlap(dst_i, dst_j):
                raise ValueError(f"Publish targets must be disjoint: {dst_i} vs {dst_j}")
            if _paths_overlap(st_i, st_j):
                raise ValueError(f"Staging directories must be disjoint: {st_i} vs {st_j}")
            if _paths_overlap(st_i, dst_j) or _paths_overlap(st_j, dst_i):
                raise ValueError("Staging and target directories must not overlap across pairs")

    exchange = rename_exchange_fn if rename_exchange_fn is not None else _rename_exchange_linux
    rm_dir = rmtree_fn if rmtree_fn is not None else shutil.rmtree
    warn_out = warning_stream if warning_stream is not None else sys.stderr

    # Phase 1: Switch all targets without removing superseded trees yet.
    swapped: list[tuple[Path, Path, str, Path | None]] = []
    for staging, target in validated:
        try:
            if target.is_symlink():
                raise RuntimeError(f"Refusing symlink output directory: {target}")
            if not target.exists():
                os.rename(staging, target)
                swapped.append((staging, target, "fresh", None))
                continue

            err = exchange(staging, target)
            if err == 0:
                # `staging` now points to the previous output tree; hold it for rollback.
                swapped.append((staging, target, "exchange", None))
                continue

            if err in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
                if not allow_non_atomic_fallback:
                    raise AtomicPublishUnsupportedError(
                        err,
                        f"Atomic RENAME_EXCHANGE unsupported for {target} "
                        f"(refusing non-atomic two-step rename fallback): {os.strerror(err)}",
                        str(staging),
                        None,
                        str(target),
                    )
                warn_out.write(
                    f"WARNING: [NON-ATOMIC FALLBACK] RENAME_EXCHANGE unsupported (errno={err}) "
                    f"for {target}; using explicit non-atomic two-step rename\n"
                )
                backup = Path(tempfile.mkdtemp(prefix=f".{target.name}.old_", dir=str(target.parent)))
                backup.rmdir()
                os.rename(target, backup)
                try:
                    os.rename(staging, target)
                except Exception:
                    if not target.exists() and backup.exists():
                        os.rename(backup, target)
                    raise
                swapped.append((staging, target, "fallback_backup", backup))
                continue

            raise OSError(err, os.strerror(err), str(staging), None, str(target))
        except BaseException as exc:
            rollback_errors: list[str] = []
            for prev_staging, prev_target, mode, prev_backup in reversed(swapped):
                try:
                    if mode == "exchange":
                        rb_err = exchange(prev_staging, prev_target)
                        if rb_err != 0:
                            rollback_errors.append(
                                f"RENAME_EXCHANGE rollback failed for {prev_target}: "
                                f"{os.strerror(rb_err)} (errno={rb_err})"
                            )
                    elif mode == "fresh":
                        os.rename(prev_target, prev_staging)
                    elif mode == "fallback_backup":
                        os.rename(prev_target, prev_staging)
                        if prev_backup is not None and prev_backup.exists():
                            os.rename(prev_backup, prev_target)
                except Exception as rb_exc:
                    rollback_errors.append(f"rollback failed for {prev_target}: {rb_exc}")
            if rollback_errors:
                raise AtomicPublishRollbackError(
                    f"Atomic publish failed ({exc}) and rollback encountered errors: "
                    + "; ".join(rollback_errors)
                ) from exc
            raise

    # Phase 2: All targets are atomically switched; now clean up superseded trees.
    cleanup_warnings: list[str] = []
    for prev_staging, prev_target, mode, prev_backup in swapped:
        obsolete = (
            prev_staging
            if mode == "exchange"
            else (prev_backup if mode == "fallback_backup" else None)
        )
        if obsolete is not None and obsolete.exists():
            try:
                rm_dir(obsolete)
            except Exception as cln_exc:
                msg = (
                    f"WARNING: post-publish cleanup failed for superseded directory {obsolete} "
                    f"(published target {prev_target} remains consistent): {cln_exc}"
                )
                cleanup_warnings.append(msg)
                warn_out.write(msg + "\n")
    return cleanup_warnings


def atomic_publish_dir(
    staging_dir: Path,
    out_dir: Path,
    *,
    allow_non_atomic_fallback: bool = False,
    rename_exchange_fn: Callable[[Path, Path], int] | None = None,
    rmtree_fn: Callable[[Path], None] | None = None,
    warning_stream: TextIO | None = None,
) -> list[str]:
    return atomic_publish_dirs(
        [(staging_dir, out_dir)],
        allow_non_atomic_fallback=allow_non_atomic_fallback,
        rename_exchange_fn=rename_exchange_fn,
        rmtree_fn=rmtree_fn,
        warning_stream=warning_stream,
    )


SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")


def sha256_file_bytes(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_sha256sums_strict(sums_path: Path) -> dict[str, str]:
    """Parse a SHA256SUMS file strictly, rejecting malformed, duplicate, or traversal entries."""
    p = Path(sums_path)
    check(p.is_file() and not p.is_symlink(), f"SHA256SUMS missing or symlink: {p}")
    entries: dict[str, str] = {}
    lines = p.read_text(encoding="utf-8").splitlines()
    check(bool(lines), f"SHA256SUMS is empty: {p}")
    for idx, raw_ln in enumerate(lines, start=1):
        m = SHA256_LINE_RE.match(raw_ln)
        check(m is not None, f"{p.name}:{idx}: malformed SHA256SUMS line: {raw_ln!r}")
        digest, rel = m.group(1), m.group(2)
        rel_p = Path(rel)
        check(
            not rel_p.is_absolute()
            and ".." not in rel_p.parts
            and rel == rel_p.as_posix()
            and not rel.startswith("./"),
            f"{p.name}:{idx}: unsafe or non-canonical relative path: {rel!r}",
        )
        check(rel not in entries, f"{p.name}:{idx}: duplicate SHA256SUMS entry: {rel!r}")
        entries[rel] = digest
    return entries


def verify_dir_manifest_exact(
    base_dir: Path,
    expected_sha256: dict[str, str],
    *,
    allowed_unhashed: set[str] | None = None,
    excluded_prefixes: set[str] | None = None,
    label: str = "manifest",
) -> None:
    """Enforce exact directory closure and SHA-256 digest match (zero stale or missing files)."""
    root = Path(base_dir)
    check(root.is_dir() and not root.is_symlink(), f"[{label}] target dir missing or symlink: {root}")
    root_res = root.resolve()
    allow_set = set(allowed_unhashed) if allowed_unhashed else set()
    excl_list = [Path(p).as_posix().strip("/") for p in (excluded_prefixes or set()) if p]

    actual_files: dict[str, Path] = {}
    for cur_dir, dirnames, filenames in os.walk(root_res, followlinks=False):
        cur_p = Path(cur_dir)
        rel_dir = cur_p.relative_to(root_res).as_posix()
        kept_dirs: list[str] = []
        for dn in sorted(dirnames):
            dp = cur_p / dn
            rel_sub = dn if rel_dir == "." else f"{rel_dir}/{dn}"
            if any(rel_sub == ex or rel_sub.startswith(ex + "/") for ex in excl_list):
                continue
            check(not dp.is_symlink(), f"[{label}] forbidden symlink directory in artifact dir: {rel_sub}")
            kept_dirs.append(dn)
        dirnames[:] = kept_dirs
        for fn in sorted(filenames):
            fp = cur_p / fn
            rel_f = fn if rel_dir == "." else f"{rel_dir}/{fn}"
            if any(rel_f == ex or rel_f.startswith(ex + "/") for ex in excl_list):
                continue
            check(not fp.is_symlink() and fp.is_file(), f"[{label}] non-regular or symlink file: {rel_f}")
            actual_files[rel_f] = fp

    expected_keys = set(expected_sha256.keys())
    actual_keys = set(actual_files.keys())
    missing = sorted(expected_keys - actual_keys)
    extra = sorted(actual_keys - expected_keys - allow_set)
    check(not missing, f"[{label}] missing expected current-round artifact(s): {missing}")
    check(not extra, f"[{label}] unexpected/stale file(s) in artifact dir: {extra}")

    for rel_f in sorted(expected_keys):
        got = sha256_file_bytes(actual_files[rel_f])
        exp = expected_sha256[rel_f]
        check(
            got == exp,
            f"[{label}] SHA-256 mismatch for {rel_f}: got {got}, expected {exp}",
        )


def verify_stage_artifact_manifest(
    manifest_path: Path,
    expected_dir: Path,
    *,
    expected_manifest_sha256: str | None = None,
    allowed_unhashed: set[str] | None = None,
    excluded_prefixes: set[str] | None = None,
    label: str = "stage_manifest",
) -> dict:
    """Strictly verify a current-round JSON manifest, its SHA256SUMS file, and directory closure."""
    mp = Path(manifest_path)
    ed = Path(expected_dir)
    check(mp.is_file() and not mp.is_symlink(), f"[{label}] manifest missing or symlink: {mp}")
    check(ed.is_dir() and not ed.is_symlink(), f"[{label}] artifact dir missing or symlink: {ed}")
    mp_res = mp.resolve()
    ed_res = ed.resolve()
    check(
        mp_res.parent == ed_res,
        f"[{label}] manifest {mp_res} does not reside inside target dir {ed_res}",
    )

    if expected_manifest_sha256 is not None:
        got_msha = sha256_file_bytes(mp_res)
        check(
            got_msha == expected_manifest_sha256,
            f"[{label}] cross-round manifest SHA-256 mismatch: got {got_msha}, expected {expected_manifest_sha256}",
        )

    data = json.loads(mp_res.read_text(encoding="utf-8"))
    check(isinstance(data, dict) and data.get("passed") is True, f"[{label}] manifest passed != True")
    files = data.get("files")
    check(isinstance(files, dict) and len(files) > 0, f"[{label}] manifest missing non-empty 'files' map")
    for rel, digest in files.items():
        check(
            isinstance(rel, str)
            and isinstance(digest, str)
            and re.fullmatch(r"[0-9a-f]{64}", digest) is not None,
            f"[{label}] invalid manifest file digest entry: {rel!r}: {digest!r}",
        )

    sums_name = data.get("sha256sums_file") or data.get("research_sha256sums")
    check(isinstance(sums_name, str) and sums_name != "", f"[{label}] manifest missing sha256sums file ref")
    sums_path = (ed_res / sums_name).resolve()
    check(sums_path.parent == ed_res, f"[{label}] sha256sums path escapes artifact dir: {sums_name}")
    sums_map = parse_sha256sums_strict(sums_path)
    check(
        sums_map == files,
        f"[{label}] {sums_name} entries differ from manifest 'files' map",
    )

    unhashed = set(allowed_unhashed) if allowed_unhashed else set()
    unhashed.add(mp_res.name)
    unhashed.add(sums_path.name)
    verify_dir_manifest_exact(
        ed_res,
        files,
        allowed_unhashed=unhashed,
        excluded_prefixes=excluded_prefixes,
        label=label,
    )
    return data


def run_self_test(work_base: Path) -> None:
    wb = Path(work_base).resolve()
    if _is_ram_backed(wb):
        raise SystemExit("Refusing RAM-backed /tmp or /dev/shm; pass NVMe --work-dir.")
    wb.mkdir(parents=True, exist_ok=True)
    td = Path(tempfile.mkdtemp(prefix="pub_selftest_", dir=str(wb)))
    try:
        out = td / "published_out"

        # 1. Fresh publish to non-existent out_dir
        st1 = create_staging_dir(out)
        (st1 / "artifact.txt").write_bytes(b"VALID_V1\n")
        check(not out.exists(), "out_dir must not exist before atomic publish")
        atomic_publish_dir(st1, out)
        check(out.is_dir() and (out / "artifact.txt").read_bytes() == b"VALID_V1\n", "v1 publish failed")
        check(not st1.exists(), "staging dir remained after fresh publish")
        v1_stat = (out / "artifact.txt").stat()

        # 2. Failed verification run must leave existing valid out_dir untouched
        st_fail = create_staging_dir(out)
        try:
            (st_fail / "artifact.txt").write_bytes(b"CORRUPTED_FAILED_RUN\n")
            raise RuntimeError("simulated verification failure")
        except RuntimeError:
            cleanup_staging_dir(st_fail)
        check((out / "artifact.txt").read_bytes() == b"VALID_V1\n", "failed run overwrote valid out_dir")
        check((out / "artifact.txt").stat().st_ino == v1_stat.st_ino, "failed run mutated inode of valid out_dir")
        check(not list(td.glob(".published_out.staging_*")), "stale staging dir leaked after failure")

        # 3. Successful atomic replacement swaps content cleanly with zero leftovers
        st2 = create_staging_dir(out)
        (st2 / "artifact.txt").write_bytes(b"VALID_V2\n")
        (st2 / "extra.txt").write_bytes(b"EXTRA_V2\n")
        atomic_publish_dir(st2, out)
        check((out / "artifact.txt").read_bytes() == b"VALID_V2\n", "v2 publish failed")
        check((out / "extra.txt").read_bytes() == b"EXTRA_V2\n", "v2 extra file missing")
        check(not st2.exists() and not list(td.glob(".published_out.staging_*")), "staging dir leaked after swap")

        # 4. Refuse symlink and regular file targets without altering them
        reg = td / "plain_file.txt"
        reg.write_bytes(b"KEEP_REG\n")
        for bad_target in (reg, td / "sym_target"):
            if bad_target.name == "sym_target":
                os.symlink(out, bad_target)
            rejected = False
            try:
                create_staging_dir(bad_target)
            except SystemExit:
                rejected = True
            check(rejected, f"expected SystemExit for unsafe target {bad_target}")
        check(reg.read_bytes() == b"KEEP_REG\n", "regular file altered during rejection")

        # 5. Fault injection: RENAME_EXCHANGE unsupported (ENOSYS/EINVAL/EOPNOTSUPP) MUST fail closed
        #    by default and leave existing target untouched (bytes + inode).
        for unsup_err in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
            v2_ino = (out / "artifact.txt").stat().st_ino
            st_unsup = create_staging_dir(out)
            (st_unsup / "artifact.txt").write_bytes(b"SHOULD_NOT_PUBLISH\n")
            rejected_unsup = False
            try:
                atomic_publish_dir(st_unsup, out, rename_exchange_fn=lambda _s, _d, e=unsup_err: e)
            except AtomicPublishUnsupportedError as exc:
                rejected_unsup = exc.errno == unsup_err
            finally:
                cleanup_staging_dir(st_unsup)
            check(rejected_unsup, f"expected AtomicPublishUnsupportedError({unsup_err})")
            check((out / "artifact.txt").read_bytes() == b"VALID_V2\n", "fail-closed altered target content")
            check((out / "artifact.txt").stat().st_ino == v2_ino, "fail-closed altered target inode")

        # 5b. Explicit non-atomic opt-in (test-only) succeeds and logs explicit NON-ATOMIC FALLBACK warning
        warn_buf = io.StringIO()
        st_fb = create_staging_dir(out)
        (st_fb / "artifact.txt").write_bytes(b"FALLBACK_OPTIN_V3\n")
        atomic_publish_dir(
            st_fb,
            out,
            allow_non_atomic_fallback=True,
            rename_exchange_fn=lambda _s, _d: errno.ENOSYS,
            warning_stream=warn_buf,
        )
        check((out / "artifact.txt").read_bytes() == b"FALLBACK_OPTIN_V3\n", "opt-in fallback failed")
        check("NON-ATOMIC FALLBACK" in warn_buf.getvalue(), "opt-in fallback missing explicit warning")

        # 6. Fault injection: Dual-target publish where 2nd target switch fails MUST atomically roll back
        #    1st target via RENAME_EXCHANGE so BOTH directories remain exact v1 (bytes + inode).
        prod_d = td / "dual_prod"
        res_d = td / "dual_research"
        st_p1 = create_staging_dir(prod_d)
        st_r1 = create_staging_dir(res_d)
        (st_p1 / "prod.txt").write_bytes(b"PROD_V1\n")
        (st_r1 / "res.txt").write_bytes(b"RES_V1\n")
        atomic_publish_dirs([(st_p1, prod_d), (st_r1, res_d)])
        p1_ino = (prod_d / "prod.txt").stat().st_ino
        r1_ino = (res_d / "res.txt").stat().st_ino

        st_p2 = create_staging_dir(prod_d)
        st_r2 = create_staging_dir(res_d)
        (st_p2 / "prod.txt").write_bytes(b"PROD_V2\n")
        (st_r2 / "res.txt").write_bytes(b"RES_V2\n")
        ex_log: list[tuple[str, str]] = []

        def fail_second_exchange(src: Path, dst: Path) -> int:
            ex_log.append((src.name, dst.name))
            if dst == res_d:
                return errno.EIO
            return _rename_exchange_linux(src, dst)

        second_failed = False
        try:
            atomic_publish_dirs(
                [(st_p2, prod_d), (st_r2, res_d)],
                rename_exchange_fn=fail_second_exchange,
            )
        except OSError as exc:
            second_failed = exc.errno == errno.EIO
        finally:
            cleanup_staging_dir(st_r2)
            cleanup_staging_dir(st_p2)

        check(second_failed, "expected EIO when second target switch fails")
        check(
            len(ex_log) == 3 and ex_log[0][1] == prod_d.name and ex_log[1][1] == res_d.name and ex_log[2][1] == prod_d.name,
            f"unexpected exchange/rollback sequence: {ex_log}",
        )
        check((prod_d / "prod.txt").read_bytes() == b"PROD_V1\n", "first target not rolled back to v1")
        check((prod_d / "prod.txt").stat().st_ino == p1_ino, "first target rollback did not restore original inode")
        check((res_d / "res.txt").read_bytes() == b"RES_V1\n", "second target unexpectedly altered")
        check((res_d / "res.txt").stat().st_ino == r1_ino, "second target inode unexpectedly changed")
        check(not list(td.glob(".dual_*.staging_*")), "staging dirs leaked after dual-target rollback")

        # 6b. Dual-target rollback when 1st target is fresh (non-existent) and 2nd target lacks RENAME_EXCHANGE
        fresh_prod = td / "fresh_prod"
        st_fp = create_staging_dir(fresh_prod)
        st_r_unsup = create_staging_dir(res_d)
        (st_fp / "prod.txt").write_bytes(b"FRESH_PROD_V2\n")
        (st_r_unsup / "res.txt").write_bytes(b"RES_V2\n")
        unsup_second = False
        try:
            atomic_publish_dirs(
                [(st_fp, fresh_prod), (st_r_unsup, res_d)],
                rename_exchange_fn=lambda _s, _d: errno.ENOSYS,
            )
        except AtomicPublishUnsupportedError as exc:
            unsup_second = exc.errno == errno.ENOSYS
        finally:
            cleanup_staging_dir(st_r_unsup)
            cleanup_staging_dir(st_fp)
        check(unsup_second, "expected AtomicPublishUnsupportedError on 2nd target")
        check(not fresh_prod.exists(), "fresh 1st target was not rolled back on 2nd target failure")
        check((res_d / "res.txt").read_bytes() == b"RES_V1\n" and (res_d / "res.txt").stat().st_ino == r1_ino,
              "2nd target altered on unsupported RENAME_EXCHANGE")

        # 7. Fault injection: Cleanup failure AFTER both exchanges MUST NOT abort 2nd target or raise
        #    false publish failure; both targets remain consistently at v2 and warnings are recorded.
        st_p3 = create_staging_dir(prod_d)
        st_r3 = create_staging_dir(res_d)
        (st_p3 / "prod.txt").write_bytes(b"PROD_V2_CLEANUP_FAULT\n")
        (st_r3 / "res.txt").write_bytes(b"RES_V2_CLEANUP_FAULT\n")
        timeline: list[str] = []
        failed_old_dirs: list[Path] = []

        def tracked_exchange(src: Path, dst: Path) -> int:
            timeline.append(f"exchange:{dst.name}")
            return _rename_exchange_linux(src, dst)

        def flaky_rmtree(p: Path) -> None:
            timeline.append(f"rmtree:{p.name}")
            if not failed_old_dirs:
                failed_old_dirs.append(p)
                raise PermissionError("simulated post-publish cleanup EACCES")
            shutil.rmtree(p)

        cln_warn_buf = io.StringIO()
        cln_warnings = atomic_publish_dirs(
            [(st_p3, prod_d), (st_r3, res_d)],
            rename_exchange_fn=tracked_exchange,
            rmtree_fn=flaky_rmtree,
            warning_stream=cln_warn_buf,
        )
        check(
            timeline[:2] == [f"exchange:{prod_d.name}", f"exchange:{res_d.name}"],
            f"cleanup ran before both exchanges completed: {timeline}",
        )
        check(len(cln_warnings) == 1 and "post-publish cleanup failed" in cln_warnings[0],
              f"expected single cleanup warning, got: {cln_warnings}")
        check("post-publish cleanup failed" in cln_warn_buf.getvalue(), "cleanup warning not written to stream")
        check((prod_d / "prod.txt").read_bytes() == b"PROD_V2_CLEANUP_FAULT\n", "prod_d inconsistent after cleanup fault")
        check((res_d / "res.txt").read_bytes() == b"RES_V2_CLEANUP_FAULT\n", "res_d inconsistent after cleanup fault")
        for leftover in failed_old_dirs:
            if leftover.exists():
                shutil.rmtree(leftover)
    finally:
        if td.exists():
            shutil.rmtree(td)


def main() -> int:
    ap = argparse.ArgumentParser(description="Self-test atomic staging publish helper.")
    ap.add_argument("--self-test", action="store_true", required=True, help="Run staging publish self-test.")
    ap.add_argument("--work-dir", required=True, help="NVMe scratch directory.")
    args = ap.parse_args()
    if args.self_test:
        run_self_test(Path(args.work_dir))
        print("PUBLISH_STAGING_SELFTEST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
