#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Repository hygiene, zero-OEM-binary, zero-dump, zero-PII, and SPDX gate.

Includes a built-in negative mutation self-test (--self-test) using NVMe scratch.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

SKIP_DIRS = {".git", ".build_tmp", "build", "__pycache__", ".pytest_cache"}

FORBIDDEN_EXTS = {
    ".wmfw", ".bin", ".fw", ".ta", ".mbn", ".elf", ".so", ".ko", ".img",
    ".o", ".a", ".apk", ".hap", ".hex", ".srec",
    ".key", ".keys", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".pyc",
    ".zip", ".tar", ".gz", ".xz", ".zst", ".7z", ".rar", ".dylib", ".dll",
    ".png", ".jpg", ".jpeg", ".webp", ".xvdp", ".xl3d", ".xrpm", ".xiso", ".raw",
}

SPDX_REQUIRED_EXTS = {".c", ".h", ".py", ".sh", ".conf", ".S", ".ld"}
SPDX_REQUIRED_NAMES = {"Makefile", "GNUmakefile"}
ALLOWED_SPDX = "SPDX-License-Identifier: Apache-2.0 OR MIT"

REQUIRED_TOP_FILES = [
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "README.md",
    "README.zh-CN.md",
    ".gitignore",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "Makefile",
]
REQUIRED_SUBDIRS = ["cirrus-csdsp", "vdsp-xrp", "isp-overlay", "docs", "scripts"]

# Dynamic patterns so this script itself never embeds literal PII or U+00B7.
MIDDLE_DOT = "\u00b7"
HOST_HOME_RE = re.compile(r"/" + r"home/[A-Za-z0-9._-]+|/" + r"Users/[A-Za-z0-9._-]+")
MODEL_PII_RE = re.compile(r"25042" + r"PN24C", re.IGNORECASE)
PRIV_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
TOKEN_RE = re.compile(
    r"\b(?:gh" + r"p_[A-Za-z0-9]{20,}|github_" + r"pat_[A-Za-z0-9_]{20,})\b"
)
PII_ID_RE = re.compile(
    r"\b(?:IMEI|IMSI|ICCID|MEID|SERIALNO|ro\.serialno)\s*[:=]\s*['\"]?[A-Za-z0-9]{8,24}['\"]?",
    re.IGNORECASE,
)
GPL_SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*(?:L?GPL|AGPL)-", re.IGNORECASE)

# Detect suspected dumped firmware / tuning / waveform hex arrays (>= 16 hex entries),
# including nested / multi-dimensional braced initializers.
HEX_ARRAY_DECL_RE = re.compile(
    r"\b(?:u?int(?:8|16|32|64)_t|(?:unsigned|signed)\s+(?:char|short|int|long))\b"
    r"[^;={]{0,120}\[[^\]]*\](?:\s*\[[^\]]*\])*\s*=\s*\{",
    re.DOTALL,
)
HEX_TOKEN_RE = re.compile(r"\b0[xX][0-9a-fA-F]{1,16}[uUlL]*\b")
HEX_STR_LITERAL_RE = re.compile(r'"[0-9a-fA-F]{32,}"')
PY_HEX_BLOB_RE = re.compile(r'(?:fromhex\s*\(\s*["\'][0-9a-fA-F\s]{64,}["\']|(?:\\x[0-9a-fA-F]{2}){16,})')

# Detect suspected dumped commercial LUT float/double coefficient arrays (>= 64 entries).
FLOAT_ARRAY_DECL_RE = re.compile(
    r"\b(?:float|double)\b[^;={]{0,120}\[[^\]]*\](?:\s*\[[^\]]*\])*\s*=\s*\{",
    re.DOTALL,
)
FLOAT_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])[-+]?(?:\d+\.\d*|\.\d+)(?:[eE][-+]?\d+)?[fFlL]?\b")
DCO_LINE_RE = re.compile(
    r"^Signed-off-by:\s+\S(?:.*\S)?\s+<([^<>\s@]+@[^<>\s@]+)>\s*$",
    re.MULTILINE,
)
DCO_PREFIX_RE = re.compile(r"^Signed-off-by:(?:\s|$)", re.MULTILINE | re.IGNORECASE)
NOREPLY_EMAIL_RE = re.compile(
    r"^(?!.*\.\.)[A-Za-z0-9](?:[A-Za-z0-9._+-]*[A-Za-z0-9])?@users\.noreply\.github\.com$",
    re.IGNORECASE,
)

# Frozen pre-hardening historical commits (hash-only baseline; NEVER embed emails here,
# and NEVER append new commits -- all new commits must use @users.noreply.github.com).
LEGACY_NON_NOREPLY_DCO_COMMITS: frozenset[str] = frozenset()

# Ban chmod/fchmod/fchmodat invocations in production C sources.
CHMOD_CALL_RE = re.compile(r"\b(?:fchmod|fchmodat|chmod)\s*\(")


def _extract_braced_bodies(text: str, decl_re: re.Pattern[str]) -> list[str]:
    bodies: list[str] = []
    n = len(text)
    for m in decl_re.finditer(text):
        i = m.end()
        depth = 1
        in_str = False
        in_chr = False
        in_sl_cmt = False
        in_ml_cmt = False
        start = i
        while i < n and depth > 0:
            ch = text[i]
            nxt = text[i + 1] if i + 1 < n else ""
            if in_sl_cmt:
                if ch == "\n":
                    in_sl_cmt = False
            elif in_ml_cmt:
                if ch == "*" and nxt == "/":
                    in_ml_cmt = False
                    i += 1
            elif in_str:
                if ch == "\\":
                    i += 1
                elif ch == '"':
                    in_str = False
            elif in_chr:
                if ch == "\\":
                    i += 1
                elif ch == "'":
                    in_chr = False
            else:
                if ch == "/" and nxt == "/":
                    in_sl_cmt = True
                    i += 1
                elif ch == "/" and nxt == "*":
                    in_ml_cmt = True
                    i += 1
                elif ch == '"':
                    in_str = True
                elif ch == "'":
                    in_chr = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        bodies.append(text[start:max(start, i - 1)])
    return bodies


def find_suspicious_hex_arrays(text: str) -> list[int]:
    """Return hex literal counts for C integer array initializers with >= 16 hex items."""
    hits: list[int] = []
    for body in _extract_braced_bodies(text, HEX_ARRAY_DECL_RE):
        hex_count = len(HEX_TOKEN_RE.findall(body))
        if hex_count >= 16:
            hits.append(hex_count)
    return hits


def find_suspicious_float_arrays(text: str) -> list[int]:
    """Return float literal counts for C float/double initializers with >= 64 items."""
    hits: list[int] = []
    for body in _extract_braced_bodies(text, FLOAT_ARRAY_DECL_RE):
        fcount = len(FLOAT_TOKEN_RE.findall(body))
        if fcount >= 64:
            hits.append(fcount)
    return hits


def _is_noreply_email(addr: str) -> bool:
    return bool(NOREPLY_EMAIL_RE.match(addr.strip()))


def check_dco_history(
    root: Path,
    rev_range: str | None = None,
    *,
    strict_dco_since: str | None = None,
    allow_legacy_baseline: bool = True,
    legacy_commits: frozenset[str] | None = None,
    require_noreply: bool = True,
) -> dict:
    """Verify full git history carries valid Signed-off-by DCO and noreply email hygiene.

    Never echoes raw email addresses in error messages or JSON output.
    """
    since_sha: str | None = None
    at_or_before_since: set[str] | None = None
    if strict_dco_since is not None:
        if not strict_dco_since.strip():
            return {
                "passed": False,
                "commits_checked": 0,
                "strict_noreply_checked": 0,
                "noreply_compliant": 0,
                "legacy_exempt_commits": 0,
                "missing_dco": 0,
                "non_noreply_dco": 0,
                "strict_dco_since": None,
                "legacy_baseline_enabled": allow_legacy_baseline,
                "errors": ["Empty --strict-dco-since revision is not allowed"],
            }
        rp = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "--quiet", f"{strict_dco_since}^{{commit}}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if rp.returncode != 0 or not rp.stdout.strip():
            return {
                "passed": False,
                "commits_checked": 0,
                "strict_noreply_checked": 0,
                "noreply_compliant": 0,
                "legacy_exempt_commits": 0,
                "missing_dco": 0,
                "non_noreply_dco": 0,
                "strict_dco_since": None,
                "legacy_baseline_enabled": allow_legacy_baseline,
                "errors": [f"Invalid --strict-dco-since commit revision: {strict_dco_since}"],
            }
        since_sha = rp.stdout.strip().lower()
        rl = subprocess.run(
            ["git", "-C", str(root), "rev-list", since_sha],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if rl.returncode != 0:
            return {
                "passed": False,
                "commits_checked": 0,
                "strict_noreply_checked": 0,
                "noreply_compliant": 0,
                "legacy_exempt_commits": 0,
                "missing_dco": 0,
                "non_noreply_dco": 0,
                "strict_dco_since": since_sha,
                "legacy_baseline_enabled": allow_legacy_baseline,
                "errors": [f"git rev-list failed for --strict-dco-since: {rl.stderr.strip()}"],
            }
        at_or_before_since = {ln.strip().lower() for ln in rl.stdout.splitlines() if ln.strip()}

    legacy_set = (
        legacy_commits
        if legacy_commits is not None
        else (LEGACY_NON_NOREPLY_DCO_COMMITS if allow_legacy_baseline else frozenset())
    )

    cmd = ["git", "-C", str(root), "log", "--no-merges", "--format=%H%x1f%ae%x1f%ce%x1f%B%x1e"]
    if rev_range:
        cmd.append(rev_range)
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        return {
            "passed": False,
            "commits_checked": 0,
            "strict_noreply_checked": 0,
            "noreply_compliant": 0,
            "legacy_exempt_commits": 0,
            "missing_dco": 0,
            "non_noreply_dco": 0,
            "strict_dco_since": since_sha,
            "legacy_baseline_enabled": allow_legacy_baseline,
            "errors": [f"git log failed: {proc.stderr.strip()}"],
        }
    errors: list[str] = []
    commits_checked = 0
    strict_checked = 0
    noreply_ok = 0
    legacy_exempt = 0
    missing_dco = 0
    non_noreply_dco = 0
    for rec in proc.stdout.split("\x1e"):
        if not rec.strip():
            continue
        parts = rec.lstrip("\r\n").split("\x1f", 3)
        if len(parts) != 4:
            continue
        sha = parts[0].strip().lower()
        author_email = parts[1].strip()
        committer_email = parts[2].strip()
        body = parts[3]
        commits_checked += 1

        prefix_hits = len(DCO_PREFIX_RE.findall(body))
        sob_emails = DCO_LINE_RE.findall(body)
        if not sob_emails:
            missing_dco += 1
            errors.append(f"Missing valid Signed-off-by DCO line in commit {sha[:12]}")
            continue
        if prefix_hits != len(sob_emails):
            missing_dco += 1
            errors.append(f"Malformed Signed-off-by DCO line in commit {sha[:12]}")
            continue

        if not require_noreply:
            continue

        all_noreply = (
            _is_noreply_email(author_email)
            and _is_noreply_email(committer_email)
            and all(_is_noreply_email(em) for em in sob_emails)
        )

        if at_or_before_since is not None:
            is_exempt = allow_legacy_baseline and (sha in at_or_before_since)
        else:
            is_exempt = allow_legacy_baseline and (sha in legacy_set)

        if is_exempt and not all_noreply:
            legacy_exempt += 1
            continue

        strict_checked += 1
        if all_noreply:
            noreply_ok += 1
        else:
            non_noreply_dco += 1
            if not _is_noreply_email(author_email):
                errors.append(
                    f"Non-noreply author email in commit {sha[:12]} "
                    "(must use @users.noreply.github.com)"
                )
            if not _is_noreply_email(committer_email):
                errors.append(
                    f"Non-noreply committer email in commit {sha[:12]} "
                    "(must use @users.noreply.github.com)"
                )
            if any(not _is_noreply_email(em) for em in sob_emails):
                errors.append(
                    f"Non-noreply Signed-off-by email in commit {sha[:12]} "
                    "(must use @users.noreply.github.com)"
                )
    if commits_checked == 0:
        errors.append("No git commits found for DCO verification")
    return {
        "passed": len(errors) == 0,
        "commits_checked": commits_checked,
        "strict_noreply_checked": strict_checked,
        "noreply_compliant": noreply_ok,
        "legacy_exempt_commits": legacy_exempt,
        "missing_dco": missing_dco,
        "non_noreply_dco": non_noreply_dco,
        "strict_dco_since": since_sha,
        "legacy_baseline_enabled": allow_legacy_baseline,
        "errors": errors,
    }


def iter_repo_entries(root: Path) -> tuple[list[Path], list[Path]]:
    files: list[Path] = []
    dir_symlinks: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            dp = base / d
            if dp.is_symlink():
                dir_symlinks.append(dp)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fn in sorted(filenames):
            # Git worktrees store a top-level .git pointer file rather than a directory.
            if base == root and fn == ".git":
                continue
            files.append(base / fn)
    return files, dir_symlinks


def check_hygiene(root: Path) -> dict:
    errors: list[str] = []
    checked_files = 0
    spdx_checked = 0

    for req in REQUIRED_TOP_FILES:
        if not (root / req).is_file():
            errors.append(f"Missing required top-level file: {req}")
    for sub in REQUIRED_SUBDIRS:
        if not (root / sub).is_dir():
            errors.append(f"Missing required subdirectory: {sub}")

    lic_apache = root / "LICENSE-APACHE"
    if lic_apache.is_file():
        txt = lic_apache.read_text(encoding="utf-8", errors="replace")
        norm = " ".join(txt.split())
        if (
            "Apache License" not in norm
            or "Version 2.0, January 2004" not in norm
            or "appropriateness of using or redistributing the Work" not in norm
            or "reproducing the content of the NOTICE file" not in norm
            or "indemnify, defend, and hold each Contributor harmless" not in norm
        ):
            errors.append("LICENSE-APACHE does not contain unmodified standard Apache License 2.0 text")
    lic_mit = root / "LICENSE-MIT"
    if lic_mit.is_file():
        txt = lic_mit.read_text(encoding="utf-8", errors="replace")
        if "MIT License" not in txt or "Permission is hereby granted, free of charge" not in txt:
            errors.append("LICENSE-MIT does not contain MIT License text")

    repo_files, dir_symlinks = iter_repo_entries(root)
    for dp in dir_symlinks:
        rel = dp.relative_to(root).as_posix()
        errors.append(f"Forbidden directory symlink in repo: {rel}")

    for fp in repo_files:
        rel = fp.relative_to(root).as_posix()
        checked_files += 1

        if fp.is_symlink():
            errors.append(f"Forbidden symlink in repo: {rel}")
            continue

        # 1. Forbidden binary / firmware / key extensions (including versioned .so.N)
        low_name = fp.name.lower()
        if fp.suffix.lower() in FORBIDDEN_EXTS or ".so." in low_name:
            errors.append(f"Forbidden binary/firmware artifact in repo: {rel}")
            continue

        raw = fp.read_bytes()
        if b"\x00" in raw:
            errors.append(f"NUL byte (binary content) detected: {rel}")
            continue

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"Non-UTF-8 file detected: {rel}")
            continue

        # 2. Zero U+00B7 middle-dot character
        if MIDDLE_DOT in text:
            errors.append(f"Forbidden U+00B7 middle-dot found in: {rel}")

        # 3. Zero absolute host paths, device SN/model PII, or credentials
        if rel != "scripts/check_repo_hygiene.py":
            if HOST_HOME_RE.search(text):
                errors.append(f"Host home path leak found in: {rel}")
            if MODEL_PII_RE.search(text):
                errors.append(f"Device model identifier found in: {rel}")
            if PRIV_KEY_RE.search(text):
                errors.append(f"Private key block found in: {rel}")
            if TOKEN_RE.search(text):
                errors.append(f"Credential token pattern found in: {rel}")
            if PII_ID_RE.search(text):
                errors.append(f"Potential device serial/subscriber PII literal found in: {rel}")

        # 4. 100% SPDX permissive dual-license header coverage
        if fp.suffix in SPDX_REQUIRED_EXTS or fp.name in SPDX_REQUIRED_NAMES:
            spdx_checked += 1
            head = "\n".join(text.splitlines()[:5])
            if "SPDX-License-Identifier:" not in head:
                errors.append(f"Missing SPDX-License-Identifier in first 5 lines: {rel}")
            elif GPL_SPDX_RE.search(head):
                errors.append(f"Forbidden GPL/LGPL SPDX identifier found in: {rel}")
            elif ALLOWED_SPDX not in head:
                errors.append(f"Expected '{ALLOWED_SPDX}' in first 5 lines: {rel}")

        # 5. Ban large suspected firmware/tuning/waveform hex or commercial LUT float arrays in C/H files
        if fp.suffix in {".c", ".h"}:
            for hex_count in find_suspicious_hex_arrays(text):
                errors.append(
                    f"Suspicious >={hex_count}-entry hardcoded hex array in: {rel}"
                )
            for flt_count in find_suspicious_float_arrays(text):
                errors.append(
                    f"Suspicious >={flt_count}-entry hardcoded float LUT array in: {rel}"
                )
            if HEX_STR_LITERAL_RE.search(text):
                errors.append(f"Suspicious >=32-hex-char string literal in: {rel}")

        # 6. Ban large hex blob literals in Python scripts
        if fp.suffix == ".py" and rel != "scripts/check_repo_hygiene.py":
            if PY_HEX_BLOB_RE.search(text):
                errors.append(f"Suspicious firmware hex blob literal in: {rel}")

        # 7. Ban chmod/fchmod/fchmodat in production C sources/headers/plugin templates
        is_prod_c = (
            fp.suffix in {".c", ".h"}
            and (
                "/src/" in f"/{rel}"
                or "/include/" in f"/{rel}"
                or "/plugin_templates/" in f"/{rel}"
                or "/r82_stub/" in f"/{rel}"
            )
        )
        if is_prod_c and CHMOD_CALL_RE.search(text):
            errors.append(f"Forbidden chmod/fchmod/fchmodat call in: {rel}")

    return {
        "passed": len(errors) == 0,
        "checked_files": checked_files,
        "spdx_checked": spdx_checked,
        "error_count": len(errors),
        "errors": errors,
    }


def _copy_clean_tree(src: Path, dst: Path) -> None:
    def _ignore(_cur: str, names: list[str]) -> set[str]:
        return {n for n in names if n in SKIP_DIRS}

    shutil.copytree(src, dst, ignore=_ignore, symlinks=True)


def run_negative_self_test(repo_root: Path, work_dir: Path) -> dict:
    """Inject negative hygiene mutations into isolated NVMe copies and assert rejection."""
    work_dir.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="hygiene_selftest_", dir=str(work_dir)))
    cases: list[dict] = []

    def expect_fail(name: str, expected_substr: str, mutate_fn) -> None:
        case_dir = scratch / name
        _copy_clean_tree(repo_root, case_dir)
        mutate_fn(case_dir)
        rep = check_hygiene(case_dir)
        matched = any(expected_substr in e for e in rep["errors"])
        if rep["passed"] or not matched:
            raise AssertionError(
                f"Negative mutation '{name}' was NOT caught (expected '{expected_substr}'): {rep}"
            )
        cases.append({"case": name, "caught": True, "errors": len(rep["errors"])})
        shutil.rmtree(case_dir)

    try:
        expect_fail(
            "missing_spdx",
            "Missing SPDX-License-Identifier",
            lambda d: (d / "scripts/bad_no_spdx.py").write_text("print('hi')\n", encoding="utf-8"),
        )
        expect_fail(
            "gpl_spdx_leak",
            "Forbidden GPL/LGPL SPDX",
            lambda d: (d / "scripts/bad_gpl.py").write_text(
                "# SPDX-License-Identifier: GPL-2.0-only\n", encoding="utf-8"
            ),
        )
        expect_fail(
            "forbidden_wmfw",
            "Forbidden binary/firmware artifact",
            lambda d: (d / "cirrus-csdsp/fake.wmfw").write_bytes(b"WMFW"),
        )
        expect_fail(
            "forbidden_bin",
            "Forbidden binary/firmware artifact",
            lambda d: (d / "cirrus-csdsp/fake.bin").write_bytes(b"WMDR"),
        )
        expect_fail(
            "forbidden_ta",
            "Forbidden binary/firmware artifact",
            lambda d: (d / "docs/fake.ta").write_bytes(b"TA"),
        )
        expect_fail(
            "forbidden_mbn",
            "Forbidden binary/firmware artifact",
            lambda d: (d / "docs/fake.mbn").write_bytes(b"MBN"),
        )
        expect_fail(
            "forbidden_elf",
            "Forbidden binary/firmware artifact",
            lambda d: (d / "docs/fake.elf").write_bytes(b"ELF"),
        )
        expect_fail(
            "nul_byte_disguised",
            "NUL byte",
            lambda d: (d / "docs/disguised.txt").write_bytes(b"abc\x00def"),
        )
        expect_fail(
            "hex_dump_u16_array",
            "Suspicious >=16-entry hardcoded hex array",
            lambda d: (d / "cirrus-csdsp/src/bad_u16.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n"
                "static const uint16_t d16[16] = {"
                + ", ".join(f"0x{i:04x}u" for i in range(16))
                + "};\n",
                encoding="utf-8",
            ),
        )
        expect_fail(
            "hex_dump_u32_array",
            "Suspicious >=16-entry hardcoded hex array",
            lambda d: (d / "cirrus-csdsp/src/bad_dump.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n"
                "static const uint32_t dump[16] = {"
                + ", ".join(f"0x{i:08x}u" for i in range(16))
                + "};\n",
                encoding="utf-8",
            ),
        )
        expect_fail(
            "hex_dump_u64_array",
            "Suspicious >=16-entry hardcoded hex array",
            lambda d: (d / "cirrus-csdsp/src/bad_u64.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n"
                "static const uint64_t d64[16] = {"
                + ", ".join(f"0x{i:016x}ULL" for i in range(16))
                + "};\n",
                encoding="utf-8",
            ),
        )
        expect_fail(
            "hex_dump_u8_array",
            "Suspicious >=16-entry hardcoded hex array",
            lambda d: (d / "cirrus-csdsp/include/bad_dump.h").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n"
                "static const uint8_t blob[16] = {"
                + ", ".join(f"0x{i:02x}" for i in range(16))
                + "};\n",
                encoding="utf-8",
            ),
        )
        expect_fail(
            "host_home_leak",
            "Host home path leak",
            lambda d: (d / "docs/leak.md").write_text(
                "path: /" + "home/alice/secret\n", encoding="utf-8"
            ),
        )
        expect_fail(
            "middle_dot_char",
            "Forbidden U+00B7",
            lambda d: (d / "docs/dot.md").write_text(
                f"bad{MIDDLE_DOT}dot\n", encoding="utf-8"
            ),
        )
        expect_fail(
            "serial_pii_leak",
            "Potential device serial/subscriber PII",
            lambda d: (d / "docs/sn.md").write_text(
                "SERIALNO=ABC123456789\n", encoding="utf-8"
            ),
        )
        expect_fail(
            "fchmod_call",
            "Forbidden chmod/fchmod/fchmodat",
            lambda d: (d / "cirrus-csdsp/src/bad_chmod.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n"
                "void f(int fd) { fchmod(fd, 0644); }\n",
                encoding="utf-8",
            ),
        )
        expect_fail(
            "missing_security_md",
            "Missing required top-level file: SECURITY.md",
            lambda d: (d / "SECURITY.md").unlink(),
        )
        expect_fail(
            "symlink_in_repo",
            "Forbidden symlink",
            lambda d: os.symlink("README.md", d / "docs/bad_link.md"),
        )
        expect_fail(
            "dir_symlink_in_repo",
            "Forbidden directory symlink",
            lambda d: os.symlink("docs", d / "bad_dir_link"),
        )
        expect_fail(
            "hex_dump_2d_array",
            "Suspicious >=32-entry hardcoded hex array",
            lambda d: (d / "cirrus-csdsp/src/bad_2d.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n"
                "static const uint8_t blob[4][8] = {\n"
                + ",\n".join(
                    "  {" + ", ".join(f"0x{r * 16 + c:02x}" for c in range(8)) + "}"
                    for r in range(4)
                )
                + "\n};\n",
                encoding="utf-8",
            ),
        )
        expect_fail(
            "modified_apache_license",
            "unmodified standard Apache License 2.0",
            lambda d: (d / "LICENSE-APACHE").write_text(
                "Apache License\nVersion 2.0, January 2004\nmodified text\n",
                encoding="utf-8",
            ),
        )
        expect_fail(
            "forbidden_png_lut",
            "Forbidden binary/firmware artifact",
            lambda d: (d / "vdsp-xrp/presets/fake_lut.png").write_bytes(b"\x89PNG\r\n\x1a\n"),
        )
        expect_fail(
            "forbidden_xvdp_artifact",
            "Forbidden binary/firmware artifact",
            lambda d: (d / "vdsp-xrp/fake.xvdp").write_bytes(b"XVDP"),
        )
        expect_fail(
            "float_lut_coeff_dump",
            "Suspicious >=64-entry hardcoded float LUT array",
            lambda d: (d / "vdsp-xrp/src/bad_lut_table.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n"
                "static const float vendor_lut[64] = {"
                + ", ".join(f"{i / 64.0:.4f}f" for i in range(64))
                + "};\n",
                encoding="utf-8",
            ),
        )
        expect_fail(
            "forbidden_xiso_artifact",
            "Forbidden binary/firmware artifact",
            lambda d: (d / "isp-overlay/fake.xiso").write_bytes(b"XISO"),
        )
        expect_fail(
            "missing_spdx_asm",
            "Missing SPDX-License-Identifier",
            lambda d: (d / "isp-overlay/r82_stub/bad.S").write_text(".text\nnop\n", encoding="utf-8"),
        )
        # Positive & negative DCO + noreply self-tests on isolated temporary git repos in NVMe scratch
        good_nr = "ci-bot" + "@" + "users.noreply.github.com"
        good_nr_id = "123456+ci-bot" + "@" + "users.noreply.github.com"
        bad_priv = "personal.secret.local" + "@" + "example.invalid"
        spoof_1 = "ci-bot" + "@" + "evil-users.noreply.github.com"
        spoof_2 = "ci-bot" + "@" + "users.noreply.github.com.invalid"

        def _mk_commit(rd: Path, fn: str, body_txt: str, msg: str, ae: str, ce: str) -> str:
            ge = dict(os.environ)
            ge.update({
                "GIT_AUTHOR_NAME": "Test Bot",
                "GIT_AUTHOR_EMAIL": ae,
                "GIT_COMMITTER_NAME": "Test Bot",
                "GIT_COMMITTER_EMAIL": ce,
                "GIT_AUTHOR_DATE": "1764806400 +0000",
                "GIT_COMMITTER_DATE": "1764806400 +0000",
            })
            (rd / fn).write_text(body_txt, encoding="utf-8")
            subprocess.run(["git", "-C", str(rd), "add", fn], check=True, env=ge)
            subprocess.run(["git", "-C", str(rd), "commit", "-q", "-m", msg], check=True, env=ge)
            return subprocess.check_output(
                ["git", "-C", str(rd), "rev-parse", "HEAD"], text=True, env=ge
            ).strip().lower()

        def _assert_no_leak(rep: dict, *secrets: str) -> None:
            blob = json.dumps(rep)
            for s in secrets:
                if s in blob or s.split("@", 1)[0] in blob:
                    raise AssertionError(f"DCO report leaked email text: {blob}")

        dco_dir = scratch / "missing_dco_commit"
        dco_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(dco_dir), "init", "-q"], check=True)
        _mk_commit(dco_dir, "a.txt", "hi\n", "chore: commit without signoff", good_nr, good_nr)
        dco_rep = check_dco_history(dco_dir)
        if dco_rep["passed"] or not any("Missing valid Signed-off-by" in e for e in dco_rep["errors"]):
            raise AssertionError(f"Negative mutation 'missing_dco_commit' was NOT caught: {dco_rep}")
        cases.append({"case": "missing_dco_commit", "caught": True, "errors": len(dco_rep["errors"])})
        shutil.rmtree(dco_dir)

        dco_ok = scratch / "dco_valid_noreply"
        dco_ok.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(dco_ok), "init", "-q"], check=True)
        _mk_commit(dco_ok, "a.txt", "1\n", f"feat: ok\n\nSigned-off-by: Test Bot <{good_nr}>\n", good_nr, good_nr)
        _mk_commit(dco_ok, "b.txt", "2\n", f"feat: id\n\nSigned-off-by: Test Bot <{good_nr_id}>\n", good_nr_id, good_nr_id)
        rep_ok = check_dco_history(dco_ok)
        if not rep_ok["passed"] or rep_ok["noreply_compliant"] != 2:
            raise AssertionError(f"dco_valid_noreply failed: {rep_ok}")
        cases.append({"case": "dco_valid_noreply_pass", "caught": True, "errors": 0})
        shutil.rmtree(dco_ok)

        dco_mal = scratch / "dco_malformed_sob"
        dco_mal.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(dco_mal), "init", "-q"], check=True)
        _mk_commit(
            dco_mal, "a.txt", "1\n",
            f"chore: bad\n\nSigned-off-by: Test Bot <{good_nr}>\nSigned-off-by: broken\n",
            good_nr, good_nr,
        )
        rep_mal = check_dco_history(dco_mal)
        if rep_mal["passed"] or not any("Malformed Signed-off-by" in e for e in rep_mal["errors"]):
            raise AssertionError(f"dco_malformed_sob not caught: {rep_mal}")
        cases.append({"case": "dco_malformed_sob", "caught": True, "errors": len(rep_mal["errors"])})
        shutil.rmtree(dco_mal)

        for cname, ae, ce, sobs, expect in [
            ("dco_non_noreply_author", bad_priv, good_nr, [good_nr], "Non-noreply author email"),
            ("dco_non_noreply_committer", good_nr, bad_priv, [good_nr], "Non-noreply committer email"),
            ("dco_non_noreply_sob", good_nr, good_nr, [bad_priv], "Non-noreply Signed-off-by email"),
            ("dco_mixed_sob_leak", good_nr, good_nr, [good_nr, bad_priv], "Non-noreply Signed-off-by email"),
            ("dco_spoofed_prefix_domain", spoof_1, good_nr, [good_nr], "Non-noreply author email"),
            ("dco_spoofed_suffix_domain", good_nr, good_nr, [spoof_2], "Non-noreply Signed-off-by email"),
        ]:
            dd = scratch / cname
            dd.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "-C", str(dd), "init", "-q"], check=True)
            trailers = "\n".join(f"Signed-off-by: Test Bot <{em}>" for em in sobs)
            _mk_commit(dd, "a.txt", "1\n", f"chore: {cname}\n\n{trailers}\n", ae, ce)
            rneg = check_dco_history(dd)
            if rneg["passed"] or not any(expect in e for e in rneg["errors"]):
                raise AssertionError(f"{cname} not caught: {rneg}")
            _assert_no_leak(rneg, bad_priv, spoof_1, spoof_2)
            cases.append({"case": cname, "caught": True, "errors": len(rneg["errors"])})
            shutil.rmtree(dd)

        ds = scratch / "dco_strict_since"
        ds.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(ds), "init", "-q"], check=True)
        c1 = _mk_commit(ds, "a.txt", "1\n", f"chore: leg\n\nSigned-off-by: Test Bot <{bad_priv}>\n", bad_priv, bad_priv)
        c2 = _mk_commit(ds, "b.txt", "2\n", f"feat: ok\n\nSigned-off-by: Test Bot <{good_nr}>\n", good_nr, good_nr)
        if check_dco_history(ds)["passed"]:
            raise AssertionError("unlisted legacy commit should fail")
        if not check_dco_history(ds, legacy_commits=frozenset({c1}))["passed"]:
            raise AssertionError("legacy allowlist should pass c1+c2")
        if not check_dco_history(ds, strict_dco_since=c1)["passed"]:
            raise AssertionError("strict_dco_since c1 should pass c1+c2")
        if check_dco_history(ds, allow_legacy_baseline=False)["passed"]:
            raise AssertionError("allow_legacy_baseline=False should reject c1")
        if check_dco_history(ds, strict_dco_since="nonexistent_ref_xyz")["passed"]:
            raise AssertionError("invalid strict_dco_since must fail closed")
        c3 = _mk_commit(ds, "c.txt", "3\n", f"chore: bad\n\nSigned-off-by: Test Bot <{bad_priv}>\n", bad_priv, bad_priv)
        r3a = check_dco_history(ds, legacy_commits=frozenset({c1}))
        r3s = check_dco_history(ds, strict_dco_since=c1)
        r3o = check_dco_history(ds, strict_dco_since=c2, legacy_commits=frozenset({c1, c3}))
        if r3a["passed"] or r3s["passed"] or r3o["passed"]:
            raise AssertionError("new non-noreply commit c3 was NOT blocked")
        _assert_no_leak(r3a, bad_priv)
        _assert_no_leak(r3s, bad_priv)
        cases.append({"case": "dco_strict_since_and_legacy_allowlist", "caught": True, "errors": 0})
        shutil.rmtree(ds)

        dl = scratch / "dco_legacy_missing_sob"
        dl.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(dl), "init", "-q"], check=True)
        cn = _mk_commit(dl, "a.txt", "1\n", "chore: no signoff\n", bad_priv, bad_priv)
        rn = check_dco_history(dl, legacy_commits=frozenset({cn}))
        if rn["passed"] or not any("Missing valid Signed-off-by" in e for e in rn["errors"]):
            raise AssertionError(f"allowlisted commit missing SoB must fail: {rn}")
        cases.append({"case": "dco_legacy_missing_sob_blocked", "caught": True, "errors": len(rn["errors"])})
        shutil.rmtree(dl)
    finally:
        if scratch.exists():
            shutil.rmtree(scratch)

    return {"passed": True, "mutation_cases_caught": len(cases), "cases": cases}


def main() -> int:
    ap = argparse.ArgumentParser(description="Run xiaomi-xring-o1-firmware repository hygiene audit.")
    ap.add_argument("--root", default=".", help="Repository root directory.")
    ap.add_argument("--check-dco", action="store_true", help="Also verify Signed-off-by DCO and noreply emails on full git history.")
    ap.add_argument("--dco-range", help="Optional git revision range for --check-dco.")
    ap.add_argument(
        "--strict-dco-since",
        help="Require @users.noreply.github.com for every commit strictly after this revision.",
    )
    ap.add_argument(
        "--no-legacy-dco-allowlist",
        action="store_true",
        help="Disable the frozen legacy commit-hash baseline and require noreply across all checked commits.",
    )
    ap.add_argument("--self-test", action="store_true", help="Also run negative mutation self-test.")
    ap.add_argument(
        "--work-dir",
        help="NVMe scratch directory for --self-test (default: <root>/.build_tmp).",
    )
    ap.add_argument("--require-noreply", action="store_true", help="Also require @users.noreply.github.com on author, committer, and Signed-off-by.")
    ap.add_argument("--json-out", help="Optional path to write JSON report.")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    report = check_hygiene(root)
    if args.check_dco:
        dco = check_dco_history(
            root,
            args.dco_range,
            strict_dco_since=args.strict_dco_since,
            allow_legacy_baseline=not args.no_legacy_dco_allowlist,
            require_noreply=args.require_noreply,
        )
        report["dco"] = dco
        if not dco["passed"]:
            report["passed"] = False
            report["errors"].extend(dco["errors"])
            report["error_count"] = len(report["errors"])
    if args.self_test:
        if not report["passed"]:
            payload = json.dumps(report, indent=2) + "\n"
            print(payload, end="")
            return 1
        wdir = Path(args.work_dir).resolve() if args.work_dir else (root / ".build_tmp")
        # Refuse RAM-backed temp directories to follow NVMe scratch policy.
        wstr = str(wdir)
        if wstr == "/tmp" or wstr.startswith("/tmp/") or wstr == "/dev/shm" or wstr.startswith("/dev/shm/"):
            raise SystemExit("Refusing to use /tmp or /dev/shm; pass an NVMe --work-dir.")
        report["self_test"] = run_negative_self_test(root, wdir)

    payload = json.dumps(report, indent=2) + "\n"
    if args.json_out:
        Path(args.json_out).write_text(payload, encoding="utf-8")
    print(payload, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
