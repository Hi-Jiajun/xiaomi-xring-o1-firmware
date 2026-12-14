#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Cross-compile and validate independent VDSP plugin templates.

Detects isolated XRING O1 Xtensa scalar toolchains (defaulting to
~/.local/opt/xtensa-xring-vdsp/bin/xtensa-xring-vdsp-gcc, or recording
XTENSA_TC=NOT_INSTALLED honestly when absent) and runs unequal-length-path
dual-pass Clean R1 == R2 freestanding builds for ohos-aarch64, linux-aarch64,
linux-x86_64, and (when available) xtensa (Cadence Vision Q8 scalar subset).

Every generated ELF and XVDP package is validated via xring-vdsp-ctl, and
Xtensa PIL ELFs additionally undergo xtlib 4-PHDR synthesis, simulated
relocation self-test, and strict scalar disassembly whitelist auditing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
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
)


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)

XTENSA_CANDIDATES = [
    "xtensa-xring-vdsp-gcc",
    "xt-clang",
    "xt-xcc",
    "xtensa-lx106-elf-gcc",
    "xtensa-esp32-elf-gcc",
    "xtensa-linux-gnu-gcc",
]

# (plugin_name, source_file, op_id, cap_flags, xtensa_direct_entry)
PLUGINS = [
    ("open_lut3d_tile8x8", "lut3d_plugin.c", "0x80000001", ["--cap-lut3d"], False),
    ("open_denoise_3x3", "denoise_3x3_plugin.c", "0x80000002", ["--cap-denoise"], False),
    ("open_pil_smoke", "pil_smoke_plugin.c", "0x80000003", [], True),
]

HOST_HOME_BYTES = (b"/" + b"home/", b"/" + b"Users/")
BIND_NOW_LINE_RE = re.compile(r"\((?:BIND_NOW|FLAGS|FLAGS_1)\)")
BIND_NOW_WORD_RE = re.compile(r"\b(?:BIND_NOW|NOW)\b")
DISASM_LINE_RE = re.compile(r"^\s*([0-9a-f]+):\s+([0-9a-f]+)\s+(\S+)(?:\s+(.*))?$")

# Strict scalar Xtensa ISA mnemonic allowlist verified on XRING O1 Vision Q8
# (Windowed ABI + Code Density + CONST16 + ADDX + MUL32 + DIV32 + Core;
#  ZERO L32R, ZERO MAC16, ZERO FPU, ZERO LOOPS, ZERO TIE/FLIX).
XTENSA_SCALAR_WHITELIST = frozenset({
    # Windowed ABI & calls/returns
    "entry", "retw", "retw.n", "ret", "ret.n",
    "call0", "call4", "call8", "call12",
    "callx0", "callx4", "callx8", "callx12",
    "movsp",
    # Immediate & constant formation (CONST16 only; L32R strictly forbidden)
    "const16", "movi", "movi.n", "mov", "mov.n",
    # Conditional moves
    "moveqz", "movnez", "movltz", "movgez",
    # Core ALU & shifts & ADDX
    "add", "add.n", "addi", "addi.n", "addmi",
    "addx2", "addx4", "addx8", "sub", "subx2", "subx4", "subx8",
    "neg", "and", "or", "xor",
    "slli", "srli", "srai", "sll", "srl", "sra", "src",
    "ssr", "ssl", "ssai", "ssa8l", "ssa8b", "extui",
    # Verified hardware MUL32 & DIV32
    "mull", "quos", "quou", "rems", "remu",
    # Loads & stores (8/16/32-bit + Code Density narrow)
    "l8ui", "l16ui", "l16si", "l32i", "l32i.n",
    "s8i", "s16i", "s32i", "s32i.n",
    # Branches & jumps
    "j", "jx",
    "beqz", "beqz.n", "bnez", "bnez.n", "bltz", "bgez",
    "beq", "bne", "blt", "bge", "bltu", "bgeu",
    "beqi", "bnei", "blti", "bgei", "bltui", "bgeui",
    "bany", "bnone", "ball", "bnall", "bbc", "bbs", "bbci", "bbsi",
    # Synchronization & NOP
    "nop", "nop.n", "memw", "isync", "dsync", "esync", "rsync",
})

XTENSA_TEXT_VADDR = 0x01000000
XTENSA_DATA_VADDR = 0x02000000
XTENSA_DYN_VADDR = 0x03000000
XTENSA_SEG_ALIGN = 0x80

ELF_PT_LOAD = 1
ELF_PT_DYNAMIC = 2
ELF_PF_X = 1
ELF_PF_W = 2
ELF_PF_R = 4

ELF_SHT_NULL = 0
ELF_SHT_PROGBITS = 1
ELF_SHT_SYMTAB = 2
ELF_SHT_STRTAB = 3
ELF_SHT_RELA = 4
ELF_SHT_DYNAMIC = 6
ELF_SHT_NOBITS = 8

ELF_SHF_WRITE = 1
ELF_SHF_ALLOC = 2
ELF_SHF_EXECINSTR = 4

ELF_DT_NULL = 0
ELF_DT_NEEDED = 1
ELF_DT_STRTAB = 5
ELF_DT_RELA = 7
ELF_DT_RELASZ = 8
ELF_DT_RELAENT = 9
ELF_DT_STRSZ = 10
ELF_DT_INIT = 12
ELF_DT_FINI = 13
ELF_DT_TEXTREL = 22
ELF_DT_FLAGS = 30
ELF_DF_TEXTREL = 0x4
ELF_DT_XTENSA_GOT_LOC_OFF = 0x70000000
ELF_DT_XTENSA_GOT_LOC_SZ = 0x70000001
ELF_UNIQUE_DYN_TAGS = frozenset({
    ELF_DT_INIT, ELF_DT_FINI, ELF_DT_RELA, ELF_DT_RELASZ, ELF_DT_RELAENT,
    ELF_DT_XTENSA_GOT_LOC_OFF, ELF_DT_XTENSA_GOT_LOC_SZ,
    ELF_DT_STRTAB, ELF_DT_STRSZ, ELF_DT_FLAGS,
})

R_XTENSA_NONE = 0
R_XTENSA_32 = 1
R_XTENSA_RELATIVE = 5
R_XTENSA_DIFF8 = 17
R_XTENSA_DIFF16 = 18
R_XTENSA_DIFF32 = 19
R_XTENSA_SLOT0_OP = 20
R_XTENSA_SLOT0_ALT = 35


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sanitize_host_path(path_str: str) -> str:
    home = str(Path.home())
    if path_str == home:
        return "~"
    if path_str.startswith(home + os.sep):
        return "~" + path_str[len(home):]
    return path_str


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
    proc = subprocess.run(
        [str(c) for c in cmd],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(map(str, cmd))}\n{proc.stdout}"
        )
    return proc.stdout


def detect_xtensa_toolchain(explicit: str | None = None) -> Path | None:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if p.is_file() and os.access(p, os.X_OK):
            return p
        raise RuntimeError(f"Explicit --xtensa-gcc is not executable: {explicit}")
    isolated = Path.home() / ".local/opt/xtensa-xring-vdsp/bin/xtensa-xring-vdsp-gcc"
    if isolated.is_file() and os.access(isolated, os.X_OK):
        return isolated
    for cand in XTENSA_CANDIDATES:
        found = shutil.which(cand)
        if found:
            return Path(found).resolve()
    return None


def _parse_elf32_sections(raw: bytes) -> tuple[dict, list[dict]]:
    if len(raw) < 52 or raw[:4] != b"\x7fELF" or raw[4] != 1 or raw[5] != 1:
        raise AssertionError("Not a valid 32-bit little-endian ELF")
    (
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
        e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
    ) = struct.unpack_from("<HHIIIIIHHHHHH", raw, 16)
    if e_machine != 94 or e_version != 1 or e_ehsize != 52 or e_shentsize != 40:
        raise AssertionError(f"Unexpected Xtensa ELF header (machine={e_machine})")
    ehdr = {
        "e_type": e_type,
        "e_machine": e_machine,
        "e_entry": e_entry,
        "e_phoff": e_phoff,
        "e_shoff": e_shoff,
        "e_flags": e_flags,
        "e_phnum": e_phnum,
        "e_shnum": e_shnum,
        "e_shstrndx": e_shstrndx,
    }
    raw_secs = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        fields = struct.unpack_from("<IIIIIIIIII", raw, off)
        raw_secs.append({
            "idx": idx,
            "sh_name": fields[0],
            "sh_type": fields[1],
            "sh_flags": fields[2],
            "sh_addr": fields[3],
            "sh_offset": fields[4],
            "sh_size": fields[5],
            "sh_link": fields[6],
            "sh_info": fields[7],
            "sh_addralign": fields[8],
            "sh_entsize": fields[9],
        })
    shstr_sec = raw_secs[e_shstrndx]
    shstr = raw[shstr_sec["sh_offset"]: shstr_sec["sh_offset"] + shstr_sec["sh_size"]]
    for sec in raw_secs:
        end = shstr.find(b"\x00", sec["sh_name"])
        sec["name"] = shstr[sec["sh_name"]:end].decode("ascii", errors="replace")
    return ehdr, raw_secs


def _verify_xtlib_relocation_simulation(elf_bytes: bytes) -> dict:
    """Simulate real-silicon XRING O1 sram.bin xtlib split-load + relocation.

    Mirrors the exact checks verified in stock sram.bin:
      - validate_dynamic_splitload (0x10195508):
          PH[0] PT_LOAD (flags&7 == 5, R E)
          PH[1] PT_LOAD (flags&7 == 7, RWE) -> 0x1019556d rejects flags=6 with XTLIB_NOT_SPLITLOAD(7)
          PH[2] PT_LOAD (flags&7 == 3, WE)  -> 0x10195588..0x101955a8 records non-loaded metadata seg
          PH[3] PT_DYNAMIC (flags&7 == 6, RW)
      - xtlib_split_pi_library_size (0x1019541c): max section align + worst-case code/data size budget
      - xtlib_get_dyn_info DT_RELA (0x10195ce8..0x10195d0c): maps 0x03000000 DT_RELA via PH[2]
        (without PH[2] WE, 0x10195cee branches to 0x10195d4e and adds data_delta, faulting +16 MiB OOB)
      - xtlib_relocate_pi_lib (0x10195d6c): applies R_XTENSA_SLOT0_ALT/OP & R_XTENSA_RELATIVE
    """
    ehdr, secs = _parse_elf32_sections(elf_bytes)
    check(ehdr["e_type"] == 2, f"Expected ET_EXEC (2), got {ehdr['e_type']}")
    check(ehdr["e_phnum"] == 4, f"Expected 4 PHDRs, got {ehdr['e_phnum']}")
    phs = []
    for idx in range(4):
        p = struct.unpack_from("<IIIIIIII", elf_bytes, ehdr["e_phoff"] + idx * 32)
        phs.append({
            "type": p[0], "offset": p[1], "vaddr": p[2], "paddr": p[3],
            "filesz": p[4], "memsz": p[5], "flags": p[6], "align": p[7],
        })
    check(phs[0]["type"] == ELF_PT_LOAD and (phs[0]["flags"] & 7) == (ELF_PF_R | ELF_PF_X), 'phs[0]["type"] == ELF_PT_LOAD and (phs[0]["flags"] & 7) == (ELF_PF_R | ELF_PF_X)')
    check(phs[1]["type"] == ELF_PT_LOAD and (phs[1]["flags"] & 7) == (ELF_PF_R | ELF_PF_W | ELF_PF_X), 'phs[1]["type"] == ELF_PT_LOAD and (phs[1]["flags"] & 7) == (ELF_PF_R | ELF_PF_W | ELF_PF_X)')
    check(phs[2]["type"] == ELF_PT_LOAD and (phs[2]["flags"] & 7) == (ELF_PF_W | ELF_PF_X), 'phs[2]["type"] == ELF_PT_LOAD and (phs[2]["flags"] & 7) == (ELF_PF_W | ELF_PF_X)')
    check(phs[3]["type"] == ELF_PT_DYNAMIC and (phs[3]["flags"] & 7) == (ELF_PF_R | ELF_PF_W), 'phs[3]["type"] == ELF_PT_DYNAMIC and (phs[3]["flags"] & 7) == (ELF_PF_R | ELF_PF_W)')
    check(phs[0]["align"] == XTENSA_SEG_ALIGN and phs[1]["align"] == XTENSA_SEG_ALIGN, 'phs[0]["align"] == XTENSA_SEG_ALIGN and phs[1]["align"] == XTENSA_SEG_ALIGN')
    check(phs[2]["align"] == XTENSA_SEG_ALIGN, 'phs[2]["align"] == XTENSA_SEG_ALIGN')

    # Enforce zero W+X section headers (code/data remain strictly separated at section level).
    max_sh_align = 1
    for sec in secs:
        if (sec["sh_flags"] & ELF_SHF_ALLOC) != 0:
            check(
                (sec["sh_flags"] & (ELF_SHF_WRITE | ELF_SHF_EXECINSTR)) != (
                ELF_SHF_WRITE | ELF_SHF_EXECINSTR
            ),
                f"Forbidden W+X section header: {sec['name']}",
            )
        if sec["sh_type"] != ELF_SHT_NULL and sec["sh_size"] != 0 and sec["sh_addralign"] > max_sh_align:
            max_sh_align = sec["sh_addralign"]

    worst_code = align_up(phs[0]["memsz"], max_sh_align) + max_sh_align
    worst_data = align_up(phs[1]["memsz"], max_sh_align) + max_sh_align
    min_half_buf = align_up(max(len(elf_bytes), worst_code + worst_data), XTENSA_SEG_ALIGN)

    # sram.bin xtlib_get_dyn_info locates PT_DYNAMIC at PH[3] and resolves DT_RELA via PH[2].
    meta_ph = phs[2]
    dyn_ph = phs[3]
    dyn_off = dyn_ph["offset"]
    dyn_sz = dyn_ph["filesz"]
    check(dyn_sz % 8 == 0 and dyn_sz >= 8, 'dyn_sz % 8 == 0 and dyn_sz >= 8')
    check(meta_ph["offset"] <= dyn_off and dyn_off + dyn_sz <= meta_ph["offset"] + meta_ph["filesz"], 'meta_ph["offset"] <= dyn_off and dyn_off + dyn_sz <= meta_ph["offset"] + meta_ph["filesz"]')
    tags: dict[int, int] = {}
    found_dt_null = False
    for off in range(dyn_off, dyn_off + dyn_sz, 8):
        tag, val = struct.unpack_from("<II", elf_bytes, off)
        if tag == ELF_DT_NULL:
            found_dt_null = True
            break
        check(
            tag != ELF_DT_TEXTREL and not (tag == ELF_DT_FLAGS and (val & ELF_DF_TEXTREL) != 0),
            "Forbidden DT_TEXTREL/DF_TEXTREL in PT_DYNAMIC",
        )
        check(tag != ELF_DT_NEEDED, "Forbidden DT_NEEDED in standalone PIL")
        if tag in ELF_UNIQUE_DYN_TAGS:
            check(tag not in tags, f"Duplicate critical dynamic tag 0x{tag:x}")
        tags[tag] = val
    check(found_dt_null, "PT_DYNAMIC missing required DT_NULL terminator")

    for req in (ELF_DT_INIT, ELF_DT_FINI, ELF_DT_RELA, ELF_DT_RELASZ, ELF_DT_RELAENT,
                ELF_DT_XTENSA_GOT_LOC_OFF, ELF_DT_XTENSA_GOT_LOC_SZ):
        check(req in tags, f"Missing required xtlib dynamic tag 0x{req:x}")
    check(tags[ELF_DT_RELAENT] == 12, 'tags[ELF_DT_RELAENT] == 12')
    got_off = tags[ELF_DT_XTENSA_GOT_LOC_OFF]
    got_sz = tags[ELF_DT_XTENSA_GOT_LOC_SZ]
    if got_sz != 0:
        check(got_sz % 8 == 0 and got_off % 4 == 0, "DT_XTENSA_GOT_LOC alignment invalid")
        check(
            meta_ph["vaddr"] <= got_off and got_off + got_sz <= meta_ph["vaddr"] + meta_ph["filesz"],
            "DT_XTENSA_GOT_LOC range outside PH[2]",
        )
        check(
            got_off + got_sz <= dyn_ph["vaddr"] or got_off >= dyn_ph["vaddr"] + dyn_ph["filesz"],
            "DT_XTENSA_GOT_LOC overlaps PT_DYNAMIC",
        )

    text_vaddr = phs[0]["vaddr"]
    text_buf = bytearray(elf_bytes[phs[0]["offset"]: phs[0]["offset"] + phs[0]["filesz"]])
    data_vaddr = phs[1]["vaddr"]
    data_buf = bytearray(phs[1]["memsz"])
    data_buf[:phs[1]["filesz"]] = elf_bytes[phs[1]["offset"]: phs[1]["offset"] + phs[1]["filesz"]]

    for sym_name, addr in (("DT_INIT", tags[ELF_DT_INIT]), ("DT_FINI", tags[ELF_DT_FINI]),
                           ("e_entry", ehdr["e_entry"])):
        check(text_vaddr <= addr and addr - text_vaddr + 3 <= len(text_buf), f"{sym_name} outside .text")
        check(text_buf[addr - text_vaddr] == 0x36, f"{sym_name} does not start with Xtensa entry")

    # Simulate relocating text -> 0x20000000 and data -> 0x20100000
    dst_text = 0x20000000
    dst_data = 0x20100000
    delta_t = dst_text - text_vaddr
    delta_d = dst_data - data_vaddr

    # Exact sram.bin 0x10195cf6..0x10195d06 formula: (DT_RELA - PH[2].vaddr) + PH[2].offset
    rela_vaddr = tags[ELF_DT_RELA]
    rela_sz = tags[ELF_DT_RELASZ]
    check(rela_sz % 12 == 0, "DT_RELASZ not a multiple of 12")
    rela_cnt = rela_sz // 12
    if rela_sz > 0:
        check(rela_vaddr % 4 == 0, "DT_RELA not 4-byte aligned")
        check(
            meta_ph["vaddr"] <= rela_vaddr and rela_vaddr + rela_sz <= meta_ph["vaddr"] + meta_ph["filesz"],
            'meta_ph["vaddr"] <= rela_vaddr and rela_vaddr + rela_sz <= meta_ph["vaddr"] + meta_ph["filesz"]',
        )
        check(
            rela_vaddr + rela_sz <= dyn_ph["vaddr"] or rela_vaddr >= dyn_ph["vaddr"] + dyn_ph["filesz"],
            "DT_RELA overlaps PT_DYNAMIC",
        )
        rela_foff = meta_ph["offset"] + (rela_vaddr - meta_ph["vaddr"])
        check(rela_foff + rela_cnt * 12 <= len(elf_bytes), 'rela_foff + rela_cnt * 12 <= len(elf_bytes)')
    else:
        rela_foff = 0

    const16_pairs = 0
    rel_words = 0
    pending_hi: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for i in range(rela_cnt):
        r_off, r_info, r_add = struct.unpack_from("<III", elf_bytes, rela_foff + i * 12)
        r_type = r_info & 0xFF
        r_sym = r_info >> 8
        check(r_sym == 0, f"Relocation entry {i} has non-zero symbol index {r_sym}")
        if r_type in (R_XTENSA_SLOT0_ALT, R_XTENSA_SLOT0_OP):
            idx = r_off - text_vaddr
            check(0 <= idx <= len(text_buf) - 3, '0 <= idx <= len(text_buf) - 3')
            check((text_buf[idx] & 0x0F) == 0x04, f"Non-CONST16 reloc at 0x{r_off:08x}")
            reg = text_buf[idx] >> 4
            if text_vaddr <= r_add < text_vaddr + len(text_buf):
                new_target = r_add + delta_t
            elif data_vaddr <= r_add < data_vaddr + len(data_buf):
                new_target = r_add + delta_d
            else:
                raise AssertionError(f"Reloc target 0x{r_add:08x} outside text/data")
            imm = (new_target >> 16) & 0xFFFF if r_type == R_XTENSA_SLOT0_ALT else (new_target & 0xFFFF)
            text_buf[idx + 1] = imm & 0xFF
            text_buf[idx + 2] = (imm >> 8) & 0xFF
            if r_type == R_XTENSA_SLOT0_ALT:
                pending_hi[reg].append((imm, new_target))
            else:
                check(bool(pending_hi[reg]), f"Unpaired CONST16 SLOT0_OP reloc for a{reg} at 0x{r_off:08x}")
                hi_imm, exp_target = pending_hi[reg].pop(0)
                check(exp_target == new_target, f"Mismatched CONST16 ALT/OP target at 0x{r_off:08x}")
                check(((hi_imm << 16) | imm) == exp_target, '((hi_imm << 16) | imm) == exp_target')
                const16_pairs += 1
        elif r_type == R_XTENSA_RELATIVE:
            check(r_add == 0 and (r_off % 4) == 0, f"Invalid R_XTENSA_RELATIVE alignment/addend at 0x{r_off:08x}")
            idx = r_off - data_vaddr
            check(0 <= idx <= phs[1]["filesz"] - 4, '0 <= idx <= phs[1]["filesz"] - 4')
            orig = struct.unpack_from("<I", data_buf, idx)[0]
            if text_vaddr <= orig < text_vaddr + len(text_buf):
                struct.pack_into("<I", data_buf, idx, orig + delta_t)
            elif data_vaddr <= orig < data_vaddr + len(data_buf):
                struct.pack_into("<I", data_buf, idx, orig + delta_d)
            else:
                raise AssertionError(f"RELATIVE word 0x{orig:08x} outside text/data")
            rel_words += 1
        elif r_type == R_XTENSA_NONE:
            check(r_off == 0 and r_add == 0, f"Malformed non-zero R_XTENSA_NONE entry at index {i}")
        else:
            raise AssertionError(f"Unexpected dynamic reloc type {r_type}")
    check(all(len(q) == 0 for q in pending_hi.values()), "Unpaired CONST16 ALT reloc")
    return {
        "dt_init": hex(tags[ELF_DT_INIT]),
        "dt_fini": hex(tags[ELF_DT_FINI]),
        "e_entry": hex(ehdr["e_entry"]),
        "rela_entries": rela_cnt,
        "const16_pairs_relocated": const16_pairs,
        "relative_words_relocated": rel_words,
        "max_sh_align": max_sh_align,
        "worst_code_bytes": worst_code,
        "worst_data_bytes": worst_data,
        "min_pil_buf_bytes": min_half_buf * 2,
        "sram_xtlib_4phdr_pass": True,
        "xtlib_sim_pass": True,
    }


def synthesize_xtlib_pil_elf(raw_elf_path: Path, out_elf_path: Path) -> dict:
    """Convert an ld -q linked Xtensa ELF into a silicon-verified 4-PHDR xtlib PIL ELF.

    Layout matches XRING O1 stock sram.bin validate_dynamic_splitload (0x10195508)
    and xtlib_get_dyn_info DT_RELA (0x10195ce8..0x10195d0c) while keeping every
    SHF_ALLOC section header strictly non-W+X, zero DT_TEXTREL, zero DT_NEEDED:
      PH[0] PT_LOAD    0x01000000 R E align=0x80 (.text incl. _pil_init/pil_start/_pil_fini)
      PH[1] PT_LOAD    0x02000000 RWE align=0x80 (.rodata, .data, .bss)
      PH[2] PT_LOAD    0x03000000 WE  align=0x80 (.dynamic, .dynstr, .rela.got)
      PH[3] PT_DYNAMIC 0x03000000 RW  align=0x4  (.dynamic)
    """
    raw = raw_elf_path.read_bytes()
    ehdr, secs = _parse_elf32_sections(raw)
    sec_by_name = {s["name"]: s for s in secs if s["name"]}

    text_sec = sec_by_name[".text"]
    check(text_sec["sh_addr"] == XTENSA_TEXT_VADDR, 'text_sec["sh_addr"] == XTENSA_TEXT_VADDR')
    text_bytes = raw[text_sec["sh_offset"]: text_sec["sh_offset"] + text_sec["sh_size"]]

    # Resolve _pil_init, _pil_fini, pil_start and all STT_FUNC spans from .symtab
    symtab = sec_by_name[".symtab"]
    strtab = sec_by_name[".strtab"]
    strs = raw[strtab["sh_offset"]: strtab["sh_offset"] + strtab["sh_size"]]
    syms: dict[str, int] = {}
    func_spans: list[tuple[str, int, int]] = []
    for off in range(symtab["sh_offset"], symtab["sh_offset"] + symtab["sh_size"], 16):
        st_name, st_value, st_size, st_info, _st_other, st_shndx = struct.unpack_from("<IIIBBH", raw, off)
        end = strs.find(b"\x00", st_name)
        name = strs[st_name:end].decode("ascii", errors="replace")
        if name in ("_pil_init", "_pil_fini", "pil_start"):
            syms[name] = st_value
        if (st_info & 0x0F) == 2 and st_shndx == text_sec["idx"] and st_size > 0:
            if st_value % 4 != 0:
                raise AssertionError(f"{raw_elf_path.name}: function '{name}' not 4-byte aligned (0x{st_value:08x})")
            func_spans.append((name, st_value, st_size))
    for req in ("_pil_init", "_pil_fini", "pil_start"):
        if req not in syms:
            raise AssertionError(f"{raw_elf_path.name}: missing required PIL symbol '{req}'")
    check(syms["pil_start"] == ehdr["e_entry"], "e_entry must equal pil_start")
    func_spans.sort(key=lambda t: t[1])
    if not func_spans:
        raise AssertionError(f"{raw_elf_path.name}: no STT_FUNC spans found in .text")
    # Verify 100% of .text is covered by non-overlapping functions + <=3B zero align pads
    cursor = XTENSA_TEXT_VADDR
    for fname, fstart, fsize in func_spans:
        if fstart < cursor:
            raise AssertionError(f"Overlapping .text function span '{fname}' at 0x{fstart:08x}")
        gap = fstart - cursor
        if gap > 3:
            raise AssertionError(f"Unexpected {gap}B gap before '{fname}' at 0x{fstart:08x}")
        pad = text_bytes[cursor - XTENSA_TEXT_VADDR: fstart - XTENSA_TEXT_VADDR]
        if any(b != 0 for b in pad):
            raise AssertionError(f"Non-zero inter-function padding before '{fname}'")
        cursor = fstart + fsize
    tail_gap = (XTENSA_TEXT_VADDR + len(text_bytes)) - cursor
    if tail_gap > 3 or any(b != 0 for b in text_bytes[cursor - XTENSA_TEXT_VADDR:]):
        raise AssertionError(f"Unexpected trailing bytes after last function in .text (gap={tail_gap})")

    # Assemble data segment (.rodata, .data, .bss)
    data_secs = [sec_by_name[n] for n in (".rodata", ".data", ".bss") if n in sec_by_name and sec_by_name[n]["sh_size"] > 0]
    if not data_secs:
        raise AssertionError(f"{raw_elf_path.name}: empty data segment (.rodata/.data/.bss)")
    data_file_end = 0
    data_mem_end = 0
    for s in data_secs:
        check(s["sh_addr"] >= XTENSA_DATA_VADDR, 's["sh_addr"] >= XTENSA_DATA_VADDR')
        rel_end = (s["sh_addr"] - XTENSA_DATA_VADDR) + s["sh_size"]
        data_mem_end = max(data_mem_end, rel_end)
        if s["sh_type"] != ELF_SHT_NOBITS:
            data_file_end = max(data_file_end, rel_end)
    data_file_bytes = bytearray(data_file_end)
    for s in data_secs:
        if s["sh_type"] != ELF_SHT_NOBITS:
            rel = s["sh_addr"] - XTENSA_DATA_VADDR
            data_file_bytes[rel: rel + s["sh_size"]] = raw[s["sh_offset"]: s["sh_offset"] + s["sh_size"]]

    # Convert ld -q relocations into xtlib .rela.got
    rela_entries: list[tuple[int, int, int]] = []
    if ".rela.text" in sec_by_name:
        rsec = sec_by_name[".rela.text"]
        raw_rels = []
        for off in range(rsec["sh_offset"], rsec["sh_offset"] + rsec["sh_size"], 12):
            raw_rels.append(struct.unpack_from("<IIi", raw, off))
        raw_rels.sort(key=lambda t: t[0])

        pending_alt: dict[int, list[tuple[int, int]]] = defaultdict(list)
        for r_off, r_info, _r_add in raw_rels:
            r_type = r_info & 0xFF
            if r_type in (R_XTENSA_NONE, R_XTENSA_DIFF8, R_XTENSA_DIFF16, R_XTENSA_DIFF32):
                continue
            idx = r_off - XTENSA_TEXT_VADDR
            check(0 <= idx <= len(text_bytes) - 3, '0 <= idx <= len(text_bytes) - 3')
            b0, b1, b2 = text_bytes[idx], text_bytes[idx + 1], text_bytes[idx + 2]
            op0 = b0 & 0x0F
            reg = b0 >> 4
            imm16 = b1 | (b2 << 8)
            if r_type == R_XTENSA_SLOT0_ALT:
                if op0 != 0x04:
                    raise AssertionError(f"R_XTENSA_SLOT0_ALT on non-CONST16 at 0x{r_off:08x}")
                pending_alt[reg].append((r_off, imm16))
            elif r_type == R_XTENSA_SLOT0_OP:
                if op0 == 0x04:
                    if not pending_alt[reg]:
                        raise AssertionError(f"Unpaired CONST16 SLOT0_OP a{reg} at 0x{r_off:08x}")
                    alt_off, hi16 = pending_alt[reg].pop(0)
                    target = (hi16 << 16) | imm16
                    in_text = XTENSA_TEXT_VADDR <= target < XTENSA_TEXT_VADDR + len(text_bytes)
                    in_data = XTENSA_DATA_VADDR <= target < XTENSA_DATA_VADDR + data_mem_end
                    if not (in_text or in_data):
                        raise AssertionError(
                            f"CONST16 pair 0x{alt_off:08x}/0x{r_off:08x} resolved out of segment: 0x{target:08x}"
                        )
                    rela_entries.append((alt_off, R_XTENSA_SLOT0_ALT, target))
                    rela_entries.append((r_off, R_XTENSA_SLOT0_OP, target))
                # Non-CONST16 SLOT0_OP entries are PC-relative branches/calls already resolved by ld.
            else:
                raise AssertionError(f"Unsupported .rela.text reloc type {r_type} at 0x{r_off:08x}")
        if any(pending_alt.values()):
            raise AssertionError(f"Unpaired CONST16 SLOT0_ALT relocs remain: {dict(pending_alt)}")

    for rname in (".rela.rodata", ".rela.data"):
        if rname not in sec_by_name:
            continue
        rsec = sec_by_name[rname]
        for off in range(rsec["sh_offset"], rsec["sh_offset"] + rsec["sh_size"], 12):
            r_off, r_info, _r_add = struct.unpack_from("<IIi", raw, off)
            r_type = r_info & 0xFF
            if r_type == R_XTENSA_NONE:
                continue
            if r_type != R_XTENSA_32:
                raise AssertionError(f"Unsupported {rname} reloc type {r_type} at 0x{r_off:08x}")
            rel = r_off - XTENSA_DATA_VADDR
            check(0 <= rel <= len(data_file_bytes) - 4 and (r_off % 4) == 0,
                  f"{rname} reloc offset 0x{r_off:08x} outside PH[1] file data or unaligned")
            word = struct.unpack_from("<I", data_file_bytes, rel)[0]
            in_text = XTENSA_TEXT_VADDR <= word < XTENSA_TEXT_VADDR + len(text_bytes)
            in_data = XTENSA_DATA_VADDR <= word < XTENSA_DATA_VADDR + data_mem_end
            if not (in_text or in_data):
                raise AssertionError(f"{rname} pointer 0x{word:08x} at 0x{r_off:08x} outside segments")
            rela_entries.append((r_off, R_XTENSA_RELATIVE, 0))

    rela_entries.sort(key=lambda t: (t[0], t[1], t[2]))
    rela_bytes = b"".join(struct.pack("<III", ro, ri, ra) for ro, ri, ra in rela_entries)

    # Dynamic table layout at 0x03000000:
    #   +0x00: .dynamic (10 * 8 = 0x50 bytes, exact multiple of 8, zero DT_TEXTREL/DT_NEEDED)
    #   +0x50: .dynstr  (1 byte NUL)
    #   +0x54: .rela.got (4-byte aligned, len(rela_bytes))
    dyn_entries_cnt = 10
    dyn_size = dyn_entries_cnt * 8  # 0x50
    dynstr_delta = dyn_size         # 0x50
    rela_delta = align_up(dynstr_delta + 1, 4)  # 0x54
    got_loc_vaddr = XTENSA_DYN_VADDR + rela_delta + len(rela_bytes)

    dyn_entries = [
        (ELF_DT_INIT, syms["_pil_init"]),
        (ELF_DT_FINI, syms["_pil_fini"]),
        (ELF_DT_STRTAB, XTENSA_DYN_VADDR + dynstr_delta),
        (ELF_DT_STRSZ, 1),
        (ELF_DT_RELA, XTENSA_DYN_VADDR + rela_delta),
        (ELF_DT_RELASZ, len(rela_bytes)),
        (ELF_DT_RELAENT, 12),
        (ELF_DT_XTENSA_GOT_LOC_OFF, got_loc_vaddr),
        (ELF_DT_XTENSA_GOT_LOC_SZ, 0),
        (ELF_DT_NULL, 0),
    ]
    dyn_bytes = b"".join(struct.pack("<II", t, v) for t, v in dyn_entries)
    dyn_meta_blob = dyn_bytes + b"\x00" + (b"\x00" * (rela_delta - dynstr_delta - 1)) + rela_bytes

    # File offsets (all PT_LOAD aligned to 0x80 so vaddr % 0x80 == offset % 0x80 == 0)
    # ELF32 header (52) + 4 PHDRs (128) = 180 (0xB4) -> align up to 0x100
    phoff = 52
    phnum = 4
    text_foff = 0x100
    data_foff = align_up(text_foff + len(text_bytes), XTENSA_SEG_ALIGN)
    dyn_foff = align_up(data_foff + len(data_file_bytes), XTENSA_SEG_ALIGN)
    shstr_foff = dyn_foff + len(dyn_meta_blob)

    # Build section header string table & section list
    shstr = bytearray(b"\x00")

    def add_shname(s: str) -> int:
        pos = len(shstr)
        shstr.extend(s.encode("ascii") + b"\x00")
        return pos

    sec_specs = [
        # [0] NULL
        (0, ELF_SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
        # [1] .text
        (add_shname(".text"), ELF_SHT_PROGBITS, ELF_SHF_ALLOC | ELF_SHF_EXECINSTR,
         XTENSA_TEXT_VADDR, text_foff, len(text_bytes), 0, 0, XTENSA_SEG_ALIGN, 0),
    ]
    for s in data_secs:
        s_off = data_foff + (s["sh_addr"] - XTENSA_DATA_VADDR) if s["sh_type"] != ELF_SHT_NOBITS else data_foff + len(data_file_bytes)
        sec_specs.append((
            add_shname(s["name"]), s["sh_type"], s["sh_flags"],
            s["sh_addr"], s_off, s["sh_size"], 0, 0, s["sh_addralign"], 0,
        ))
    dyn_idx = len(sec_specs)
    dynstr_idx = dyn_idx + 1
    sec_specs.append((
        add_shname(".dynamic"), ELF_SHT_DYNAMIC, ELF_SHF_ALLOC | ELF_SHF_WRITE,
        XTENSA_DYN_VADDR, dyn_foff, dyn_size, dynstr_idx, 0, 4, 8,
    ))
    sec_specs.append((
        add_shname(".dynstr"), ELF_SHT_STRTAB, ELF_SHF_ALLOC,
        XTENSA_DYN_VADDR + dynstr_delta, dyn_foff + dynstr_delta, 1, 0, 0, 1, 0,
    ))
    sec_specs.append((
        add_shname(".rela.got"), ELF_SHT_RELA, ELF_SHF_ALLOC,
        XTENSA_DYN_VADDR + rela_delta, dyn_foff + rela_delta, len(rela_bytes), 0, 0, 4, 12,
    ))
    shstr_idx = len(sec_specs)
    shstr_name_off = add_shname(".shstrtab")
    sec_specs.append((
        shstr_name_off, ELF_SHT_STRTAB, 0, 0, shstr_foff, len(shstr), 0, 0, 1, 0,
    ))

    shoff = align_up(shstr_foff + len(shstr), 4)
    total_len = shoff + len(sec_specs) * 40
    out = bytearray(total_len)

    # ELF32 header
    ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIIIIIHHHHHH", out, 0,
        ident, 2, 94, 1, syms["pil_start"], phoff, shoff, ehdr["e_flags"],
        52, 32, phnum, 40, len(sec_specs), shstr_idx,
    )

    # 4 Program Headers matching XRING O1 stock sram.bin validate_dynamic_splitload
    # (0x1019553a..0x101955bb) & xtlib_get_dyn_info DT_RELA (0x10195ce8..0x10195d0c).
    ph_specs = [
        (ELF_PT_LOAD, text_foff, XTENSA_TEXT_VADDR, XTENSA_TEXT_VADDR,
         len(text_bytes), len(text_bytes), ELF_PF_R | ELF_PF_X, XTENSA_SEG_ALIGN),
        (ELF_PT_LOAD, data_foff, XTENSA_DATA_VADDR, XTENSA_DATA_VADDR,
         len(data_file_bytes), data_mem_end, ELF_PF_R | ELF_PF_W | ELF_PF_X, XTENSA_SEG_ALIGN),
        (ELF_PT_LOAD, dyn_foff, XTENSA_DYN_VADDR, XTENSA_DYN_VADDR,
         len(dyn_meta_blob), len(dyn_meta_blob), ELF_PF_W | ELF_PF_X, XTENSA_SEG_ALIGN),
        (ELF_PT_DYNAMIC, dyn_foff, XTENSA_DYN_VADDR, XTENSA_DYN_VADDR,
         dyn_size, dyn_size, ELF_PF_R | ELF_PF_W, 4),
    ]
    for i, ph in enumerate(ph_specs):
        struct.pack_into("<IIIIIIII", out, phoff + i * 32, *ph)

    # Segment payloads + .shstrtab
    out[text_foff: text_foff + len(text_bytes)] = text_bytes
    out[data_foff: data_foff + len(data_file_bytes)] = data_file_bytes
    out[dyn_foff: dyn_foff + len(dyn_meta_blob)] = dyn_meta_blob
    out[shstr_foff: shstr_foff + len(shstr)] = shstr

    # Section Headers
    for i, sh in enumerate(sec_specs):
        struct.pack_into("<IIIIIIIIII", out, shoff + i * 40, *sh)

    elf_bytes = bytes(out)
    sim_info = _verify_xtlib_relocation_simulation(elf_bytes)
    sim_info["func_spans"] = [
        {"name": n, "addr": a, "size": sz} for n, a, sz in func_spans
    ]
    out_elf_path.write_bytes(elf_bytes)
    return sim_info


def audit_xtensa_elf_security(
    elf_path: Path, xtensa_gcc: Path, llvm_bin: Path, func_spans: list[dict], env: dict[str, str]
) -> dict:
    readelf = llvm_bin / "llvm-readelf"
    objdump = xtensa_gcc.parent / "xtensa-xring-vdsp-objdump"
    if not objdump.is_file():
        objdump = xtensa_gcc.parent / "xtensa-elf-objdump"

    hdr = run_cmd([readelf, "-h", elf_path], env)
    phdr = run_cmd([readelf, "-Wl", elf_path], env)
    dyn = run_cmd([readelf, "-Wd", elf_path], env)
    raw = elf_path.read_bytes()

    for label, text in (("header", hdr), ("phdr", phdr), ("dynamic", dyn)):
        if "warning:" in text.lower():
            raise AssertionError(f"{elf_path.name}: llvm-readelf {label} emitted warning:\n{text}")
    if "ELF32" not in hdr or "Tensilica Xtensa" not in hdr:
        raise AssertionError(f"{elf_path.name}: not an ELF32 EM_XTENSA image")
    if "0x300" not in hdr:
        raise AssertionError(f"{elf_path.name}: missing expected Xtensa e_flags 0x300")
    if "TEXTREL" in dyn:
        raise AssertionError(f"{elf_path.name}: forbidden TEXTREL")
    # Enforce exact stock sram.bin xtlib 4-PHDR flags (PH[0]=R E, PH[1]=RWE, PH[2]=WE, PH[3]=DYNAMIC RW)
    wx_lines = [ln for ln in phdr.splitlines() if re.search(r"\bR?WE\b", ln)]
    if len(wx_lines) != 2 or "RWE" not in wx_lines[0] or " WE " not in f" {wx_lines[1]} ":
        raise AssertionError(f"{elf_path.name}: unexpected sram.bin xtlib PHDR flags:\n{phdr}")
    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    if needed:
        raise AssertionError(f"{elf_path.name}: forbidden DT_NEEDED={needed}")
    for pat in HOST_HOME_BYTES:
        if pat in raw:
            raise AssertionError(f"{elf_path.name}: leaked host home path")

    # Strict scalar instruction whitelist audit covering 100% of .text functions
    insn_count = 0
    entry_count = 0
    retw_count = 0
    const16_count = 0
    div32_count = 0
    mul32_count = 0
    mnemonics_seen: set[str] = set()
    for fn in func_spans:
        fstart = int(fn["addr"])
        fstop = fstart + int(fn["size"])
        dis = run_cmd([
            objdump, "-d",
            f"--start-address={hex(fstart)}",
            f"--stop-address={hex(fstop)}",
            elf_path,
        ], env)
        fn_insns = 0
        for ln in dis.splitlines():
            m = DISASM_LINE_RE.match(ln)
            if not m:
                continue
            _addr_hex, _raw_hex, mnem, _ops = m.groups()
            if mnem.startswith("{") or "{" in ln or "}" in ln:
                raise AssertionError(f"{elf_path.name} ({fn['name']}): forbidden FLIX bundle: {ln}")
            if mnem not in XTENSA_SCALAR_WHITELIST:
                raise AssertionError(
                    f"{elf_path.name} ({fn['name']}): disallowed Xtensa instruction '{mnem}': {ln}"
                )
            fn_insns += 1
            insn_count += 1
            mnemonics_seen.add(mnem)
            if mnem == "entry":
                entry_count += 1
            elif mnem in ("retw", "retw.n"):
                retw_count += 1
            elif mnem == "const16":
                const16_count += 1
            elif mnem in ("quos", "quou", "rems", "remu"):
                div32_count += 1
            elif mnem == "mull":
                mul32_count += 1
        if fn_insns == 0:
            raise AssertionError(f"{elf_path.name}: function '{fn['name']}' decoded 0 instructions")

    if entry_count < len(func_spans) or retw_count < len(func_spans) or const16_count == 0:
        raise AssertionError(
            f"{elf_path.name}: missing required Windowed/CONST16 instructions "
            f"(funcs={len(func_spans)}, entry={entry_count}, retw={retw_count}, const16={const16_count})"
        )
    if "l32r" in mnemonics_seen:
        raise AssertionError(f"{elf_path.name}: forbidden l32r instruction emitted")

    return {
        "dt_needed": [],
        "textrel": 0,
        "rwx_phdr_xtlib": 2,
        "wx_sections": 0,
        "elf_flags": "0x300",
        "sram_xtlib_4phdr_compat": True,
        "functions_audited": len(func_spans),
        "insn_count": insn_count,
        "entry_insns": entry_count,
        "retw_insns": retw_count,
        "const16_insns": const16_count,
        "mul32_insns": mul32_count,
        "div32_insns": div32_count,
        "l32r_insns": 0,
        "disasm_whitelist_pass": True,
    }


def audit_plugin_elf_security(
    so_path: Path, arch: str, is_ohos: bool, llvm_bin: Path, env: dict[str, str]
) -> dict:
    readelf = llvm_bin / "llvm-readelf"
    objdump = llvm_bin / "llvm-objdump"
    hdr = run_cmd([readelf, "-h", so_path], env)
    phdr = run_cmd([readelf, "-Wl", so_path], env)
    dyn = run_cmd([readelf, "-Wd", so_path], env)
    notes = run_cmd([readelf, "-n", so_path], env)
    syms = run_cmd([readelf, "--dyn-syms", so_path], env)
    raw = so_path.read_bytes()

    exp_arch = "AArch64" if arch == "aarch64" else "X86-64"
    if exp_arch not in hdr:
        raise AssertionError(f"{so_path.name}: expected arch '{exp_arch}' not found")
    if "TEXTREL" in dyn:
        raise AssertionError(f"{so_path.name}: forbidden TEXTREL")
    if [ln for ln in phdr.splitlines() if re.search(r"\bR?WE\b", ln)]:
        raise AssertionError(f"{so_path.name}: forbidden W+X (RWE/WE) segment")
    if "GNU_RELRO" not in phdr:
        raise AssertionError(f"{so_path.name}: missing GNU_RELRO")
    if not any(BIND_NOW_LINE_RE.search(ln) and BIND_NOW_WORD_RE.search(ln) for ln in dyn.splitlines()):
        raise AssertionError(f"{so_path.name}: missing BIND_NOW / FLAGS_1 NOW")
    if "NT_GNU_BUILD_ID" in notes:
        raise AssertionError(f"{so_path.name}: unexpected GNU build-id")
    for pat in HOST_HOME_BYTES:
        if pat in raw:
            raise AssertionError(f"{so_path.name}: leaked host home path")
    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    if needed:
        raise AssertionError(f"{so_path.name}: freestanding plugin must have DT_NEEDED=[], got {needed}")
    allowed_linker = {"_init", "_fini", "__bss_start", "_edata", "_end"}
    expected_exports = {"xring_vdsp_plugin_get_desc", "xring_vdsp_plugin_exec"}
    seen_exports: set[str] = set()
    for ln in syms.splitlines():
        parts = ln.split()
        if len(parts) >= 8:
            sname = parts[7].split("@")[0]
            if parts[6] == "UND":
                raise AssertionError(f"{so_path.name}: forbidden undefined symbol '{sname}' in freestanding plugin")
            if parts[4] in {"GLOBAL", "WEAK"}:
                if sname in expected_exports:
                    seen_exports.add(sname)
                elif sname not in allowed_linker:
                    raise AssertionError(f"{so_path.name}: unexpected exported plugin symbol '{sname}'")
    if seen_exports != expected_exports:
        raise AssertionError(f"{so_path.name}: missing plugin ABI exports (got {sorted(seen_exports)})")

    bti_insns = 0
    pac_insns = 0
    if is_ohos:
        dis = run_cmd([objdump, "-d", so_path], env)
        bti_insns = len(re.findall(r"\bbti\b", dis))
        pac_insns = len(re.findall(r"\b(paciasp|autiasp|pacibsp|autibsp|paciaz|autiaz)\b", dis))
        bti_note = bool(re.search(r"\bBTI\b", notes))
        pac_note = bool(re.search(r"\bPAC\b", notes))
        if not (bti_note and pac_note and bti_insns > 0 and pac_insns > 0):
            raise AssertionError(
                f"{so_path.name}: OHOS plugin BTI/PAC check failed "
                f"(bti_note={bti_note}, pac_note={pac_note}, bti={bti_insns}, pac={pac_insns})"
            )
    return {
        "dt_needed": needed,
        "full_relro": True,
        "bind_now": True,
        "textrel": 0,
        "rwx": 0,
        "bti_insns": bti_insns,
        "pac_insns": pac_insns,
    }


def build_round(
    tpl_dir: Path,
    rd: Path,
    llvm_root: Path,
    xtensa_gcc: Path | None,
) -> tuple[dict[str, tuple[Path, str, str, list[str]]], dict[str, dict]]:
    inc = tpl_dir / "include"
    llvm_bin = llvm_root / "bin"
    clang_ohos = llvm_bin / "clang"
    strip = llvm_bin / "llvm-strip"
    clang_inc = next((llvm_root / "lib/clang").glob("*/include"))
    env = det_env(rd / "tmp")
    out_d = rd / "out"
    out_d.mkdir(parents=True, exist_ok=True)

    pmaps = [
        f"-ffile-prefix-map={rd}=/vdsp_tpl_bld",
        f"-ffile-prefix-map={tpl_dir}=/vdsp_tpl_src",
        f"-ffile-prefix-map={Path.home()}=/vdsp_tpl_ext",
        f"-fdebug-prefix-map={rd}=/vdsp_tpl_bld",
        f"-fdebug-prefix-map={tpl_dir}=/vdsp_tpl_src",
        f"-fdebug-prefix-map={Path.home()}=/vdsp_tpl_ext",
        "-fno-ident", "-g0",
    ]
    built: dict[str, tuple[Path, str, str, list[str]]] = {}
    xtlib_sim: dict[str, dict] = {}

    xt_entry_obj: Path | None = None
    xt_ld = tpl_dir / "vdsp_plugin_xtensa.ld"
    xt_cflags = [
        "-std=c11", "-O2", "-ffreestanding", "-fno-builtin",
        "-mno-target-align",
        "-fno-tree-loop-distribute-patterns", "-fno-stack-protector",
        "-Wall", "-Wextra", "-Werror", "-fvisibility=hidden",
        "-ffunction-sections", "-fdata-sections",
        f"-I{inc}", *pmaps,
    ]
    if xtensa_gcc is not None:
        xt_entry_obj = out_d / "pil_entry_xtensa.o"
        run_cmd([
            xtensa_gcc, *xt_cflags,
            "-c", tpl_dir / "pil_entry_xtensa.c", "-o", xt_entry_obj,
        ], env)

    for pname, src_name, op_id, cap_flags, xt_direct in PLUGINS:
        src = tpl_dir / src_name

        # 1. ohos-aarch64 freestanding shared plugin (BTI+PAC, zero libc deps)
        o_obj = out_d / f"{pname}-ohos-aarch64.o"
        o_so = out_d / f"{pname}-ohos-aarch64.so"
        run_cmd([
            clang_ohos, "--target=aarch64-linux-ohos", "-std=c11", "-O2", "-ffreestanding",
            "-Wall", "-Wextra", "-Werror", "-fvisibility=hidden", "-fPIC",
            "-ffunction-sections", "-fdata-sections",
            "-mbranch-protection=pac-ret+leaf+b-key+bti", "-fno-emulated-tls",
            "-nostdinc", f"-isystem{clang_inc}", f"-I{inc}", *pmaps,
            "-c", src, "-o", o_obj,
        ], env)
        run_cmd([
            clang_ohos, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-shared",
            "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
            "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
            "-Wl,--build-id=none", o_obj, "-o", o_so,
        ], env)
        run_cmd([strip, "--strip-unneeded", o_so], env)
        built[o_so.name] = (o_so, "aarch64", op_id, cap_flags)

        # 2. linux-aarch64 freestanding shared plugin
        la_obj = out_d / f"{pname}-linux-aarch64.o"
        la_so = out_d / f"{pname}-linux-aarch64.so"
        run_cmd([
            "/usr/bin/aarch64-linux-gnu-gcc", "-std=c11", "-O2", "-ffreestanding",
            "-Wall", "-Wextra", "-Werror", "-fvisibility=hidden", "-fPIC",
            "-ffunction-sections", "-fdata-sections",
            f"-I{inc}", *pmaps, "-c", src, "-o", la_obj,
        ], env)
        run_cmd([
            "/usr/bin/aarch64-linux-gnu-gcc", "-nostdlib", "-shared",
            "-Wl,--gc-sections", "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack",
            "-Wl,--build-id=none", la_obj, "-o", la_so,
        ], env)
        run_cmd([strip, "--strip-unneeded", la_so], env)
        built[la_so.name] = (la_so, "aarch64", op_id, cap_flags)

        # 3. linux-x86_64 freestanding shared plugin
        lx_obj = out_d / f"{pname}-linux-x86_64.o"
        lx_so = out_d / f"{pname}-linux-x86_64.so"
        run_cmd([
            "/usr/bin/clang", "-std=c11", "-O2", "-ffreestanding",
            "-Wall", "-Wextra", "-Werror", "-fvisibility=hidden", "-fPIC",
            "-ffunction-sections", "-fdata-sections",
            f"-I{inc}", *pmaps, "-c", src, "-o", lx_obj,
        ], env)
        run_cmd([
            "/usr/bin/clang", "-nostdlib", "-shared",
            "-Wl,--gc-sections", "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack",
            "-Wl,--build-id=none", lx_obj, "-o", lx_so,
        ], env)
        run_cmd([strip, "--strip-unneeded", lx_so], env)
        built[lx_so.name] = (lx_so, "x86_64", op_id, cap_flags)

        # 4. xtensa (XRING O1 VDSP Vision Q8 scalar PIL ELF32)
        if xtensa_gcc is not None:
            xt_obj = out_d / f"{pname}-xtensa.o"
            xt_raw = out_d / f"{pname}-xtensa.raw.elf"
            xt_elf = out_d / f"{pname}-xtensa.elf"
            extra_defs = ["-DXRING_VDSP_PIL_DIRECT_ENTRY"] if xt_direct else []
            run_cmd([
                xtensa_gcc, *xt_cflags, *extra_defs,
                "-c", src, "-o", xt_obj,
            ], env)
            link_objs = [xt_obj] if xt_direct else [xt_entry_obj, xt_obj]
            run_cmd([
                xtensa_gcc, "-nostdlib", "-Wl,--gc-sections", "-Wl,-q",
                "-Wl,--build-id=none", "-T", xt_ld,
                *link_objs, "-o", xt_raw,
            ], env)
            xtlib_sim[xt_elf.name] = synthesize_xtlib_pil_elf(xt_raw, xt_elf)
            built[xt_elf.name] = (xt_elf, "xtensa", op_id, cap_flags)

    return built, xtlib_sim


def main() -> int:
    ap = argparse.ArgumentParser(description="Build and verify independent VDSP plugin templates.")
    ap.add_argument("--out-dir", required=True, help="Output directory (NVMe, outside git repo).")
    ap.add_argument("--cli", required=True, help="Path to host xring-vdsp-ctl executable.")
    ap.add_argument("--llvm-root", help="Path to LLVM 18+ toolchain root.")
    ap.add_argument("--xtensa-gcc", help="Optional explicit path to xtensa-xring-vdsp-gcc.")
    ap.add_argument(
        "--require-xtensa",
        action="store_true",
        help="Fail closed if Xtensa scalar toolchain cannot be detected.",
    )
    ap.add_argument("--work-dir", help="NVMe scratch directory.")
    args = ap.parse_args()

    tpl_dir = Path(__file__).resolve().parent
    out_dir = validate_publish_target(Path(args.out_dir))
    cli = Path(args.cli).resolve()
    llvm_root = (
        Path(args.llvm_root)
        if args.llvm_root
        else (Path.home() / "uniohos-toolchains/llvm")
    )
    work_base = (
        Path(args.work_dir).resolve()
        if args.work_dir
        else (tpl_dir.parent.parent / ".build_tmp/f2_plugins")
    )
    for p in (out_dir, work_base):
        ps = str(p)
        if ps == "/tmp" or ps.startswith("/tmp/") or ps == "/dev/shm" or ps.startswith("/dev/shm/"):
            raise SystemExit("Refusing RAM-backed /tmp or /dev/shm; use NVMe scratch.")

    work_base.mkdir(parents=True, exist_ok=True)

    xtensa_tc = detect_xtensa_toolchain(args.xtensa_gcc)
    if args.require_xtensa and xtensa_tc is None:
        raise RuntimeError("--require-xtensa specified, but no Xtensa toolchain was detected")
    td = Path(tempfile.mkdtemp(prefix="vdsp_tpl_", dir=str(work_base)))
    staging_dir: Path | None = None
    try:
        staging_dir = create_staging_dir(out_dir)
        # Unequal-length build paths enforce -ffile-prefix-map / -fdebug-prefix-map determinism
        r1, sim1 = build_round(tpl_dir, td / "r1", llvm_root, xtensa_tc)
        r2, sim2 = build_round(tpl_dir, td / "r2_unequal_repro_path", llvm_root, xtensa_tc)
        env = det_env(td / "env_check")

        artifacts: dict[str, dict] = {}
        for name, (p1, arch, op_id, cap_flags) in r1.items():
            p2 = r2[name][0]
            h1, h2 = sha256_file(p1), sha256_file(p2)
            if h1 != h2:
                raise AssertionError(f"Plugin template R1 != R2 for {name}: {h1} vs {h2}")

            dst_bin = staging_dir / name
            shutil.copy2(p2, dst_bin)
            if arch == "xtensa":
                check(xtensa_tc is not None, 'xtensa_tc is not None')
                sim_meta = dict(sim2[name])
                func_spans = sim_meta.pop("func_spans")
                elf_sec = audit_xtensa_elf_security(
                    dst_bin, xtensa_tc, llvm_root / "bin", func_spans, env
                )
                elf_sec["xtlib_reloc_sim"] = sim_meta
            else:
                elf_sec = audit_plugin_elf_security(
                    dst_bin, arch, "-ohos-" in name, llvm_root / "bin", env
                )
            if arch == "xtensa":
                elf_chk = json.loads(
                    run_cmd([
                        cli, "plugin-check", "--in", dst_bin, "--arch", arch,
                        "--xtensa-xtlib-compat", "--json",
                    ], env)
                )
                if (
                    not elf_chk.get("valid")
                    or not elf_chk.get("sram_xtlib_compat")
                    or elf_chk.get("wx_segs") != 2
                ):
                    raise AssertionError(f"Xtensa PIL ELF check failed for {name}: {elf_chk}")
            else:
                elf_chk = json.loads(
                    run_cmd([cli, "plugin-check", "--in", dst_bin, "--arch", arch, "--json"], env)
                )
                if not elf_chk.get("valid") or elf_chk.get("wx_segs") != 0:
                    raise AssertionError(f"Plugin ELF check failed for {name}: {elf_chk}")

            pkg_name = (name[:-4] + ".xvdp") if name.endswith(".elf") else name.replace(".so", ".xvdp")
            dst_pkg = staging_dir / pkg_name
            base_id = name.split("-")[0]
            pack_extra = ["--xtensa-xtlib-compat"] if arch == "xtensa" else []
            # Verify XVDP packaging itself is R1 == R2 bit-exact
            pkg_r1 = td / "pkg_r1" / pkg_name
            pkg_r2 = td / "pkg_r2" / pkg_name
            pkg_r1.parent.mkdir(parents=True, exist_ok=True)
            pkg_r2.parent.mkdir(parents=True, exist_ok=True)
            run_cmd([
                cli, "plugin-pack", "--in", p1, "--out", pkg_r1,
                "--op-id", op_id, "--name", base_id, "--arch", arch,
                *cap_flags, *pack_extra, "--json",
            ], env)
            run_cmd([
                cli, "plugin-pack", "--in", dst_bin, "--out", pkg_r2,
                "--op-id", op_id, "--name", base_id, "--arch", arch,
                *cap_flags, *pack_extra, "--json",
            ], env)
            pkg_h1, pkg_h2 = sha256_file(pkg_r1), sha256_file(pkg_r2)
            if pkg_h1 != pkg_h2:
                raise AssertionError(f"Plugin XVDP R1 != R2 for {pkg_name}: {pkg_h1} vs {pkg_h2}")
            shutil.copy2(pkg_r2, dst_pkg)

            pkg_chk = json.loads(
                run_cmd([cli, "plugin-check", "--in", dst_pkg, "--arch", arch, "--json"], env)
            )
            if not pkg_chk.get("valid") or not pkg_chk.get("header_crc_ok") or not pkg_chk.get("elf_crc_ok"):
                raise AssertionError(f"Plugin XVDP check failed for {pkg_name}: {pkg_chk}")

            artifacts[name] = {
                "arch": arch,
                "r1_eq_r2": True,
                "so_bytes": dst_bin.stat().st_size,
                "so_sha256": h2,
                "pkg_name": pkg_name,
                "pkg_bytes": dst_pkg.stat().st_size,
                "pkg_sha256": pkg_h2,
                "op_id": op_id,
                "wx_segs": elf_chk["wx_segs"],
                "mmio_clean": elf_chk["mmio_clean"],
                "elf_security": elf_sec,
            }

        targets = ["ohos-aarch64", "linux-aarch64", "linux-x86_64"]
        if xtensa_tc is not None:
            targets.append("xtensa")

        manifest_files: dict[str, str] = {}
        for name in sorted(artifacts.keys()):
            arep = artifacts[name]
            manifest_files[name] = arep["so_sha256"]
            manifest_files[arep["pkg_name"]] = arep["pkg_sha256"]

        sums_path = staging_dir / "SHA256SUMS.plugins"
        sums_lines = [f"{manifest_files[k]}  {k}" for k in sorted(manifest_files.keys())]
        sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
        proc_chk = subprocess.run(
            ["sha256sum", "-c", "--quiet", sums_path.name],
            cwd=str(staging_dir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if proc_chk.returncode != 0:
            raise AssertionError(f"SHA256SUMS.plugins verification failed:\n{proc_chk.stdout}")

        plugin_manifest = {
            "schema_version": 1,
            "passed": True,
            "xtensa_toolchain": sanitize_host_path(str(xtensa_tc)) if xtensa_tc else "XTENSA_TC=NOT_INSTALLED",
            "xtensa_built": xtensa_tc is not None,
            "cross_targets_built": targets,
            "expected_plugins": [p[0] for p in PLUGINS],
            "plugins_verified": len(artifacts),
            "sha256sums_file": sums_path.name,
            "files": manifest_files,
            "artifacts": artifacts,
        }
        manifest_path = staging_dir / "PLUGIN-MANIFEST.json"
        manifest_path.write_text(json.dumps(plugin_manifest, indent=2) + "\n", encoding="utf-8")
        manifest_sha256 = sha256_file(manifest_path)

        verify_dir_manifest_exact(
            staging_dir,
            manifest_files,
            allowed_unhashed={manifest_path.name, sums_path.name},
            label="vdsp_plugin_templates_staging",
        )

        report = {
            "passed": True,
            "xtensa_toolchain": plugin_manifest["xtensa_toolchain"],
            "xtensa_built": plugin_manifest["xtensa_built"],
            "cross_targets_built": targets,
            "expected_plugins": plugin_manifest["expected_plugins"],
            "plugins_verified": len(artifacts),
            "manifest_file": manifest_path.name,
            "manifest_sha256": manifest_sha256,
            "sha256sums_file": sums_path.name,
            "artifacts": artifacts,
        }
        atomic_publish_dir(staging_dir, out_dir)
        staging_dir = None
        print(json.dumps(report, indent=2))
        return 0
    finally:
        cleanup_staging_dir(staging_dir)
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())
