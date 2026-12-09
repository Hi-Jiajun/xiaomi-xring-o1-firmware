**English** | [简体中文](VDSP-XRP-PLUGIN-PROTOCOL.zh-CN.md)

# XRING O1 VDSP (Xtensa) XRP Plugin & 8x8 Tile 3D LUT Protocol Specification

This document specifies the hardware boundary, memory map, XRP command-queue wire contract, independent open plugin packaging contract, and 8x8 Tile `64x64x64` Square 3D LUT interchange specification for the Xiaomi XRING O1 Cadence Xtensa VDSP subsystem.

Every technical statement is explicitly tagged by evidence provenance:

- **[VERIFIED: XRING OSS Kernel]** -- verified directly against the open-source XRING O1 Linux kernel drivers (`drivers/hpc/xrp/{xrp_boot.c,xrp_atf.c,xrp_task.c,xrp_heap_map.c,xrp_internal.h,xrp_kernel_defs.h,xrp_kernel_dsp_interface.h}`, `platform/O1/common/smc_id/bl31_smc_id.h`, and `O1_hpc.dtsi`).
- **[VERIFIED: Local Read-Only Stock Metadata]** -- verified purely from read-only header/size/section inspection of locally extracted on-device stock images (zero vendor bytes, instructions, or LUT coefficients copied into this repository).
- **[INDEPENDENT: `xiaomi-xring-o1-firmware`]** -- original Apache-2.0 OR MIT containers, validators, and numeric reference algorithms implemented in `vdsp-xrp/`.

---

## 1. Coexistence Principle: Stock Base Firmware + Open Pluggable Algorithms

The XRING O1 VDSP runs on plaintext, unsigned Tier 1 base firmware images loaded from the read-only vendor partition:

| Base Image | Load Target | Stock Size [Local RO Metadata] | Kernel Load Path [VERIFIED: XRING OSS Kernel] |
| :--- | :--- | :---: | :--- |
| `sram.bin` | `VDSP_SRAM_ADDR = 0x10000000` (max `2 MiB`) | `1,743,108 B` | `xrp_boot.c`: `DDR_SYSRAM` via `system-uncached` DMA-BUF + `npu_smmu` |
| `srom0.bin` | `VDSP_SROM_ADDR = 0x50000000` (max `3 MiB`) | `692 B` | `xrp_boot.c`: `DDR_SYSROM` via `system-uncached` DMA-BUF + `npu_smmu` |
| `dram0.bin` | `VDSP_BOOT_ADDR = 0xE9200000` | `12,880 B` | `xrp_boot.c`: `NON_DDR` via `ioremap` + `memcpy_toio` |

**Coexistence Contract (`F-2`)**:

1. **Preserve Stock Base Firmware**: Daily-driver devices retain the read-only stock `{sram,srom0,dram0}.bin` and existing stock VDSP algorithms untouched.
2. **Additive Open Plugins**: Open-source algorithms (such as custom 3D LUT color grading, bilateral/edge-preserving denoise, and image enhancement kernels) are built as independent loadable plugin modules verified by `libxring_vdsp_xrp` and loaded alongside stock plugins.
3. **Zero Namespace Collision [INDEPENDENT]**: All open-source plugin operation IDs MUST use the upper half **`op_id >= 0x80000000`** (`0x80000000..0xFFFFFFFE`; `0xFFFFFFFF` reserved as invalid), avoiding collision with stock numeric `op_id` assignments.
4. **Zero EL2 / L2 / TEE Touch**: Open plugin workflows interact strictly with unprivileged XRP queues (`/dev/xvp_queue`) and the kernel-managed `hpc_xrp_hw_boot` power/reset transitions. BL2, BL31, XHEE, MiTEE `.ta`, and GPT partitions are never touched.

---

## 2. `hpc_xrp_hw_boot` Power, Reset, and SMMU Safety Boundary [VERIFIED: XRING OSS Kernel]

### 2.1 BL31 SMC Function IDs (`BL31_HPC_GROUP = 0x04`, `OEM_BASE = 0xC3`)

From `bl31_smc_id.h` and `xrp_atf.c`:

| Macro | FID (`SMC64` OEM) | Role |
| :--- | :---: | :--- |
| `FID_BL31_HPC_XRP_PWON` | `0xC3000400` | Power on VDSP domain (when `XRP_BOOT_FROM_ATF` enabled) |
| `FID_BL31_HPC_XRP_PWOFF` | `0xC3000401` | Power off VDSP domain |
| `FID_BL31_HPC_XRP_DISRESET` | `0xC3000402` | De-assert VDSP core reset (while kept halted) |
| `FID_BL31_HPC_XRP_RESET` | `0xC3000403` | Assert VDSP core reset before SMMU/power teardown |
| `FID_BL31_HPC_XRP_HALT` | `0xC3000404` | Assert Xtensa `RunStall` halt signal |
| `FID_BL31_HPC_XRP_RELEASE` | `0xC3000405` | Release `RunStall` so VDSP starts executing at boot vector |
| `FID_BL31_HPC_XRP_READREG` | `0xC3000406` | Read VDSP exception diagnostic registers (`xrp_mdr.c`) |

### 2.2 Strict Power-On / Power-Off Sequence

Verified from `xrp_task.c:xrp_poweron_map_on_process()` and `xrp_boot.c`:

1. **Power-On**:
   - Enable `npu_subsys` and `npu_vdsp` regulators (or `FID_BL31_HPC_XRP_PWON`), guarded by single-boot atomic counter `xbdev->power`.
   - Power on `npu_smmu` TCU and both VDSP TBUs (`npu_smmu_tbu8`, `npu_smmu_tbu9`, Stream IDs `0x0d` / `0x13` in `O1_hpc.dtsi`).
   - Assert core halt (`HALT`), then de-assert reset (`DISRESET`).
   - Allocate uncached DMA-BUF regions and map `VDSP_SRAM` (`0x10000000`, `2 MiB`), `VDSP_SROM` (`0x50000000`, `3 MiB`), `VDSP_COMM` (`0x10200000`), and `VDSP_MDR` (`0x102B0000`) into the VDSP SMMU domain (`limit-4g`, 32-bit IOVA).
   - Load `sram.bin`, `srom0.bin`, and `dram0.bin` (`ioremap(0xE9200000)`).
   - Release core stall (`RELEASE`).
   - Poll handshake word `struct xrp_shakehand_cmd` at `VDSP_COMM + 0x2000` (`SHAKEHAND_OFFSET`) until `vdsp_status == VDSP_BEGIN_WAITI (0x3)` before transmitting any mailbox doorbell.
2. **Power-Off**:
   - Drain/cancel priority queues and unmap user DMA-BUFs.
   - Assert core reset (`RESET`).
   - Power off `npu_smmu_tbu8`, `npu_smmu_tbu9`, then `npu_smmu` TCU.
   - Disable `npu_vdsp` and `npu_subsys` regulators (or `FID_BL31_HPC_XRP_PWOFF`).

Any plugin or host tool attempting to bypass SMMU isolation or access raw physical MMIO (`0xE9000000..0xE9FFFFFF`) violates this safety boundary and MUST be rejected fail-closed.

---

## 3. VDSP 32-Bit IOVA Address Map & Forbidden Regions [VERIFIED: XRING OSS Kernel]

All VDSP memory accesses are constrained to 32-bit IOVA (`limit-4g`) behind `npu_smmu_tbu8/tbu9`.

### 3.1 Fixed Reserved / Hardware Regions (Forbidden for Plugin Static Placement)

| Start IOVA | End IOVA (Inclusive) | Size | Ownership / Reason |
| :---: | :---: | :---: | :--- |
| `0x00000000` | `0x00000FFF` | `4 KiB` | Null-page guard |
| `0x10000000` | `0x102FFFFF` | `3 MiB` | Stock `VDSP_SRAM` (`0x10000000`, `2 MiB`), `VDSP_COMM` (`0x10200000`), `VDSP_MDR` (`0x102B0000`), DTS `iova-reserve` |
| `0x50000000` | `0x50FFFFFF` | `16 MiB` | Stock `VDSP_SROM` (`0x50000000`, `3 MiB`), DTS `iova-reserve` |
| `0x80000000` | `0x80000FFF` | `4 KiB` | DTS `iova-reserve` guard |
| `0xD0000000` | `0xD0FFFFFF` | `16 MiB` | DTS `iova-reserve` lower window (full DTS reserve covers `0xD0000000..0xFFFFFFFF`) |
| `0xE9000000` | `0xE9FFFFFF` | `16 MiB` | SoC HPC/VDSP MMIO registers (`hpc@E9000000`, `VDSP_BOOT_ADDR=0xE9200000`, `hpc_mbox@E9626000`) |

### 3.2 Dynamic `gen_pool` Allocatable Windows (`xrp_task.c:add_address_ranges_to_pool`)

Verified from `xrp_task.c:2275-2288` (`ALIGN_SIZE_TO_4K(size) = (size) & ~0xFFF`, rounding **down** to 4 KiB granularity):

1. `0x00001000 .. 0x0FFFFFFF` (note: Cadence `xt_lib_load` dynamic plugins place logical segments at `0x01000000` `.text`, `0x02000000` `.data/.bss`, `0x03000000` `.dynamic/.rela.got`, safely inside this window)
2. `0x10300000 .. 0x1FFBFFFF`
3. `0x20000000 .. 0x3FFBFFFF`
4. `0x40000000 .. 0x4FFFFFFF`
5. `0x51000000 .. 0x5FFBFFFF`
6. `0x60000000 .. 0x7FFBFFFF`
7. `0x80001000 .. 0x9FFBFFFF` (excluding DTS `0x80000000..0x80000FFF` reserve)
8. `0xA0000000 .. 0xBFEFFFFF`
9. `0xC0000000 .. 0xCFFFFFFF`

Note: Although `xrp_task.c` registers three upper ranges above `0xD1000000` (`0xD1000000..0xDFFBFFFF`, `0xE0000000..0xE8FFFFFF`, `0xEA000000..0xFFFBFFFF`), `O1_hpc.dtsi` reserves `0xD0000000..0xFFFFFFFF` and `0xE9000000..0xE9FFFFFF` is the HPC MMIO aperture. `libxring_vdsp_xrp` enforces the stricter intersection and rejects any plugin segment or DMA descriptor overlapping `0xD0000000..0xFFFFFFFF` or `0xE9000000..0xE9FFFFFF`.

---

## 4. XRP Command Queue & Mailbox Wire Contract [VERIFIED: XRING OSS Kernel]

### 4.1 `/dev/xvp_queue` IOCTLs and Limits (`xrp_kernel_defs.h`, `xrp_task.c`)

- Device node: `/dev/xvp_queue` (`compatible = "xring,vdsp-task-queue"`).
- Priority queues: `4` queues, `priority in [0, 3]` (higher index serviced first; real-silicon verified via `probe-dev` on XRING O1: `major=10, minor=282`, `unmap_noop_rc=0`, `cancel_bounds_rc=-22`, `detected_queues=4`, `max_priority=3`, `/dev/xrp-mdr` `POWEROFF(1)`, symmetric `power_atomic == 0` on close).
- IOCTLs (exact LP64 encodings verified against `xrp_kernel_defs.h`, `xrp_task.c`, and OS4 `hpc_xrp_task.ko`):
  - `XRP_IOCTL_ENQUEUE` = `_IOWR('X', 1, struct xrp_task_info_l)` (`0xCDF85801`, `3576 B`) -- mutating task submission
  - `XRP_IOCTL_CANCEL`  = `_IOWR('X', 2, struct xrp_task_cancel)` (`0xC00C5802`, `12 B`) -- non-destructive bounds/queue-count probe when called with sentinel `msg_id=0`
  - `XRP_IOCTL_WAIT`    = `_IOWR('X', 3, struct xrp_task_info_l)` (`0xCDF85803`, `3576 B`) -- task completion wait
  - `VDSP_IOCTL_MAP`    = `_IOWR('X', 4, struct vdsp_memmap_info)` (`0xC0185804`, `24 B`) -- DMA-BUF map
  - `VDSP_IOCTL_UNMAP`  = `_IOWR('X', 5, struct vdsp_memmap_info)` (`0xC0185805`, `24 B`) -- zero-mutation ABI/exception handshake when called with `fd=-1, size=0`
- Optional debug companion node `/dev/xrp-mdr` (`xrp_mdr.c`, present only when `SWITCH_HMDR` is enabled):
  - `VDSP_QUERY_STATUS` = `_IOWR('V', 2, uint64_t)` (`0xC0085602`, `8 B`) -- read-only VDSP power/work state (`0=DEFAULT`, `1=POWEROFF`, `2=WORK`, `3=IDLE`, `4=HANG`).
- Non-destructive userspace probing (`xring-vdsp-ctl probe-dev --dev /dev/xvp_queue [--mock] [--json]`):
  - Verifies parent directories and leaf node via `O_PATH | O_NOFOLLOW` + `fstat` (`S_ISCHR`, `major:minor`, permissions) before reopening the pinned inode (`O_RDWR | O_CLOEXEC | O_NONBLOCK`), refusing symlinks (`-ELOOP`), directories (`-EISDIR`), regular files/FIFOs (`-ENODEV`), and non-VDSP char devices (`-ENOTTY`) Fail-Closed.
  - Executes only zero-mutation `VDSP_IOCTL_UNMAP(fd=-1, size=0)` and sentinel `XRP_IOCTL_CANCEL(msg_id=0)` bounds/queue-count probes, never invoking `XRP_IOCTL_ENQUEUE`, `VDSP_IOCTL_MAP`, or firmware/power-reset commands.
- Full DMA-BUF & XRP task submission lifecycle (`xring-vdsp-ctl submit-xrp --dev /dev/xvp_queue --nsid <hex16> --in <file> [--out <file>] --timeout-ms <ms> [--mock] [--json]`):
  - Strict Linux DMA-Heap + DMA-BUF cache-coherency ordering (`DMA_HEAP_IOCTL_ALLOC = 0xC0184800` -> `VDSP_IOCTL_MAP = 0xC0185804` -> `mmap` -> `DMA_BUF_IOCTL_SYNC = 0x40086200` `START|WRITE` -> CPU fill + zero-pad -> `END|WRITE` -> `XRP_IOCTL_ENQUEUE` -> `XRP_IOCTL_WAIT` with monotonic-deadline `EINTR` retry and automatic `XRP_IOCTL_CANCEL` on timeout/interrupted wait -> `SYNC START|READ` -> CPU readback -> `SYNC END|READ` -> `munmap` -> `VDSP_IOCTL_UNMAP` -> `close`), with guaranteed reverse-order cleanup on every error path.
  - **Kernel Safety Invariants [VERIFIED: XRING OSS Kernel + OS4 `hpc_xrp_task.ko` + Real-Silicon `probe-dev` / `submit-xrp`]**:
    1. `O_RDONLY` DMA-Heap open & strict zero-initialized `dma_heap_allocation_data`: stock `ueventd.rc` grants `/dev/dma_heap/system` mode `0444` (`system:system`), and upstream Linux `drivers/dma-buf/dma-heap.c` `dma_heap_ioctl_allocate()` enforces `if (heap_allocation->fd) return -EINVAL;`, `if (heap_allocation->fd_flags & ~DMA_HEAP_VALID_FD_FLAGS) return -EINVAL;` (`O_CLOEXEC | 0003`, explicitly excluding musl's `O_SEARCH`/`O_PATH` bit), and `if (heap_allocation->heap_flags & ~DMA_HEAP_VALID_HEAP_FLAGS) return -EINVAL;`. `xring_vdsp_dmabuf_alloc()` opens the heap char device strictly with `O_RDONLY | O_CLOEXEC | O_NONBLOCK`, passes strictly zero-initialized `ad.fd = 0`, `ad.heap_flags = 0`, and `ad.fd_flags = O_RDWR | O_CLOEXEC`, and validates the returned fd (`>= 0`, `!= heap_fd`, plus POSIX `fstat`/`fcntl(F_GETFD|F_GETFL)`/`fstatfs(DMA_BUF_MAGIC)` verification distinguishing genuine closed-stdin `fd == 0` allocations from unpopulated zero fields, rejecting regular files even under `fstatfs` `EACCES`, and closing confirmed invalid freshly allocated DMA-BUF fds without ever closing unrelated fds). The offline mock backend enforces the exact same `ad->fd != 0 || ad->heap_flags != 0 || (ad->fd_flags & ~0x00080003u) != 0 -> -EINVAL` UAPI contract.
    2. `hpc_mbox.ko` DT soft dependency on first `open("/dev/xvp_queue")`: `hpc_xrp_task.ko` `queue_open()` calls `vdsp_mbox_ch_init()` on first open. If `hpc_mbox.ko` is not loaded, `open("/dev/xvp_queue")` fails with `-517` (`-EPROBE_DEFER`, `mailbox tx channel request failed`). Load `hpc_mbox.ko` alongside `hpc_xrp_task.ko` and `hpc_xrp_hw_boot.ko` before opening `/dev/xvp_queue`.
    3. `VDSP_IOCTL_MAP` MUST precede `DMA_BUF_IOCTL_SYNC`: `xrp_dma_buf_fill()` creates the kernel `dma_buf_attach()` + `dma_buf_map_attachment()` entry on `xrp_task_dev->dev`; calling `DMA_BUF_IOCTL_SYNC` before `VDSP_IOCTL_MAP` sees an empty attachment list and skips cache maintenance. Both `xring_vdsp_sync_dmabuf()` and the virtual mock backend refuse pre-map sync Fail-Closed (`-EPERM`).
    4. User buffers MUST use `mem_type == XRING_VDSP_MEM_TYPE_GENERIC (2)`: kernel `xvp_dma_buf_map_helper()` overwrites `xrp_task_dev->vdsp_sysram_mem_buf` (`type == 0`) and `vdsp_sysrom_mem_buf` (`type == 1`). `xring_vdsp_map_dmabuf()` rejects types `0` and `1` with `-EPERM` and rolls back any returned IOVA that is unaligned or overlaps forbidden MMIO/reserved windows.
    5. Same-thread unmap rule: kernel `xvp_dma_buf_map()` records `mem_pid = current->pid` (Linux TID) and `xvp_dma_buf_unmap()` only removes entries matching `(current->pid, fd, size)`. `xring_vdsp_dmabuf_map_t` records `owner_thread` and rejects cross-thread unmap with `-EPERM`.
    6. SMMU-safe teardown on in-flight `XRP_IOCTL_CANCEL == -EBUSY`: when a timed-out task is actively executing at `taskq[priority].cursor`, `dequeue_task()` returns `-EBUSY` (`status=1`). `xring_vdsp_submit_and_wait()` issues one bounded grace `XRP_IOCTL_WAIT` (`<= 20 ms`) plus retry `CANCEL`; if the task remains `-EBUSY`, it skips premature `VDSP_IOCTL_UNMAP`, unmaps CPU pointers, and closes `/dev/xvp_queue` FIRST so kernel `queue_release()` runs `clear_priority_queues() -> hw_ops->reset() -> xvp_dma_buf_unmap_all()` without faulting live VDSP DMA, then closes the DMA-BUF fds.
    7. OS4 `save_task_result()` cycle extraction: OS4 `hpc_xrp_task.ko` copies only `sizeof(struct xrp_vdsp_cmds)` (`3560 B` at offset `+0x10`) from `VDSP_COMM`, leaving `task_info.total_cycle` (`+0x0C`) zero. Userspace therefore falls back from `task->total_cycle` to `dsp_cmds[0].profile_info.total_cycle` and `dsp_cmds[0].com_param.cycle`.
    8. Vision Q8 256-byte SMMU prefetch tail guard [VERIFIED: Real-Silicon A/B on Linux 6.18.32-4k]: when a page-exact DMA-BUF sits adjacent to an unmapped IOVA page, Cadence Vision Q8 prefetching or D-cache maintenance can emit a benign read-only `e9400000.npu_smmu` `F_TRANSLATION` (`event 0x10`, `RnW=1`). Allocating every VDSP DMA-BUF with `align_up(req_len + XRING_VDSP_PREFETCH_GUARD_BYTES, page_size)` (`XRING_VDSP_PREFETCH_GUARD_BYTES = 256`, two 128-byte cache lines), zero-filling `[req_len, alloc_size)` inside `DMA_BUF_IOCTL_SYNC(WRITE)`, and passing the exact logical `req_len` in `buffer[i].size` eliminates `arm-smmu-v3-evtq` events completely (`+0`).
  - **Stock Firmware Silicon Verification Boundary [VERIFIED: Real-Silicon Linux 6.18.32-4k + Local RO `sram.bin` Disassembly + INDEPENDENT]**:
    - Kernel `hpc_xrp_task.ko` copies `struct xrp_vdsp_cmds` verbatim to `VDSP_COMM` (`0x10200000`) and does not interpret `cmd_type`, `in_data`, or `com_param.op_id`.
    - Stock `sram.bin` `vdsp_message_dispatch` (`0x1000fd08`, jump table `0x10003df4`) accepts exactly four `cmd_type` values: `0x21` (handshake -> writes `0x22` back to `cmd_type` and returns `VDSP_OK = 0x100`), `0x31` (`load_pil_lib @ 0x1000eee0`), `0x41` (`run_ops`, routing `op_id >= 1000` via `0x1000ff06` to `vdsp_message_process_custom @ 0x1000fa88`), and `0x51` (`unload_pil_lib @ 0x1000f1ac`). Whenever `vdsp_message_dispatch` returns any value `!= 0x100` (including unrecognized `cmd_type = 0` or `load_pil_lib` xtlib rejection), `main()` (`0x1000bc80 -> 0x1000be49`) exits immediately without calling `dcache_wb_inv` or `vdsp_message_feedback` (ch7 RX mailbox), leaving the AP `XRP_IOCTL_WAIT` to expire with `-ETIMEDOUT` (`-110`) and `XRP_IOCTL_CANCEL` to return `-EBUSY` (`-16`, `status=1`). Upon `close(xvp_fd)`, kernel `queue_release()` runs `clear_priority_queues() -> set_vdsp_pw_false()`, waking `queue_thread` which prints `receive_mailbox_msg: node msg_id N has already been deleted.` (`IRQ 311` increments `+1` per AP TX-ACK only, not from a VDSP ch7 RX interrupt).
    - `xring-vdsp-ctl handshake` (`xring_vdsp_handshake()`) exercises the zero-DMA-BUF `0x21 -> 0x22` firmware liveness handshake, while `xring-vdsp-ctl pil-run` (`xring_vdsp_pil_run()`) drives the full `0x21 -> 0x31 -> 0x41 -> 0x51` PIL lifecycle with Fail-Closed local `sram.bin` 4-PHDR pre-validation and SMMU-safe teardown.
    - `submit-xrp` carries the 16-byte Cadence XRP `nsid` in the independent 32-byte `in_data[0..31]` envelope (`nsid[16] + "XRPO" + version + in_len + in_crc32`) and defaults to the non-colliding open diagnostic namespace `op_id = 0x80000000` (`allow_stock_op_id = false`), refusing stock `< 0x80000000` op IDs Fail-Closed so bring-up tests never mutate camera/ISP firmware state.
- Command limits verified by `is_valid_xrp_task_info_l()`:
  - `VDSP_CMD_MAX_NUM = 8` commands per batch (`struct xrp_vdsp_cmds`)
  - `XRP_DSP_CMD_INLINE_INDATA_SIZE = 256` bytes per command
  - `XRP_DSP_CMD_INLINE_OUTDATA_SIZE = 16` bytes per command
  - `XRP_DSP_CMD_INLINE_BUFFER_SIZE = 8` buffer descriptors (`struct xrp_vdsp_buffer { u32 flag; u32 size; u32 addr; }`, flags: `1=READ`, `2=WRITE`, `3=READ_WRITE`)

### 4.2 Mailbox Doorbell (`hpc_mbox@E9626000`)

- DTS channels: TX = `17` (dst `1`, src `4`), RX = `7` (dst `4`, src `1`).
- AP -> VDSP task message (`struct mbox_msg_t`, 20 bytes / 5 words):
  `{ u32 msg_len (=5); u32 msg_type (1=TASK_RUN_SIT); u32 cv_type (=1000); u32 msg_id; u32 priority; }`.
- VDSP -> AP completion message (`struct mbox_rec_vdsp_task_msg_s`, 24 bytes / 6 words):
  `{ u32 msg_len; u32 msg_type; u32 cv_type; u32 msg_id; u32 priority; u32 total_cycle; }`.

### 4.3 Standard Cadence XRP Reference Command (`xrp_kernel_dsp_interface.h`)

The kernel tree also carries standard Cadence XRP sync constants (`XRP_DSP_COMM_BASE_MAGIC = 0x20161006`, `XRP_DSP_CMD_STRIDE = 128`, `XRP_DSP_CMD_NAMESPACE_ID_SIZE = 16`, `XRP_DSP_CMD_INLINE_DATA_SIZE = 16`), while XRING O1 production dispatch uses the extended `xrp_vdsp_cmds` layout at `VDSP_COMM` (`0x10200000`).

---

## 5. VDSP Loadable Plugin ELF & Independent Package Format

### 5.1 Observed Stock Xtensa Plugin ELF Layout [VERIFIED: Local Read-Only Stock Metadata]

Read-only ELF header inspection of stock `/vendor/etc/npu/models/aisync/vdsp_LUT3D.so` (`73,012 B`):

- `EI_CLASS = ELFCLASS32` (32-bit), `EI_DATA = ELFDATA2LSB` (little-endian)
- `e_type = ET_EXEC (2)`, `e_machine = EM_XTENSA (94 / 0x5E)`
- `e_flags = 0x300` (`EF_XTENSA_XT_INSN | EF_XTENSA_XT_LIT`)
- Logical segments (`p_align = 0x80` = 128 bytes):
  - Segment 0 (`PT_LOAD`, `0x01000000`, `R E`): `.text` (`e_entry = 0x01000080`)
  - Segment 1 (`PT_LOAD`, `0x02000000`, `RWE` in legacy Cadence linker script): `.clib.data`, `.eh_frame`, `.ctors`, `.dtors`, `.data`, `.bss`
  - Segment 2 (`PT_LOAD`, `0x03000000`, `WE` in legacy linker script): `.dynamic`, `.rela.got`
  - Segment 3 (`PT_DYNAMIC`, `0x03000000`, `RW`): `.dynamic`

**Security Policy in `libxring_vdsp_xrp`**:

- By default, `xring_vdsp_elf_validate()` enforces strict **W^X** (rejects any `PT_LOAD` with `PF_W | PF_X`, any `SHF_ALLOC` section with `SHF_WRITE | SHF_EXECINSTR`, executable `PT_GNU_STACK`, and `PT_DYNAMIC` `DT_TEXTREL`/`DF_TEXTREL`), zero overlapping `PT_LOAD` virtual or `ET_EXEC` physical ranges, valid power-of-two alignments with `(p_vaddr % p_align) == (p_offset % p_align)` and `sh_addr % sh_addralign == 0`, `p_filesz <= p_memsz`, overflow-free section/program header bounds (including non-overlap with the ELF header, rejection of `PN_XNUM`/`SHN_XINDEX`/`e_shnum==0 && e_shoff!=0`, and rejection of both `p_vaddr` and `p_paddr` wraparound), zero forbidden MMIO/reserved IOVA overlaps (while permitting base-0 PIC placement for relocatable `ET_DYN` plugins including `EM_XTENSA`), entry-point containment inside an executable `PT_LOAD` for `ET_EXEC`, and configurable total memory pool quota (default `16 MiB`, hard ceiling `64 MiB`).
- An explicit read-only compatibility flag (`XRING_VDSP_ELF_ALLOW_XTENSA_LEGACY_WX` / CLI `--allow-xtensa-legacy-wx`) allows auditing legacy Cadence Xtensa `ET_EXEC` plugins that emit `RWE`/`WE` data/relocation segments while still enforcing every bounds, alignment, overlap, MMIO, and memory-pool invariant. A stricter stock-firmware compatibility mode (`XRING_VDSP_ELF_REQUIRE_XTENSA_SRAM_XTLIB` / `XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT` / CLI `--xtensa-xtlib-compat`) is scoped exclusively to `EM_XTENSA` `ET_EXEC` PIL binaries targeting unmodified stock `sram.bin`, enforcing the exact 4-PHDR `xtlib` layout (`5, 7, 3, 6`) while keeping zero writable+executable `SHF_ALLOC` sections, zero `DT_TEXTREL`, and zero `DT_NEEDED`. All `aarch64` and `x86_64` plugins MUST remain strictly W^X clean (`STRICT_WX`, `wx_segs == 0`).

### 5.2 Independent Open Plugin Package (`"XVDP"` / `XRING_VDSP_PKG_V1`) [INDEPENDENT]

Fixed `80`-byte little-endian header (`xring_vdsp_pkg_hdr_t`) followed immediately by `elf_size` bytes of a validated ELF32 or ELF64 plugin image:

| Offset | Size | Type | Field | Description |
| :---: | :---: | :--- | :--- | :--- |
| `0x00` | 4 | `u8[4]` | `magic` | ASCII `"XVDP"` (`0x58 0x56 0x44 0x50`) |
| `0x04` | 2 | `le16` | `version` | Package format version (`1`) |
| `0x06` | 2 | `le16` | `abi_version` | Open plugin ABI version (`1`) |
| `0x08` | 4 | `le32` | `op_id` | Open operation ID (`>= 0x80000000`, `!= 0xFFFFFFFF`) |
| `0x0C` | 2 | `le16` | `target_arch` | ELF `e_machine` (`94`=Xtensa, `183`=AArch64, `62`=x86_64) |
| `0x0E` | 2 | `le16` | `flags` | Exactly one of Bit0=`STRICT_WX` (mandatory for `aarch64`/`x86_64`) or Bit3=`XTENSA_XTLIB_COMPAT` (`EM_XTENSA` stock `sram.bin` 4-PHDR PIL only); optional Bit1=`CAP_LUT3D`, Bit2=`CAP_DENOISE`; Bit4..15=0 |
| `0x10` | 4 | `le32` | `max_scratch_bytes` | Declared scratchpool budget (`<= 16 MiB`) |
| `0x14` | 4 | `le32` | `max_dma_pool_bytes` | Declared DMA IOVA pool budget (`<= 64 MiB`) |
| `0x18` | 2 | `le16` | `max_inline_in_bytes` | Max inline input bytes (`<= 256`) |
| `0x1A` | 2 | `le16` | `max_inline_out_bytes` | Max inline output bytes (`<= 16`) |
| `0x1C` | 2 | `le16` | `max_buffers` | Max buffer descriptors per task (`<= 8`) |
| `0x1E` | 2 | `le16` | `reserved0` | Must be `0` |
| `0x20` | 24 | `char[24]` | `name` | NUL-terminated printable ASCII plugin identifier (trailing bytes `0`) |
| `0x38` | 4 | `le32` | `elf_size` | Exact embedded ELF byte length (`>= 52`, `<= 16 MiB`) |
| `0x3C` | 4 | `le32` | `elf_crc32` | IEEE 802.3 CRC-32 over `[0x50 .. 0x50 + elf_size)` |
| `0x40` | 4 | `le32` | `header_crc32` | IEEE 802.3 CRC-32 over `[0x00 .. 0x50)` with `header_crc32` zeroed |
| `0x44` | 12 | `le32[3]` | `reserved1` | Must be `0` |

Any single-byte flip in header or ELF payload is rejected fail-closed with `-EBADMSG`.

### 5.3 XRING O1 VDSP Xtensa Scalar ISA & `xtlib` PIL Runtime Contract

#### 5.3.1 Verified Safe Scalar ISA Profile (`xtensa_xring_vdsp_scalar`) [VERIFIED: Local Read-Only Stock Metadata]

Read-only instruction-stream inspection of on-device VDSP firmware (`srom0.bin`, `sram.bin`, `vdsp_LUT3D.so`, and `video_tracker_pil.so`) confirms that the XRING O1 VDSP core is a Cadence Tensilica Vision Q8 (`VQ8`, 32-bit little-endian, 128-byte I/D cache lines) with the following strict open-toolchain scalar contract:

| ISA Option | Setting | Rationale / Evidence |
| :--- | :---: | :--- |
| `XCHAL_HAVE_BE` | `0` | Little-endian (`ELFDATA2LSB`) |
| `XCHAL_HAVE_WINDOWED` / `XCHAL_NUM_AREGS` | `1` / `32` | Windowed ABI (`entry`/`retw.n`/`call4`/`call8`/`call12`) across 100% of firmware & PIL modules |
| `XCHAL_HAVE_DENSITY` | `1` | 16-bit Code Density narrow ops (`l32i.n`, `s32i.n`, `add.n`, `movi.n`, `beqz.n`, `retw.n`) |
| `XCHAL_HAVE_CONST16` | `1` | **Mandatory**: 24-bit `CONST16` (`op0=4`, `t=bits[7:4]`, `uimm16=bits[23:8]`) is used exclusively for 32-bit immediate and relocatable address formation (`R_XTENSA_SLOT0_ALT=35` hi16 + `R_XTENSA_SLOT0_OP=20` lo16) |
| `XCHAL_HAVE_L32R` | `0` | **Strictly disabled**: 0 verified `L32R` instructions on silicon; default FSF Xtensa GCC emits `L32R` and MUST NOT be used without `xtensa-dynconfig` |
| `XCHAL_HAVE_MAC16` | `0` | Mutually exclusive with `CONST16` on `op0=4` |
| `XCHAL_HAVE_ADDX`, `MUL32`, `DIV32` | `1` | Verified present on silicon (`addx2/4/8`, `mull`, `quou`) |
| `LOOPS`, `SEXT`, `MINMAX`, `CLAMPS`, `ABS`, `NSA` | `0` | Conservatively disabled in v1 open scalar profile for maximum safety |
| `FP`, `DFP`, `BOOLEANS`, `S32C1I`, TIE/FLIX, ESP32 | `0` | Strictly forbidden; `XCHAL_MAX_INSTRUCTION_SIZE = 3` (24-bit scalar + 16-bit density only) |

An isolated pure-open-source bare-metal toolchain (`GNU Binutils 2.44` + `GNU GCC 14.2.0` C-only + custom `xtensa-dynconfig` `libxtensa_xring_vdsp_scalar.so`) installed at `~/.local/opt/xtensa-xring-vdsp/` is auto-detected by `vdsp-xrp/plugin_templates/build_plugin_templates.py`.

#### 5.3.2 Stock `sram.bin` Mandatory 4-PHDR `xtlib` PIL ELF Layout [VERIFIED: Local RO `sram.bin` Disassembly + INDEPENDENT]

Instruction-level verification of XRING O1 stock `sram.bin` `validate_dynamic_splitload` (`0x10195508`) and `xtlib_get_dyn_info` (`0x10195b68`, `DT_RELA` branch `0x10195ce8..0x10195d5f`) confirms two hard loader invariants:

1. `validate_dynamic_splitload` checks `PH[0]` and `PH[1]` with exact bitmask equality (`p_flags & 7`):
   - `0x1019553a` / `0x1019554a`: `PH[0]` MUST be `PT_LOAD` (`1`) with `(p_flags & 7) == 5` (`PF_R|PF_X`);
   - `0x1019555d` / `0x1019556d`: `PH[1]` MUST be `PT_LOAD` (`1`) with **`(p_flags & 7) == 7`** (`PF_R|PF_W|PF_X`). Setting `PH[1].p_flags = 6` (`RW`) fails immediately with `XTLIB_NOT_SPLITLOAD (7)`, causing `load_pil_lib` to return non-`0x100` and `main()` to exit without a ch7 RX mailbox reply.
2. `validate_dynamic_splitload` (`0x10195588..0x101955a8`) only populates `seg_info[2]` (metadata base vaddr) and `seg_info[3]` (metadata file offset) when `PH[2]` is `PT_LOAD` (`1`) with **`(p_flags & 7) == 3`** (`PF_W|PF_X`), followed by `PH[3]` `PT_DYNAMIC` (`2`) with `(p_flags & 7) == 6` (`PF_R|PF_W`). If `PH[2]` is omitted or swapped with `PT_DYNAMIC`, `xtlib_get_dyn_info` (`0x10195cee -> 0x10195d4e`) falls back to computing `DT_RELA + (dst_data - 0x02000000)` (~`+16 MiB` past `dst_data` into unmapped SMMU space).

To satisfy stock `sram.bin` on real silicon while retaining strict section-level W^X hygiene (zero `SHF_WRITE | SHF_EXECINSTR` sections, zero `DT_TEXTREL`, zero `DT_NEEDED`, multiple-of-8 `PT_DYNAMIC`, zero `llvm-readelf` warnings), `build_plugin_templates.py` synthesizes a deterministic 4-PHDR ELF32 layout audited by `xring_vdsp_elf_check_sram_xtlib_compat()` and packaged with `XRING_VDSP_PKG_FLAG_XTENSA_XTLIB_COMPAT`:

- `PH[0]` `PT_LOAD` (`0x01000000`, `R E = 5`, `p_align = 0x80`): `.text` containing `_pil_init`, `pil_start` (`e_entry`), kernel functions, and `_pil_fini`
- `PH[1]` `PT_LOAD` (`0x02000000`, `RWE = 7`, `p_align = 0x80`): `.rodata`, `.data`, `.bss` (section headers remain strictly `A` / `WA`, zero `WAX`)
- `PH[2]` `PT_LOAD` (`0x03000000`, `WE = 3`, `p_align = 0x80`): `.dynamic`, `.dynstr`, `.rela.got` (enables exact `DT_RELA` file-offset lookup in `sram.bin`)
- `PH[3]` `PT_DYNAMIC` (`0x03000000`, `RW = 6`, `p_align = 4`): `.dynamic` (`DT_INIT`, `DT_FINI`, `DT_STRTAB`, `DT_STRSZ`, `DT_RELA`, `DT_RELASZ`, `DT_RELAENT=12`, `DT_XTENSA_GOT_LOC_OFF`, `DT_XTENSA_GOT_LOC_SZ=0`, `DT_NULL`)

#### 5.3.3 `pil_start` Registration, XRP `0x21`/`0x31`/`0x41`/`0x51` Lifecycle & Custom Op Handler ABI [VERIFIED: Local Read-Only Stock Metadata]

1. **Host Liveness Handshake (`cmd_type = 0x21 -> 0x22`)**: Optional zero-DMA-BUF preflight (`xring-vdsp-ctl handshake`) sending `cmd_type = 0x21, cmd_num = 1` and verifying `resp_cmd_type == 0x22` from `sram.bin` over ch7 RX mailbox.
2. **Host Registration (`cmd_type = 0x31`)**: Host locally verifies the 4-PHDR `sram.bin` contract (`xring_vdsp_elf_check_sram_xtlib_compat()`), computes `pil_buf_bytes = 2 * align_up(max(elf_size, worst_code + worst_data), 128)` so `codep = addr + (size >> 1)` is 128-byte aligned and non-overlapping, allocates a page-aligned DMA-BUF from `/dev/dma_heap/system`, copies the ELF at offset `0` with zero-padded tail, maps it via `VDSP_IOCTL_MAP`, and enqueues `cmd_type = 0x31` with `buffer[0] = { INOUT(2), pil_buf_bytes, iova }`, `in_data = entry ASCII name` (`in_data_size = strlen(name)`, NUL-padded in zeroed `in_data`), `out_data_size = 4`.
3. **VDSP `load_pil_lib` & `pil_start(void *vdsp_env)`**: `sram.bin` computes split sizes via `xtlib_split_pi_library_size`, relocates text/data via `xtlib_load_split_pi_library`, unconditionally calls `DT_INIT` (`_pil_init`) via `callx8`, and invokes `e_entry` (`pil_start(vdsp_env)`) via `callx8` (`a2 = vdsp_env`).
4. **Function Table Return**: `pil_start` returns a pointer (`a2`) to `xring_vdsp_pil_func_table_t { uint32_t func_num; xring_vdsp_pil_op_fn_t funcs[]; }`. `load_pil_lib` dynamically allocates `func_id >= 1000` (`0x3e8`) into `custom_function_list`, writes `func_id` into `dsp_cmds[i].out_data[0..3]`, and sets `status = 0`.
5. **Custom Op Execution (`cmd_type = 0x41`) & Stock Buffer Direction Enum [VERIFIED: `sram.bin` `0x1000feac`/`0x1000ffc5` + `libVDSPRuntime.so`]**: Subsequent XRP tasks with `cmd_type = 0x41` and `com_param.op_id = func_id` (`>= 1000`) invoke `int handler(xring_vdsp_pil_cmd_t *cmd)` (`440`-byte `struct xrp_vdsp_cmd`, `a2 = cmd`, return `0` on success) while the registration DMA-BUF stays mapped. **Critical D-cache flag contract**: kernel `hpc_xrp_task.ko` copies `buffer[j].flag` verbatim into `VDSP_COMM` without inspecting it, and stock `sram.bin` `0x41` (`0x1000feac` / `0x1000ffc5`) + `libVDSPRuntime.so` (`VdspContext::prepare_cmd`) use **`0 = INPUT` (pre-op `xthal_dcache_region_invalidate` only), `1 = OUTPUT` (post-op `xthal_dcache_region_writeback_inv` only), `2 = INOUT` (both)** rather than upstream Cadence `xrp_kernel_defs.h` `1/2/3`. Passing `1` on an input buffer causes `sram.bin` to skip pre-op D-cache invalidation and feed stale cached bytes on reused IOVAs!
6. **Host Unload (`cmd_type = 0x51`)**: Host sends `cmd_type = 0x51` with `in_data_size = 4` containing the assigned `u32` `func_id` BEFORE unmapping the registration DMA-BUF; `sram.bin` executes `DT_FINI` (`_pil_fini`) and releases the slot.
7. **Minimal Real-Silicon Bring-Up Probe & Direct Portable Plugin Invocation**:
   - `open_pil_smoke` (`op_id = 0x80000003`, `vdsp-xrp/plugin_templates/pil_smoke_plugin.c`): minimal scalar kernel exercising Windowed ABI, `CONST16`, `MUL32`, `DIV32`, IOVA boundary guards, optional 2-buffer XOR transform, and returning 16-byte proof `{ 0x58565053 ("XVPS"), 0x80000003, scalar_tag, runtime_op_id }` driven via `xring-vdsp-ctl pil-run` (default 4-byte `--seed` mode).
   - `open_denoise_3x3` (`op_id = 0x80000002`) & `open_lut3d_tile8x8` (`op_id = 0x80000001`): driven natively via `xring-vdsp-ctl pil-run --kernel-args W,H,S,P0,P1` (20-byte LE `in_data` matching `pil_entry_xtensa.c`, mutually exclusive with `--seed`) and optional `--aux <file>` (`buffer[2]` with `XRING_VDSP_SRAM_BUF_FLAG_INPUT = 0`; CRC-verified `"XL3D"` containers are automatically unpacked to `786,432 B` `512x512` 8x8 Tile RGB8, while non-XL3D files pass raw bytes). Every input/output/aux/PIL DMA-BUF receives the `256 B` SMMU prefetch tail guard while preserving exact logical `buffer[i].size`.


---

## 6. 8x8 Tile `64x64x64` Square 3D LUT & `.cube` Interchange Specification

### 6.1 8x8 Tile `64x64x64` Square Layout [VERIFIED: Local Read-Only Stock Metadata + Alignment]

Verified against on-device OS4 `reference_vivid_lut.png` (`512x512` 8-bit Truecolor RGB) and aligned with the main HarmonyOS camera pipeline (`hald8_color_lut_pipeline.cpp` / `V1_7::SetColorCube`):

- Image dimensions: `512 x 512` RGB24 (`786,432` bytes raw, `262,144` entries).
- Grid topology: `8 x 8` tiles, each tile `64 x 64` pixels:
  - `tile_x = b & 7` (`b % 8`, range `0..7`)
  - `tile_y = b >> 3` (`b / 8`, range `0..7`)
  - `px = tile_x * 64 + r` (`r in 0..63`, fastest axis along X inside each tile)
  - `py = tile_y * 64 + g` (`g in 0..63`, Y axis inside each tile)
  - Byte offset in raw `512x512` RGB24: `((py * 512) + px) * 3 + channel`
- Packed 3D cube memory order (identical to Adobe/Iridas `.cube` 1.0 order, R-fastest, then G, then B):
  - Entry index: `entry = (b * dim + g) * dim + r`
  - Byte offset: `entry * 3 + channel`

### 6.2 `.cube` Text Specification & Strict Validation Rules

- Supported directives: arbitrary-length ASCII `#` comments, `TITLE "..."` (printable ASCII excluding `"` and control chars), `DOMAIN_MIN r g b`, `DOMAIN_MAX r g b` (bounded to `[-1e6, 1e6]`), `LUT_3D_SIZE N` (`2 <= N <= 65`).
- Rejected inputs (fail-closed): `LUT_1D_SIZE` (`-ENOTSUP`), duplicate or missing `LUT_3D_SIZE`, `NaN`/`Inf`, negative or `> 1.0` output values (strict unit range), malformed/inverted domain bounds, trailing junk tokens, non-ASCII bytes or NUL bytes, fewer or more than `N^3` RGB triplets.
- Deterministic conversion: Converting any valid `N x N x N` `.cube` (`N in [2, 65]`, e.g., `17`, `33`, `64`, `65`) to `512x512` 8x8 Tile `64x64x64` performs exact 1:1 copy when `N == 64` (standard `[0, 1]` domain) or deterministic double-precision tetrahedral resampling onto the uniform `64x64x64` lattice when `N != 64`.

### 6.3 Independent Binary 3D LUT Container (`"XL3D"` / `XRING_LUT3D_BIN_V1`) [INDEPENDENT]

Fixed `64`-byte little-endian header (`xring_vdsp_lut_bin_hdr_t`) followed by `payload_bytes`:

| Offset | Size | Type | Field | Description |
| :---: | :---: | :--- | :--- | :--- |
| `0x00` | 4 | `u8[4]` | `magic` | ASCII `"XL3D"` (`0x58 0x4C 0x33 0x44`) |
| `0x04` | 2 | `le16` | `version` | `1` |
| `0x06` | 2 | `le16` | `layout` | `1` = `CUBE_PACKED` (`R` fastest), `2` = `TILE_8X8_64` (`dim` MUST be `64`) |
| `0x08` | 2 | `le16` | `dim` | `2..65` (`64` mandatory for `TILE_8X8_64`) |
| `0x0A` | 2 | `le16` | `sample_fmt` | `1` = `RGB8_U8`, `2` = `RGB16_U16` (LE), `3` = `RGB32_F32` (IEEE-754 LE) |
| `0x0C` | 4 | `le32` | `flags` | Bit0 = `UNIT_RANGE_VERIFIED` (`1`), Bit1 = `DOMAIN_UNIT` (`1` iff domain is `[0.0, 1.0]^3`), upper bits must be `0` |
| `0x10` | 12 | `le32[3]` | `domain_min_f32` | IEEE-754 float32 bits for `(min_r, min_g, min_b)` |
| `0x1C` | 12 | `le32[3]` | `domain_max_f32` | IEEE-754 float32 bits for `(max_r, max_g, max_b)` |
| `0x28` | 4 | `le32` | `payload_bytes` | Exact payload size (`dim^3 * 3 * bytes_per_sample`) |
| `0x2C` | 4 | `le32` | `payload_crc32` | IEEE 802.3 CRC-32 of payload |
| `0x30` | 4 | `le32` | `header_crc32` | IEEE 802.3 CRC-32 of header with `header_crc32` zeroed |
| `0x34` | 12 | `le32[3]` | `reserved` | Must be `0` |

### 6.4 Trilinear & Tetrahedral Interpolation Accuracy Contract [INDEPENDENT]

`libxring_vdsp_xrp` provides both IEEE-754 double-precision reference interpolation and integer-only Q0.16 fixed-point interpolation (matching the Xtensa VDSP plugin kernel):

- **Trilinear**: 8-corner separable linear interpolation across `(r, g, b)`.
- **Tetrahedral**: ICC/Sakamoto 6-tetrahedra decomposition of the unit sub-cube based on the ordering of fractional coordinates `(fr, fg, fb)`, preserving exact neutrality along the gray diagonal (`R == G == B`) and eliminating cross-axis artifacts.
- **Quantitative Parity Gate**: Fixed-point Q0.16 evaluation vs double-precision float reference on 8-bit RGB frames MUST achieve **`max_abs_err <= 1` LSB** and **`PSNR >= 55 dB`** (typical `> 60 dB` or exact `inf` on smooth LUTs).
