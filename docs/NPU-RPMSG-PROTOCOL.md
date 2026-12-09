**English** | [简体中文](NPU-RPMSG-PROTOCOL.zh-CN.md)

# XRING O1 NPU Coprocessor RPMSG Protocol Specification

This document records the verified VirtIO/RPMSG transport layout, mailbox notification mechanism, SMMU heap mapping interface, and 16-byte application message header contract between the Linux/HarmonyOS AP host and the Xiaomi XRING O1 NPU coprocessor MCU (Cortex-M85).

Every field and constant is tagged by provenance:

- **[VERIFIED: XRING OSS Kernel]** -- verified directly against the open-source XRING O1 kernel drivers (`drivers/hpc/hrp/{hpc_boot.c,hpc_atf.c,hpc_rpmsg.c,hpc_virtio.c,hpc_cdev.c,hpc_internal.h}`, `platform/O1/common/smc_id/bl31_smc_id.h`, and `O1_hpc.dtsi`).
- **[VERIFIED: Local Read-Only Stock Metadata]** -- verified purely via read-only symbol/header analysis of the local plaintext Tier 3 reference image (`/odm/firmware/npu_fw.bin`, `411,084 B`). Zero bytes of `npu_fw.bin` are copied or distributed in this repository.
- **[INDEPENDENT: `xiaomi-xring-o1-firmware`]** -- independent wire validators, integrity/anti-replay framing (`"XRPM"`), and test vectors in `vdsp-xrp/`.

---

## 1. Firmware Security Boundary (Tier 3 Reference vs. Tier 5 Production)

| Component | Tier | Verification Status | Repository Scope |
| :--- | :---: | :--- | :--- |
| `npu.img` / `sec_npuaoc.img` | **Tier 5** | TEE-verified encrypted image (`hree_ca_boot()` via MiTEE) | **ABSOLUTE REDLINE.** Permanently untouched on device. |
| `/odm/firmware/npu_fw.bin` (`411,084 B`) | **Tier 3** | Plaintext Cortex-M85 Apache NuttX + OpenAMP `rpmsg_virtio` reference image (`MSP=0x6006CD14`, `Reset_Handler=0x60001DC9` inside `imgmem 0x60000000..0x60A00000`) | Local read-only protocol verification only. Never copied into git; never redistributed. |

---

## 2. VirtIO-RPMSG Shared Memory & Transport Layout [VERIFIED: XRING OSS Kernel]

### 2.1 Boot Memory Regions (`O1_hpc.dtsi` & `hpc_boot.c`)

Parsed via `hdev_of_node_mem_init()` and passed to EL3 via `FID_BL31_HPC_BOOT_INFO` (`0xC3000407`):

| Enum (`hpc_boot_mem_type_e`) | DTS Property | Size | Device Address (`da`) | Purpose |
| :---: | :--- | :---: | :---: | :--- |
| `HBM_IMG_TYPE` (0) | `imgmem` | `0x00A00000` (`10 MiB`) | `0x60000000` | Coprocessor runtime image memory |
| `HBM_RVQUEUE_TYPE` (1) | `rvqueuemem` | `0x00040000` (`256 KiB`) | `0x60A40000` | VirtIO RPMSG shared payload buffer pool |
| `HBM_RVRING_TYPE` (2) | `rvringmem` | `0x00004000` (`16 KiB`) | `0x60AC0000` | Two VirtIO vrings (`8 KiB` each) |
| `HBM_RS_TYPE` (3) | `rsmem` | `0x00001000` (`4 KiB`) | `0x60A02000` | VirtIO shared config (`+0x000`) + log header (`+0x400`) |
| `HBM_NCAL_TYPE` (4) | `ncalmem` | `0x00003000` (`12 KiB`) | `0x60A08000` | VIP auto-link memory (mapped at IOVA `0x1000`) |
| `HBM_HMDR_TYPE` (5) | `hmdrmem` | `0x00020000` (`128 KiB`) | `0x60AD0000` | Coprocessor MDR log ring buffer |

### 2.2 VirtIO Vring Geometry & Exact MTU Derivation

From `O1_hpc.dtsi` (`vdevsp`, `vring0sp`, `vring1sp`) and `hpc_boot.c:hdev_vdev_init()`:

- VirtIO device ID: `7` (`VIRTIO_ID_RPMSG`), `num_vrings = 2` (`HPC_VRING_NUM_MAX = 2`).
- `vring0` (RX) and `vring1` (TX): `align = 8`, `num = 256` (`0x100`), `size = 0x2000` (`8 KiB`) each.
- Single vqueue slot size (`hpc_boot.c:239`):
  ```text
  vqsp->size = rvqueuemem.size / (vring.num * HPC_VRING_NUM_MAX)
             = 0x40000 / (256 * 2)
             = 512 bytes
  ```
- Standard Linux/OpenAMP VirtIO RPMSG transport header (`struct rpmsg_hdr`: `src`, `dst`, `reserved`, `len`, `flags`): `16` bytes.
- **Derived Maximum Wire Channel Payload (`XRING_RPMSG_MAX_MSG_BYTES`)**:
  ```text
  512 - 16 = 496 bytes
  ```
- Subtracting the `16`-byte NPU application header (`struct npu_msg_header`) leaves a maximum application data payload of **`480` bytes** (`XRING_RPMSG_MAX_PAYLOAD_BYTES = 480`).

### 2.3 Name Service Channel, Device Nodes & Mailbox Doorbells

- **RPMSG Service Name**: `"hpc,rpmsg"` (matched in both kernel `hpc_rpmsg.c:1026` and `npu_fw.bin` OpenAMP endpoint registration).
- **Control Device**: `/dev/hpc-cdev` (`HDEV_BOOT = _IO('X', 0)`, `HDEV_QUREY_BOOT_STATUS = _IO('X', 1)`, `HDEV_QUREY_TEMP = _IOWR('X', 2, struct hpc_tsens_info)`).
- **RPMSG Channel Device**: `/dev/hpc-rpmsg`:
  - `read()` / `write()` transmit raw RPMSG payloads starting with the 16-byte `npu_msg_header`.
  - `HDEV_DMA_BUFF_MAP = _IOWR('X', 0, struct hpc_rpmsg_mem_info)`
  - `HDEV_DMA_BUFF_UNMAP = _IOWR('X', 1, struct hpc_rpmsg_mem_info)`
  - `HDEV_RPMSG_FD_CLOSE = _IO('X', 2)`
- **Mailbox (`hpc_mbox@E9626000`)**:
  - RPC channels: TX=`10` (dst `0`, src `2`), RX=`0` (dst `2`, src `0`); kick sends `u32 msg[2] = { 1, vqid }`.
  - MDR channels: TX=`11` (dst `0`, src `3`), RX=`1` (dst `3`, src `0`).
- **BL31 SMC Lifecycle Calls (`hpc_atf.c`)**: `FID_BL31_HPC_BOOT_INFO (0xC3000407)`, `FID_BL31_HPC_BOOT (0xC3000408)`, `FID_BL31_HPC_SHUTDOWN (0xC3000409)`.
- **SMMU Heaps (`O1_hpc.dtsi`)**:
  - `hpc_vip_heap0..6`: `iova-start = 0x800000`, `iova-len = 0xFF800000` (SID `0x5..0xB`, SSID `0xB..0x11`, dynamic).
  - `hpc_mcu_heap` (`hpc_heap7`): `iova-start = 0xA0000000`, `iova-len = 0x40000000` (SID `0xC`, SSID `0x12`, `limit-4g`, reserved `0xA0000000..0xBFFFFFFF`).

---

## 3. Native 16-Byte NPU RPMSG Application Header [VERIFIED: XRING OSS Kernel]

Defined in `hpc_rpmsg.c:77-87` and verified against user-space runtime dispatch (`libNPURuntime.so` vtable entry):

```c
struct npu_msg_header {
    uint32_t process_id; /* +0x00: Linux PID (kernel sends current->pid) */
    uint32_t thread_id;  /* +0x04: Linux TGID/TID (kernel sends current->tgid) */
    uint32_t cmd;        /* +0x08: NPU IPC command code */
    uint32_t msg_id;     /* +0x0C: Per-request correlation ID */
}; /* 16 bytes, little-endian */
```

### 3.1 Verified Kernel Command & Payload Constants

- `NPU_IPC_CMD_CANCEL_PID = 100` (`0x64`), `NPU_IPC_CMD_CANCEL_MSGID = 0x1001` (`hpc_rpmsg.c:99-100`).
- Fixed 20-byte cancel-all-streams message (`struct npu_cancel_all_stream_para`):
  - `0x00..0x0F`: `struct npu_msg_header` (`cmd = 100`, `msg_id = 0x1001`)
  - `0x10..0x13`: `le32 pid` (exact payload length MUST be `4` bytes)

### 3.2 Read-Only Coprocessor Command Family Inventory [VERIFIED: Local Read-Only Stock Metadata]

Read-only string symbol inspection of `npu_fw.bin` confirms the following handler families on `"hpc,rpmsg"` (exact numeric IDs for non-kernel commands remain runtime-verified on device and are NOT fabricated here):

- Lifecycle & query: `npu_cmd_init`, `npu_cmd_init_new`, `npu_cmd_release`, `npu_cmd_query_info`, `npu_cmd_resp`
- Stream & task control: `npu_cmd_create_stream`, `npu_cmd_exit_stream`, `npu_cmd_submit_task`, `npu_cmd_trigger_task`, `npu_cmd_cancel_task`, `npu_cmd_cancel_task_new`, `npu_cmd_cancel_pid`, `npu_cmd_cancel_all_streams`
- Power & frequency: `npu_cmd_set_core_freq`, `npu_cmd_set_power_mode`
- ISP-to-NPU direct stripe sync: `I2N_START_DPP`, `I2N_START_SCALE`, `I2N_TRIGGER`, `I2N_CANCEL_REQ`, `I2N_SCENE_EXIT`, `N2I_STRIPE_CMP`, `N2I_CANCEL_ACK`

---

## 4. Independent Integrity & Anti-Replay Transport Frame (`"XRPM"`) [INDEPENDENT]

Native `/dev/hpc-rpmsg` carries bare 16-byte `npu_msg_header` messages without an end-to-end CRC or replay sequence number. For offline tooling, test harnesses, and independent open coprocessor channels, `libxring_vdsp_xrp` defines a `32`-byte framing envelope (`xring_rpmsg_frame_hdr_t`) wrapping the unmodified 16-byte `npu_msg_header` and `0..480`-byte payload:

| Offset | Size | Type | Field | Description |
| :---: | :---: | :--- | :--- | :--- |
| `0x00` | 4 | `u8[4]` | `magic` | ASCII `"XRPM"` (`0x58 0x52 0x50 0x4D`) |
| `0x04` | 2 | `le16` | `version` | `1` |
| `0x06` | 2 | `le16` | `channel_id` | Logical RPMSG channel (`0..15`, e.g., `0`=NPU RPC, `1`=NPU MDR, `2`=VDSP XRP, `3`=Open Plugin) |
| `0x08` | 4 | `le32` | `flags` | Bit0=`REQUEST`, Bit1=`RESPONSE` (mutually exclusive, one must be set), Bit2=`CRC32_REQUIRED` (must be `1`), Bit3..31=`0` |
| `0x0C` | 4 | `le32` | `payload_len` | Bytes after the 16-byte `npu_msg_header` (`0..480`, ensuring `16 + payload_len <= 496`) |
| `0x10` | 8 | `le64` | `seq_no` | Monotonic sequence number (`>= 1`; `0` is rejected) |
| `0x18` | 4 | `le32` | `frame_crc32` | IEEE 802.3 CRC-32 over `[0x00 .. 48 + payload_len)` with `frame_crc32` zeroed |
| `0x1C` | 4 | `le32` | `reserved` | Must be `0` |
| `0x20` | 16 | `npu_msg_header` | `npu_hdr` | Unmodified 16-byte XRING NPU RPMSG header |
| `0x30` | `payload_len` | `u8[]` | `payload` | Application payload (`0..480` bytes) |

### 4.1 Fail-Closed Validation & Replay Protection Rules

1. **Exact Length**: Total buffer size MUST equal `48 + payload_len` (no silent truncation and no trailing garbage).
2. **Channel & Flags Validation**: `channel_id <= 15`; exactly one of `REQUEST`/`RESPONSE` set; `CRC32_REQUIRED` set; all reserved bits and `reserved` field zero.
3. **Command-Specific Payload Bounds**: When `npu_hdr.cmd == NPU_IPC_CMD_CANCEL_PID (100)`, `payload_len` MUST equal `4` bytes.
4. **Integrity Before State Mutation**: `frame_crc32` MUST validate before updating the 64-entry sliding-window replay tracker (`xring_rpmsg_replay_win_t`), guaranteeing corrupt/forged packets cannot advance or poison replay state.
5. **Sliding-Window Anti-Replay (`64` slots)**:
   - `seq_no == 0` -> reject (`-EBADMSG`).
   - Channel mismatch against tracker -> reject (`-EPROTO`).
   - Duplicate `seq_no` already marked in window -> reject (`-EALREADY`).
   - Stale `seq_no` older than `highest_seq - 63` -> reject (`-ERANGE`).
   - Out-of-order unseen `seq_no` within `[highest_seq - 63, highest_seq - 1]` -> accept and mark bit.
   - Newer `seq_no > highest_seq` -> shift window safely (avoiding C shift-width `>= 64` UB) and advance `highest_seq`.
