/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_rpmsg.h - XRING O1 NPU coprocessor 16-byte RPMSG wire header codec,
 * independent XRPM integrity-checked transport frame codec, and 64-slot
 * sliding-window anti-replay protection.
 */
#ifndef XRING_RPMSG_H
#define XRING_RPMSG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef XRING_VDSP_API
#if defined(__GNUC__) || defined(__clang__)
#define XRING_VDSP_API __attribute__((visibility("default")))
#else
#define XRING_VDSP_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Verified VirtIO-RPMSG transport sizes (O1_hpc.dtsi + hpc_boot.c:239). */
#define XRING_RPMSG_VRING_BUF_BYTES        512u
#define XRING_RPMSG_VIRTIO_HDR_BYTES       16u
#define XRING_RPMSG_MAX_MSG_BYTES          (XRING_RPMSG_VRING_BUF_BYTES - XRING_RPMSG_VIRTIO_HDR_BYTES) /* 496 */
#define XRING_RPMSG_NPU_HDR_BYTES          16u
#define XRING_RPMSG_MAX_PAYLOAD_BYTES      (XRING_RPMSG_MAX_MSG_BYTES - XRING_RPMSG_NPU_HDR_BYTES)      /* 480 */

/* Verified kernel NPU IPC command constants (hpc_rpmsg.c:99-100). */
#define XRING_RPMSG_CMD_CANCEL_PID         100u
#define XRING_RPMSG_CANCEL_MSGID           0x1001u
#define XRING_RPMSG_CANCEL_PID_PAYLOAD_LEN 4u

/* Independent XRPM envelope framing constants. */
#define XRING_RPMSG_FRAME_MAGIC_0          'X'
#define XRING_RPMSG_FRAME_MAGIC_1          'R'
#define XRING_RPMSG_FRAME_MAGIC_2          'P'
#define XRING_RPMSG_FRAME_MAGIC_3          'M'
#define XRING_RPMSG_FRAME_VERSION          1u
#define XRING_RPMSG_FRAME_HDR_BYTES        32u
#define XRING_RPMSG_FRAME_MIN_BYTES        (XRING_RPMSG_FRAME_HDR_BYTES + XRING_RPMSG_NPU_HDR_BYTES) /* 48 */
#define XRING_RPMSG_FRAME_MAX_BYTES        (XRING_RPMSG_FRAME_MIN_BYTES + XRING_RPMSG_MAX_PAYLOAD_BYTES) /* 528 */
#define XRING_RPMSG_MAX_CHANNEL_ID         15u

#define XRING_RPMSG_FLAG_REQUEST           0x00000001u
#define XRING_RPMSG_FLAG_RESPONSE          0x00000002u
#define XRING_RPMSG_FLAG_CRC32_REQUIRED    0x00000004u
#define XRING_RPMSG_VALID_FLAGS            (XRING_RPMSG_FLAG_REQUEST | \
                                            XRING_RPMSG_FLAG_RESPONSE | \
                                            XRING_RPMSG_FLAG_CRC32_REQUIRED)

#define XRING_RPMSG_REPLAY_WINDOW_SIZE     64u

/* Verified 16-byte NPU RPMSG wire header (hpc_rpmsg.c:struct npu_msg_header). */
typedef struct {
    uint32_t process_id;
    uint32_t thread_id;
    uint32_t cmd;
    uint32_t msg_id;
} xring_rpmsg_npu_hdr_t;

_Static_assert(sizeof(xring_rpmsg_npu_hdr_t) == XRING_RPMSG_NPU_HDR_BYTES,
               "xring_rpmsg_npu_hdr_t must be 16 bytes");

/* Independent 32-byte XRPM frame header (little-endian on wire). */
typedef struct {
    uint8_t  magic[4];
    uint16_t version;
    uint16_t channel_id;
    uint32_t flags;
    uint32_t payload_len;
    uint64_t seq_no;
    uint32_t frame_crc32;
    uint32_t reserved;
} xring_rpmsg_frame_hdr_t;

_Static_assert(sizeof(xring_rpmsg_frame_hdr_t) == XRING_RPMSG_FRAME_HDR_BYTES,
               "xring_rpmsg_frame_hdr_t must be 32 bytes");

/* Per-channel sliding-window anti-replay state (caller-owned, zero globals). */
typedef struct {
    uint16_t channel_id;
    uint16_t initialized;
    uint32_t accepted_count;
    uint32_t replay_drops;
    uint32_t stale_drops;
    uint64_t highest_seq;
    uint64_t seen_mask; /* bit k => seq (highest_seq - k) seen, k in 0..63 */
} xring_rpmsg_replay_win_t;

/* Encode/decode native 16-byte NPU RPMSG message (16..496 bytes). */
XRING_VDSP_API int xring_rpmsg_encode_wire16(
    const xring_rpmsg_npu_hdr_t *hdr,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

XRING_VDSP_API int xring_rpmsg_decode_wire16(
    const uint8_t *buf,
    size_t len,
    xring_rpmsg_npu_hdr_t *out_hdr,
    uint8_t *out_payload,
    size_t payload_cap,
    size_t *out_payload_len);

/* Encode/decode independent XRPM integrity-checked transport frame (48..528 bytes). */
XRING_VDSP_API int xring_rpmsg_encode_frame(
    uint16_t channel_id,
    uint32_t flags,
    uint64_t seq_no,
    const xring_rpmsg_npu_hdr_t *npu_hdr,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

/* Replay window management. */
XRING_VDSP_API int xring_rpmsg_replay_init(
    xring_rpmsg_replay_win_t *win,
    uint16_t channel_id);

XRING_VDSP_API int xring_rpmsg_replay_check_and_accept(
    xring_rpmsg_replay_win_t *win,
    uint16_t channel_id,
    uint64_t seq_no);

/* Decode XRPM frame and verify header, bounds, command payload constraints,
 * and IEEE CRC-32. If replay_win != NULL, enforces sliding-window anti-replay
 * ONLY after full cryptographic/CRC integrity passes (fail-closed). */
XRING_VDSP_API int xring_rpmsg_decode_frame(
    const uint8_t *buf,
    size_t len,
    xring_rpmsg_replay_win_t *replay_win,
    xring_rpmsg_frame_hdr_t *out_frame_hdr,
    xring_rpmsg_npu_hdr_t *out_npu_hdr,
    uint8_t *out_payload,
    size_t payload_cap,
    size_t *out_payload_len);

#ifdef __cplusplus
}
#endif

#endif /* XRING_RPMSG_H */
