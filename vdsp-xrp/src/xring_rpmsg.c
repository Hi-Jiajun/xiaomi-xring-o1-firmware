/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_rpmsg.c - XRING O1 NPU 16-byte RPMSG wire header codec, XRPM
 * integrity-checked transport frame codec, and fail-closed 64-slot
 * sliding-window anti-replay tracker.
 */
#include "xring_rpmsg.h"
#include "xring_vdsp_io.h"

#include <errno.h>
#include <string.h>

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p)
{
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4u) << 32);
}

static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr_le64(uint8_t *p, uint64_t v)
{
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    wr_le32(p + 4u, (uint32_t)((v >> 32) & 0xFFFFFFFFu));
}

static int validate_npu_hdr_and_payload(const xring_rpmsg_npu_hdr_t *hdr, size_t payload_len)
{
    if (!hdr)
        return -EINVAL;
    if (payload_len > XRING_RPMSG_MAX_PAYLOAD_BYTES)
        return -ERANGE;
    if (hdr->cmd == XRING_RPMSG_CMD_CANCEL_PID &&
        payload_len != XRING_RPMSG_CANCEL_PID_PAYLOAD_LEN)
        return -EBADMSG;
    return 0;
}

static uint32_t compute_frame_crc32(const uint8_t *frame, size_t total_len)
{
    uint32_t crc;
    const uint8_t zero4[4] = {0u, 0u, 0u, 0u};

    /* frame_crc32 lives at offset 0x18..0x1B (bytes 24..27). */
    crc = xring_vdsp_crc32_update(0u, frame, 24u);
    crc = xring_vdsp_crc32_update(crc, zero4, 4u);
    if (total_len > 28u)
        crc = xring_vdsp_crc32_update(crc, frame + 28u, total_len - 28u);
    return crc;
}

XRING_VDSP_API int xring_rpmsg_encode_wire16(
    const xring_rpmsg_npu_hdr_t *hdr,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    size_t total;
    int rc;

    if (out_len)
        *out_len = 0u;
    if (!hdr || !out_buf || !out_len || (!payload && payload_len > 0u))
        return -EINVAL;

    rc = validate_npu_hdr_and_payload(hdr, payload_len);
    if (rc != 0)
        return rc;

    total = XRING_RPMSG_NPU_HDR_BYTES + payload_len;
    if (total > XRING_RPMSG_MAX_MSG_BYTES)
        return -ERANGE;
    if (out_cap < total)
        return -ENOSPC;

    if (payload_len > 0u)
        memmove(out_buf + XRING_RPMSG_NPU_HDR_BYTES, payload, payload_len);
    wr_le32(out_buf + 0u, hdr->process_id);
    wr_le32(out_buf + 4u, hdr->thread_id);
    wr_le32(out_buf + 8u, hdr->cmd);
    wr_le32(out_buf + 12u, hdr->msg_id);

    *out_len = total;
    return 0;
}

XRING_VDSP_API int xring_rpmsg_decode_wire16(
    const uint8_t *buf,
    size_t len,
    xring_rpmsg_npu_hdr_t *out_hdr,
    uint8_t *out_payload,
    size_t payload_cap,
    size_t *out_payload_len)
{
    xring_rpmsg_npu_hdr_t hdr;
    size_t plen;
    int rc;

    if (out_payload_len)
        *out_payload_len = 0u;
    if (!buf || !out_hdr)
        return -EINVAL;
    if (len < XRING_RPMSG_NPU_HDR_BYTES)
        return -EBADMSG;
    if (len > XRING_RPMSG_MAX_MSG_BYTES)
        return -ERANGE;

    hdr.process_id = rd_le32(buf + 0u);
    hdr.thread_id  = rd_le32(buf + 4u);
    hdr.cmd        = rd_le32(buf + 8u);
    hdr.msg_id     = rd_le32(buf + 12u);

    plen = len - XRING_RPMSG_NPU_HDR_BYTES;
    rc = validate_npu_hdr_and_payload(&hdr, plen);
    if (rc != 0)
        return rc;

    if (plen > 0u) {
        if (out_payload) {
            if (payload_cap < plen)
                return -ENOSPC;
            memmove(out_payload, buf + XRING_RPMSG_NPU_HDR_BYTES, plen);
        } else if (payload_cap > 0u) {
            return -EINVAL;
        }
    }

    *out_hdr = hdr;
    if (out_payload_len)
        *out_payload_len = plen;
    return 0;
}

static int validate_frame_flags(uint32_t flags)
{
    bool is_req = (flags & XRING_RPMSG_FLAG_REQUEST) != 0u;
    bool is_resp = (flags & XRING_RPMSG_FLAG_RESPONSE) != 0u;

    if ((flags & ~XRING_RPMSG_VALID_FLAGS) != 0u)
        return -EINVAL;
    if (is_req == is_resp) /* Exactly one of REQUEST or RESPONSE must be set. */
        return -EINVAL;
    if ((flags & XRING_RPMSG_FLAG_CRC32_REQUIRED) == 0u)
        return -EINVAL;
    return 0;
}

XRING_VDSP_API int xring_rpmsg_encode_frame(
    uint16_t channel_id,
    uint32_t flags,
    uint64_t seq_no,
    const xring_rpmsg_npu_hdr_t *npu_hdr,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    size_t total;
    uint32_t crc;
    int rc;

    if (out_len)
        *out_len = 0u;
    if (!npu_hdr || !out_buf || !out_len || (!payload && payload_len > 0u))
        return -EINVAL;
    if (channel_id > XRING_RPMSG_MAX_CHANNEL_ID)
        return -ERANGE;
    if (seq_no == 0u)
        return -EINVAL;

    rc = validate_frame_flags(flags);
    if (rc != 0)
        return rc;
    rc = validate_npu_hdr_and_payload(npu_hdr, payload_len);
    if (rc != 0)
        return rc;

    total = XRING_RPMSG_FRAME_MIN_BYTES + payload_len;
    if (total > XRING_RPMSG_FRAME_MAX_BYTES)
        return -ERANGE;
    if (out_cap < total)
        return -ENOSPC;

    if (payload_len > 0u)
        memmove(out_buf + XRING_RPMSG_FRAME_MIN_BYTES, payload, payload_len);

    out_buf[0] = (uint8_t)XRING_RPMSG_FRAME_MAGIC_0;
    out_buf[1] = (uint8_t)XRING_RPMSG_FRAME_MAGIC_1;
    out_buf[2] = (uint8_t)XRING_RPMSG_FRAME_MAGIC_2;
    out_buf[3] = (uint8_t)XRING_RPMSG_FRAME_MAGIC_3;
    wr_le16(out_buf + 4u, XRING_RPMSG_FRAME_VERSION);
    wr_le16(out_buf + 6u, channel_id);
    wr_le32(out_buf + 8u, flags);
    wr_le32(out_buf + 12u, (uint32_t)payload_len);
    wr_le64(out_buf + 16u, seq_no);
    wr_le32(out_buf + 24u, 0u); /* CRC placeholder */
    wr_le32(out_buf + 28u, 0u); /* reserved */

    wr_le32(out_buf + 32u, npu_hdr->process_id);
    wr_le32(out_buf + 36u, npu_hdr->thread_id);
    wr_le32(out_buf + 40u, npu_hdr->cmd);
    wr_le32(out_buf + 44u, npu_hdr->msg_id);

    crc = compute_frame_crc32(out_buf, total);
    wr_le32(out_buf + 24u, crc);

    *out_len = total;
    return 0;
}

XRING_VDSP_API int xring_rpmsg_replay_init(
    xring_rpmsg_replay_win_t *win,
    uint16_t channel_id)
{
    if (!win)
        return -EINVAL;
    if (channel_id > XRING_RPMSG_MAX_CHANNEL_ID)
        return -ERANGE;
    memset(win, 0, sizeof(*win));
    win->channel_id = channel_id;
    win->initialized = 1u;
    return 0;
}

XRING_VDSP_API int xring_rpmsg_replay_check_and_accept(
    xring_rpmsg_replay_win_t *win,
    uint16_t channel_id,
    uint64_t seq_no)
{
    if (!win || win->initialized != 1u)
        return -EINVAL;
    if (win->highest_seq != 0u && (win->seen_mask & 1ULL) == 0ULL)
        return -EINVAL;
    if (channel_id > XRING_RPMSG_MAX_CHANNEL_ID)
        return -ERANGE;
    if (channel_id != win->channel_id)
        return -EPROTO;
    if (seq_no == 0u)
        return -EBADMSG;

    if (win->highest_seq == 0u) {
        win->highest_seq = seq_no;
        win->seen_mask = 1ULL;
        if (win->accepted_count < UINT32_MAX)
            win->accepted_count++;
        return 0;
    }

    if (seq_no > win->highest_seq) {
        uint64_t diff = seq_no - win->highest_seq;
        if (diff >= XRING_RPMSG_REPLAY_WINDOW_SIZE) {
            win->seen_mask = 1ULL;
        } else {
            win->seen_mask = (win->seen_mask << diff) | 1ULL;
        }
        win->highest_seq = seq_no;
        if (win->accepted_count < UINT32_MAX)
            win->accepted_count++;
        return 0;
    }

    {
        uint64_t back = win->highest_seq - seq_no;
        if (back >= XRING_RPMSG_REPLAY_WINDOW_SIZE) {
            if (win->stale_drops < UINT32_MAX)
                win->stale_drops++;
            return -ERANGE;
        }
        if ((win->seen_mask & (1ULL << back)) != 0ULL) {
            if (win->replay_drops < UINT32_MAX)
                win->replay_drops++;
            return -EALREADY;
        }
        win->seen_mask |= (1ULL << back);
        if (win->accepted_count < UINT32_MAX)
            win->accepted_count++;
        return 0;
    }
}

XRING_VDSP_API int xring_rpmsg_decode_frame(
    const uint8_t *buf,
    size_t len,
    xring_rpmsg_replay_win_t *replay_win,
    xring_rpmsg_frame_hdr_t *out_frame_hdr,
    xring_rpmsg_npu_hdr_t *out_npu_hdr,
    uint8_t *out_payload,
    size_t payload_cap,
    size_t *out_payload_len)
{
    xring_rpmsg_frame_hdr_t fhdr;
    xring_rpmsg_npu_hdr_t nhdr;
    uint32_t expected_crc;
    int rc;

    if (out_payload_len)
        *out_payload_len = 0u;
    if (!buf || !out_frame_hdr || !out_npu_hdr)
        return -EINVAL;
    if (len < XRING_RPMSG_FRAME_MIN_BYTES)
        return -EBADMSG;
    if (len > XRING_RPMSG_FRAME_MAX_BYTES)
        return -ERANGE;

    if (buf[0] != (uint8_t)XRING_RPMSG_FRAME_MAGIC_0 ||
        buf[1] != (uint8_t)XRING_RPMSG_FRAME_MAGIC_1 ||
        buf[2] != (uint8_t)XRING_RPMSG_FRAME_MAGIC_2 ||
        buf[3] != (uint8_t)XRING_RPMSG_FRAME_MAGIC_3)
        return -EBADMSG;

    memcpy(fhdr.magic, buf, 4u);
    fhdr.version     = rd_le16(buf + 4u);
    fhdr.channel_id  = rd_le16(buf + 6u);
    fhdr.flags       = rd_le32(buf + 8u);
    fhdr.payload_len = rd_le32(buf + 12u);
    fhdr.seq_no      = rd_le64(buf + 16u);
    fhdr.frame_crc32 = rd_le32(buf + 24u);
    fhdr.reserved    = rd_le32(buf + 28u);

    if (fhdr.version != XRING_RPMSG_FRAME_VERSION)
        return -ENOTSUP;
    if (fhdr.channel_id > XRING_RPMSG_MAX_CHANNEL_ID)
        return -ERANGE;
    if (fhdr.reserved != 0u)
        return -EBADMSG;
    if (fhdr.seq_no == 0u)
        return -EBADMSG;

    rc = validate_frame_flags(fhdr.flags);
    if (rc != 0)
        return -EBADMSG;

    if (fhdr.payload_len > XRING_RPMSG_MAX_PAYLOAD_BYTES)
        return -ERANGE;
    if ((size_t)fhdr.payload_len + XRING_RPMSG_FRAME_MIN_BYTES != len)
        return -EBADMSG;

    /* Verify full-frame CRC-32 BEFORE checking or mutating replay state. */
    expected_crc = compute_frame_crc32(buf, len);
    if (expected_crc != fhdr.frame_crc32)
        return -EBADMSG;

    nhdr.process_id = rd_le32(buf + 32u);
    nhdr.thread_id  = rd_le32(buf + 36u);
    nhdr.cmd        = rd_le32(buf + 40u);
    nhdr.msg_id     = rd_le32(buf + 44u);

    rc = validate_npu_hdr_and_payload(&nhdr, (size_t)fhdr.payload_len);
    if (rc != 0)
        return rc;

    if (fhdr.payload_len > 0u) {
        if (out_payload) {
            if (payload_cap < (size_t)fhdr.payload_len)
                return -ENOSPC;
        } else if (payload_cap > 0u) {
            return -EINVAL;
        }
    }

    if (replay_win) {
        rc = xring_rpmsg_replay_check_and_accept(replay_win, fhdr.channel_id, fhdr.seq_no);
        if (rc != 0)
            return rc;
    }

    if (fhdr.payload_len > 0u && out_payload)
        memmove(out_payload, buf + XRING_RPMSG_FRAME_MIN_BYTES, (size_t)fhdr.payload_len);

    *out_frame_hdr = fhdr;
    *out_npu_hdr = nhdr;
    if (out_payload_len)
        *out_payload_len = (size_t)fhdr.payload_len;
    return 0;
}
