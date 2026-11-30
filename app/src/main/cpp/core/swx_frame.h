/* SPDX-License-Identifier: AGPL-3.0-only
 * 火漆 · Sealing Wax — https://github.com/Huai-Tian/sealing-wax
 * Copyright (C) 2026 Huai-Tian and contributors
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3 of the License only. See the GNU
 * Affero General Public License for more details. You should have received
 * a copy of the license along with this program; if not, see
 * <https://www.gnu.org/licenses/>.
 */
#ifndef SWX_FRAME_H
#define SWX_FRAME_H

#include "swx_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Non-owning frame view. Pointers reference caller-owned memory and remain
 * valid only as long as that memory does. Pairing frames are NOT handled
 * here: they are headerless SPAKE2 shares (swx_session.c, §4 PAKE 化).
 */
typedef struct {
    uint8_t  type;                 /* SWX_TYPE_* */
    uint8_t  suite;                /* SWX_SUITE_* */
    /* data */
    uint64_t counter;              /* per-direction lifetime monotonic */
    const uint8_t *nonce;          /* SWX_NONCE_LEN */
    const uint8_t *fingerprint;    /* SWX_FINGERPRINT_LEN */
    uint32_t chunk_index;
    uint32_t total_chunks;
    const uint8_t *ct;             /* ciphertext || tag */
    size_t   ct_len;               /* includes SWX_TAG_LEN */
} swx_frame;

/* Wire size of a data frame carrying ct_len bytes of ciphertext||tag. */
size_t swx_frame_size(size_t ct_len);

/* Serialize a frame. Returns SWX_OK, SWX_E_ARG/FORMAT/TYPE/LEN. */
int swx_frame_encode(uint8_t *out, size_t out_cap, size_t *out_len,
                     const swx_frame *f);

/* Parse a non-owning view. Validates magic, type, suite and exact lengths.
 * Unknown suites yield SWX_E_UNSUPPORTED (never wrong plaintext). */
int swx_frame_decode(swx_frame *out, const uint8_t *in, size_t in_len);

/* Transmission mask (README_AGENT.md §4): XOR the masked regions of a
 * data frame buffer in place — [0..14) and [26..min(len, 50)) — using a
 * keystream laid out as ks[0..14) -> offset 0, ks[14..38) -> offset 26.
 * len must be >= SWX_DATA_FIXED_LEN; ciphertext is never masked. */
int swx_frame_apply_mask(uint8_t *buf, size_t len, const uint8_t ks[SWX_MASK_LEN]);

/* Parse a data-frame view from an UNMASKED 50-byte header copy. The nonce
 * and ct pointers reference the original (still-masked) wire buffer; the
 * nonce region is never masked, so wire bytes are authoritative there. */
int swx_frame_parse_data(swx_frame *out, const uint8_t hdr[SWX_DATA_FIXED_LEN],
                         const uint8_t *wire, size_t wire_len);

/* AAD for a data frame = wire[0..14) || wire[26..50). aad_out: SWX_AAD_LEN. */
int swx_frame_aad(uint8_t *aad_out, const uint8_t *wire, size_t wire_len);

/* ---- base64: standard alphabet, with padding, never wrapped ---- */

/* Encoded length excluding the NUL terminator. Saturates to SIZE_MAX when
 * the arithmetic (bin_len + 2, groups * 4) would wrap (三十五轮). */
size_t swx_b64_encoded_len(size_t bin_len);

/* out_cap must be swx_b64_encoded_len(in_len) + 1 (NUL). A saturated
 * length always fails the capacity check with SWX_E_LEN. */
int swx_b64_encode(char *out, size_t out_cap,
                   const uint8_t *in, size_t in_len);

/* Strict decode: rejects wrong length, '=', whitespace, invalid chars. */
int swx_b64_decode(uint8_t *out, size_t out_cap, size_t *out_len,
                   const char *in, size_t in_len);

#ifdef __cplusplus
}
#endif

#endif /* SWX_FRAME_H */
