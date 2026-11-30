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
#ifndef SWX_SESSION_H
#define SWX_SESSION_H

#include "swx_common.h"
#include "swx_frame.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Session layer: PAKE pairing (暗号-authenticated, headerless SPAKE2
 * shares on the wire), per-message key derivation (no ratchet), lifetime-
 * monotonic counters with a receive high-water mark, text piece reassembly,
 * streaming file sealing, optional length-confusion padding, and an
 * export/import byte interface.
 *
 * Zero I/O: persistence decisions live entirely in the platform layer.
 * Key material lives on the sodium guarded heap; free/wipe zeroes it.
 * The vendored SPAKE2 context lives outside that heap, so wipe()/free()
 * explicitly zero it before releasing (it holds the ephemeral scalar and
 * the password scalar while a pairing is in flight).
 */
typedef struct swx_session swx_session;

/* ---- lifecycle ---- */

/* Creates a session in the NEW state with a fresh SPAKE2 context bound to
 * the role (inviter = alice blinding, responder = bob). as_inviter must be
 * exactly SWX_ROLE_INVITER or SWX_ROLE_RESPONDER; anything else returns
 * SWX_E_ARG (三十五轮: import already rejects non-canonical role bytes). */
int swx_session_create(swx_session **out, int as_inviter);

/* Wipes all key material in place and frees the guarded allocation. */
void swx_session_free(swx_session *s);

/* Zeroes key material in place without freeing; session becomes DEAD.
 * Every later call returns SWX_E_STATE. */
void swx_session_wipe(swx_session *s);

/* ---- pairing (wire bytes only; 暗号 never crosses the wire) ---- */

/* Inviter side: emits the 32B invite share (type 0x01 retired — headerless).
 * The 暗号 (secret) is hashed into the SPAKE2 blinding; it must match the
 * responder's byte for byte. NEW state only. */
int swx_session_invite(swx_session *s,
                       const uint8_t *secret, size_t secret_len,
                       uint8_t *out, size_t out_cap, size_t *out_len);

/* 公共会话 (public session): inviter-side invite whose pairing scalar
 * derives deterministically from seed — the same (seed, 暗号) reproduces a
 * byte-identical 32B share on every call (静态邀请码: publish once, pair
 * with every client who knows the 暗号). seed is 64B CSPRNG output captured
 * once when the gate object is created (persisted by the platform layer,
 * §6) and MUST NOT be derived from the 暗号 (§8: 暗号-derived scalar would
 * turn leakage into impersonation). Runs through the identical upstream
 * pipeline as CSPRNG draws (spake2 integration change #5); per-client keys
 * stay independent because the client side still draws a fresh ephemeral.
 * NEW + inviter state only, one call per session (re-arm = create a fresh
 * seeded session). */
#define SWX_GATE_SEED_LEN 64
int swx_session_invite_seeded(swx_session *s,
                              const uint8_t *secret, size_t secret_len,
                              const uint8_t seed[SWX_GATE_SEED_LEN],
                              uint8_t *out, size_t out_cap, size_t *out_len);

/* Responder side: consumes the 32B invite share, derives the session and
 * emits the 64B reply share (32B SPAKE2 share || 32B HKDF confirm).
 * Pairing material is wiped and freed here; the session is ESTABLISHED
 * on success. A wrong 暗号 is NOT detectable on this side until the
 * inviter's first decryptable message (§4). */
int swx_session_reply(swx_session *s,
                      const uint8_t *secret, size_t secret_len,
                      const uint8_t *invite, size_t invite_len,
                      uint8_t *out, size_t out_cap, size_t *out_len);

/* Inviter side: consumes the 64B reply share and verifies the confirm
 * value — a mismatched 暗号 yields SWX_E_CRYPTO here. ESTABLISHED on
 * success; pairing material wiped and freed. */
int swx_session_finish(swx_session *s,
                       const uint8_t *reply, size_t reply_len);

/* 9 decimal digits + NUL (grouping 3-3-3 is a UI concern). Only while the
 * session is alive and was paired on this device; imported sessions carry
 * no SAS (the platform layer persists it, §6). */
int swx_session_sas(const swx_session *s, char out[SWX_SAS_DIGITS + 1]);

/* Role under which the session was created / imported (SWX_ROLE_* or 0). */
int swx_session_role(const swx_session *s);

/* ---- length-confusion padding (sender-side, per-session; §4) ---- */

/* enabled != 0 pads every piece; threshold_b64 is the target piece size in
 * base64 chars, a multiple of 4 within [500, 4000]. Default: off. */
int swx_session_set_padding(swx_session *s, int enabled, uint32_t threshold_b64);

/* ---- counters (§4: prepaid send numbers + receive high-water) ---- */

void swx_session_counters(const swx_session *s,
                          uint64_t *send_next, uint64_t *recv_hwm);

/* ---- text channel ---- */

/* Encrypts pt as one logical message; pieces are NUL-terminated base64
 * strings written to pieces[i * piece_stride] (stride >= 4001).
 * fp_out (nullable) receives the 16B logical-message fingerprint. */
int swx_session_seal_text(swx_session *s,
                          const uint8_t *pt, size_t pt_len,
                          uint8_t fp_out[SWX_FINGERPRINT_LEN],
                          char *pieces, size_t piece_stride,
                          uint32_t pieces_cap, uint32_t *n_pieces);

/* 伪装出站变体(§16.8,批次 C): pt_piece_target > 0 时按显式分片明文目标
 * T×H/8−66(钳制 [1, SWX_MAX_PT_PIECE])分片,且不打 base64 0x80 明文标记
 * (伪装充盈在编码输出层)。base64 片照常产出(外衣渲染归调用方)。
 * pt_piece_target = 0 = 与 swx_session_seal_text 逐字节同行为。 */
int swx_session_seal_text_capped(swx_session *s,
                                 const uint8_t *pt, size_t pt_len,
                                 uint8_t fp_out[SWX_FINGERPRINT_LEN],
                                 char *pieces, size_t piece_stride,
                                 uint32_t pieces_cap, uint32_t *n_pieces,
                                 size_t pt_piece_target);

/* Decrypts one wire frame. Single-piece messages return SWX_OK with the
 * full plaintext; accepted pieces of an incomplete message return
 * SWX_E_PARTIAL (pt untouched). fp_out (nullable) receives the piece's
 * fingerprint. Padding marker [pt][0x80][0x00*] is stripped ONLY on
 * SWX_TYPE_TEXT_PADDED frames; bare SWX_TYPE_TEXT pieces are delivered
 * byte-exact (三十六轮 NEW-01: marker presence rides the wire format,
 * never guessed). */
int swx_session_open_text(swx_session *s,
                          const uint8_t *wire, size_t wire_len,
                          uint8_t fp_out[SWX_FINGERPRINT_LEN],
                          uint8_t *pt_out, size_t pt_cap, size_t *pt_len);

/* ---- file channel (streaming; .swx container logic stays in platform) ---- */

typedef struct swx_file_sealer swx_file_sealer;

/* meta (<= SWX_FILE_META_MAX) is encrypted inside the first chunk's
 * plaintext as [4B BE meta_len][meta][file bytes...]. chunk_size 0 selects
 * SWX_FILE_PIECE_DEFAULT. fp_out (nullable) receives the fingerprint. */
int swx_file_seal_begin(swx_file_sealer **se, swx_session *s,
                        const uint8_t *meta, size_t meta_len,
                        uint64_t file_size, uint32_t chunk_size,
                        uint8_t fp_out[SWX_FINGERPRINT_LEN]);

/* File-byte capacity of the next chunk (first chunk is smaller by the
 * metadata prefix). */
size_t swx_file_chunk_room(const swx_file_sealer *se);

uint32_t swx_file_total_chunks(const swx_file_sealer *se);

/* Seals the next data chunk: data_len must equal swx_file_chunk_room()
 * (the final call carries the remainder; an empty file emits one
 * metadata-only chunk). The chunk completing the file is padded to the
 * full chunk size when padding is on. */
int swx_file_seal_chunk(swx_file_sealer *se,
                        const uint8_t *data, size_t data_len,
                        uint8_t *wire_out, size_t wire_cap, size_t *wire_len);

/* 1 once exactly file_size bytes have been sealed. */
int swx_file_seal_done(const swx_file_sealer *se);

void swx_file_seal_free(swx_file_sealer *se);

/* Decrypts one FILE frame. Plaintext of the final chunk may carry padding;
 * the platform layer trims by the size carried in the encrypted metadata.
 * Chunk index / total / counter of the frame are exposed via
 * swx_session_last_frame(). */
int swx_session_open_file_frame(swx_session *s,
                                const uint8_t *wire, size_t wire_len,
                                uint8_t fp_out[SWX_FINGERPRINT_LEN],
                                uint8_t *pt_out, size_t pt_cap, size_t *pt_len);

/* ---- last-frame introspection (non-secret; for platform bookkeeping) ---- */

/* In-flight logical message reassembly progress (§4): pieces accepted vs
 * total for the message currently being reassembled — out-of-order aware,
 * unlike last_frame which reports the frame index of the last arrival.
 * 0/0 when idle. For the honest "已收 x/N" hint. */
int swx_session_reasm_state(const swx_session *s,
                            uint32_t *got, uint32_t *total);

int swx_session_last_frame(const swx_session *s,
                           uint8_t fp_out[SWX_FINGERPRINT_LEN],
                           uint64_t *counter, uint32_t *chunk_index,
                           uint32_t *total_chunks);

/* ---- state export/import (§6: what a saved session keeps) ---- */

/* Serialized established state: role, suite, session key, padding config.
 * Counters are deliberately excluded (they live in the platform's 16B
 * counter file). Blob layout is versioned and checksummed. */
#define SWX_STATE_BLOB_MAX  64

int swx_session_export(const swx_session *s,
                       uint8_t *out, size_t out_cap, size_t *out_len);

/* Restores an established session; counters come from the caller (send_next
 * may legitimately jump forward — skipping numbers is harmless, reusing
 * them is not). Fail-closed counters (2026-11 third-party audit): send_next
 * of 0 (uninitialized/rolled-back counter segment) or UINT64_MAX, or
 * recv_hwm of UINT64_MAX, are rejected with SWX_E_IO — never silently
 * restarted from 1. Corrupted blobs yield SWX_E_IO, never a live session. */
int swx_session_import(swx_session **out,
                       const uint8_t *in, size_t in_len,
                       uint64_t send_next, uint64_t recv_hwm);

/* Flips the role inside an exported state blob (checksum recomputed).
 * The platform layer imports the flipped blob as a mirror session to
 * decrypt this side's OWN stored history frames: message keys bind to
 * direction, and direction is derived from role. */
int swx_state_flip_role(uint8_t *blob, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SWX_SESSION_H */
