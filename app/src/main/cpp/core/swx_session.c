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
#include "swx_session_internal.h"

#include <sodium.h>
#include <stdint.h>
#include <string.h>

#include "spake2.h"

/* ---- byte helpers ---- */

static void put32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static void put64be(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t) (v & 0xff);
        v >>= 8;
    }
}

/* AAD = magic || type || suite || counter || fp || idx || total
 * (equals wire[0..14) || wire[26..50); the nonce is excluded by design) */
static void aad_build(uint8_t aad[SWX_AAD_LEN], uint8_t type, uint8_t suite,
                      uint64_t counter, const uint8_t fp[SWX_FINGERPRINT_LEN],
                      uint32_t idx, uint32_t total)
{
    memcpy(aad, SWX_MAGIC, SWX_MAGIC_LEN);
    aad[4] = type;
    aad[5] = suite;
    put64be(aad + 6, counter);
    memcpy(aad + 14, fp, SWX_FINGERPRINT_LEN);
    put32be(aad + 30, idx);
    put32be(aad + 34, total);
}

/* Plaintext target for a base64 padding threshold (swx_common.h note). */
static size_t pad_target(uint16_t threshold_b64)
{
    size_t t = (size_t) (threshold_b64 / 4) * 3;
    t -= SWX_DATA_FIXED_LEN + SWX_TAG_LEN;
    if (t < 1) {
        t = 1;
    }
    if (t > SWX_MAX_PT_PIECE) {
        t = SWX_MAX_PT_PIECE;
    }
    return t;
}

/* Strip [pt][0x80][0x00+] marker padding. At least one 0x00 must follow
 * the 0x80: UTF-8 text never contains 0x00 bytes, while it may perfectly
 * well END in 0x80 (e.g. "呀" = E5 91 80), so a trailing 0x80 with no
 * zero after it is always plaintext. Returns len when no marker. */
static size_t pad_strip(const uint8_t *pt, size_t len)
{
    size_t z = 0;
    while (z < len && pt[len - 1 - z] == 0x00) {
        z++;
    }
    if (z >= 1 && z < len && pt[len - 1 - z] == 0x80) {
        return len - z - 1;
    }
    return len;
}

/* ---- key derivation (§4; 2026-11 PAKE 化) ---- */

/* Transcript-bound SPAKE2 identities: role strings bind the blinding
 * direction (inviter = alice/M, responder = bob/N) so a reflected share can
 * never complete a pairing against itself with swapped roles. */
#define SWX_NAME_INVITER   "swx-inviter"
#define SWX_NAME_RESPONDER "swx-responder"

int swx_msg_key(uint8_t out[32], const uint8_t session_key[32],
                uint8_t dir, uint64_t counter)
{
    uint8_t info[3 + 1 + 8];
    memcpy(info, "msg", 3);
    info[3] = dir;
    put64be(info + 4, counter);
    if (crypto_kdf_hkdf_sha256_expand(out, 32, (const char *) info,
                                      sizeof info, session_key) != 0) {
        return SWX_E_CRYPTO;
    }
    return SWX_OK;
}

/* Transmission-mask keystream (README_AGENT.md §4):
 * HKDF-Expand(session_key, "mask" || nonce, 38). Fresh per frame; the
 * nonce is public on the wire, so both ends derive the same stream. */
static int mask_keystream(uint8_t out[SWX_MASK_LEN],
                          const uint8_t session_key[32],
                          const uint8_t nonce[SWX_NONCE_LEN])
{
    uint8_t info[4 + SWX_NONCE_LEN];
    memcpy(info, "mask", 4);
    memcpy(info + 4, nonce, SWX_NONCE_LEN);
    if (crypto_kdf_hkdf_sha256_expand(out, SWX_MASK_LEN, (const char *) info,
                                      sizeof info, session_key) != 0) {
        return SWX_E_CRYPTO;
    }
    return SWX_OK;
}

/* Key schedule from the 64B SPAKE2 output (wire-spec §5, 34th audit
 * NEW-05 wording): the HKDF-SHA256 PRK is pake_raw[0..32) — libsodium's
 * Expand takes a 32B PRK, so the full 64B in the PRK slot silently uses
 * only the first half. No HKDF-Extract step (owner decision: an Extract
 * or full-PRK change would alter derivation and need a protocol version;
 * truncation is fine, the first 32B carry the full SPAKE2 shared secret
 * entropy — 256-bit PRK strength, not 128).
 *
 *   session_key = HKDF-Expand(pake_raw[0..32), "session" || suite, 32)
 *   sas         = HKDF-Expand(pake_raw[0..32), "sas") -> rejection-sampled 9 digits
 *   confirm     = HKDF-Expand(pake_raw[0..32), "confirm", 32)   (reply frames only)
 */
static int derive(swx_session *s, const uint8_t pake_raw[64])
{
    uint8_t sas_raw[64];
    uint8_t info[8];
    int ok = 0;

    memcpy(info, "session", 7);
    info[7] = s->suite;
    if (crypto_kdf_hkdf_sha256_expand(s->session_key, 32,
                                      (const char *) info, sizeof info,
                                      pake_raw) != 0) {
        return SWX_E_CRYPTO;
    }

    if (crypto_kdf_hkdf_sha256_expand(sas_raw, sizeof sas_raw, "sas", 3,
                                      pake_raw) != 0) {
        return SWX_E_CRYPTO;
    }
    for (size_t off = 0; off + 4 <= sizeof sas_raw; off += 4) {
        uint32_t v = ((uint32_t) sas_raw[off] << 24) |
                     ((uint32_t) sas_raw[off + 1] << 16) |
                     ((uint32_t) sas_raw[off + 2] << 8) |
                     (uint32_t) sas_raw[off + 3];
        if (v < 4000000000u) {                    /* 4 * 10^9: uniform mod 1e9 */
            uint32_t n = v % 1000000000u;
            for (int i = 8; i >= 0; i--) {
                s->sas[i] = (char) ('0' + (n % 10));
                n /= 10;
            }
            s->sas[9] = '\0';
            ok = 1;
            break;
        }
    }
    sodium_memzero(sas_raw, sizeof sas_raw);
    if (!ok) {
        return SWX_E_CRYPTO;  /* probability ~5e-19; fail closed */
    }

    s->state = SWX_ST_ESTABLISHED;
    return SWX_OK;
}

/* Reply-frame confirm value (composition ON TOP of the vendored library;
 * README_AGENT.md §4/§15). */
static int confirm_calc(uint8_t out[SWX_PAIR_CONFIRM_LEN],
                        const uint8_t pake_raw[64])
{
    if (crypto_kdf_hkdf_sha256_expand(out, SWX_PAIR_CONFIRM_LEN, "confirm", 7,
                                      pake_raw) != 0) {
        return SWX_E_CRYPTO;
    }
    return SWX_OK;
}

/* The vendored SPAKE2 context lives in a sodium_malloc guarded page (十五轮
 * AUDIT-39); zero it in place before releasing (it holds the ephemeral and
 * password scalars while a pairing is in flight) — 配对即焚, §2 内存纪律.
 * Release order matters (十五轮 SWX-AUDIT-28): my_name/their_name are plain
 * malloc'd by SPAKE2_CTX_new; memzero'ing the whole struct first would NULL
 * those pointers and leak both blocks on every pairing teardown. Wipe the
 * name contents and free them first (pointers saved, ctx untouched), then
 * zero the guarded page and release it. */
static void spake_burn(swx_session *s)
{
    struct spake2_ctx_st *ctx = (struct spake2_ctx_st *) s->spake;
    uint8_t *mn, *tn;
    size_t mnl, tnl;
    if (ctx == NULL) {
        return;
    }
    mn = ctx->my_name;
    tn = ctx->their_name;
    mnl = ctx->my_name_len;
    tnl = ctx->their_name_len;
    if (mn != NULL) {
        sodium_memzero(mn, mnl);
        free(mn);    /* names are public material, plain malloc */
    }
    if (tn != NULL) {
        sodium_memzero(tn, tnl);
        free(tn);
    }
    sodium_memzero(ctx, sizeof *ctx);    /* guarded page: zero in place */
    SPAKE2_CTX_free(ctx);                /* frees ctx via sodium_free; name
                                          * pointers are gone but ctx body was
                                          * already zeroed, free(NULL) is a
                                          * no-op inside */
    s->spake = NULL;
}

/* ---- lifecycle ---- */

static int session_alloc(swx_session **out)
{
    if (out == NULL) {
        return SWX_E_ARG;
    }
    if (sodium_init() < 0) {
        return SWX_E_CRYPTO;
    }
    *out = (swx_session *) sodium_malloc(sizeof(swx_session));
    if (*out == NULL) {
        return SWX_E_LEN;
    }
    sodium_memzero(*out, sizeof **out);
    return SWX_OK;
}

int swx_session_create(swx_session **out, int as_inviter)
{
    swx_session *s = NULL;
    struct spake2_ctx_st *ctx;
    const char *my_name, *their_name;
    /* 出参空指针防御(三方审计三十轮 NEW-05):session_alloc 检查的
     *  是自己的局部 s,不是 API 的 out;末尾 *out=s 对 NULL 出参
     *  直接 SIGSEGV(审计独立程序复现) */
    if (out == NULL) {
        return SWX_E_ARG;
    }
    /* 角色严格校验(三方审计三十五轮):仅接受 SWX_ROLE_INVITER/
     * SWX_ROLE_RESPONDER。此前任意非 1 值(0/3/-1/255)静默落入
     * responder 分支,产生角色字节非法的会话,导出后 import 侧
     * (in[5] 校验)必拒,无法恢复;拒绝在 session_alloc 之前,
     * 拒绝路径零分配零泄漏 */
    if (as_inviter != SWX_ROLE_INVITER && as_inviter != SWX_ROLE_RESPONDER) {
        return SWX_E_ARG;
    }
    int ret = session_alloc(&s);
    if (ret != SWX_OK) {
        return ret;
    }
    s->state = SWX_ST_NEW;
    s->role = (uint8_t) as_inviter;
    s->suite = SWX_SUITE_CHACHA;
    s->pad_threshold = 1000;
    s->send_next = 1;    /* counter 0 is never used (hwm starts at 0) */

    if (s->role == SWX_ROLE_INVITER) {
        my_name = SWX_NAME_INVITER;
        their_name = SWX_NAME_RESPONDER;
        ctx = SPAKE2_CTX_new(spake2_role_alice,
                             (const uint8_t *) my_name, strlen(my_name),
                             (const uint8_t *) their_name, strlen(their_name));
    } else {
        my_name = SWX_NAME_RESPONDER;
        their_name = SWX_NAME_INVITER;
        ctx = SPAKE2_CTX_new(spake2_role_bob,
                             (const uint8_t *) my_name, strlen(my_name),
                             (const uint8_t *) their_name, strlen(their_name));
    }
    if (ctx == NULL) {
        sodium_free(s);
        return SWX_E_LEN;
    }
    s->spake = ctx;
    *out = s;
    return SWX_OK;
}

static void reasm_reset(swx_reasm *r)
{
    sodium_memzero(r, sizeof *r);
}

void swx_session_wipe(swx_session *s)
{
    if (s == NULL) {
        return;
    }
    spake_burn(s);    /* in-flight pairing material dies with the session */
    if (s->reasm != NULL) {
        sodium_memzero(s->reasm, sizeof *s->reasm);
        sodium_free(s->reasm);
        s->reasm = NULL;
    }
    sodium_memzero(s, sizeof *s);
    s->state = SWX_ST_DEAD;
}

void swx_session_free(swx_session *s)
{
    if (s == NULL) {
        return;
    }
    swx_session_wipe(s);
    sodium_free(s);
}

/* ---- pairing (§4 PAKE 化: 暗号 in, headerless shares out) ---- */

static int secret_check(const uint8_t *secret, size_t secret_len)
{
    if (secret == NULL || secret_len == 0 || secret_len > SWX_PAIR_SECRET_MAX) {
        return SWX_E_ARG;
    }
    return SWX_OK;
}

/* seed == NULL → CSPRNG draw (普通配对); seed != NULL → 公共会话静态标量 */
static int invite_impl(swx_session *s,
                       const uint8_t *secret, size_t secret_len,
                       const uint8_t *seed,
                       uint8_t *out, size_t out_cap, size_t *out_len)
{
    struct spake2_ctx_st *ctx;
    size_t n = 0;
    int ret;

    if (s == NULL || out == NULL || out_len == NULL) {
        return SWX_E_ARG;
    }
    if ((ret = secret_check(secret, secret_len)) != SWX_OK) {
        return ret;
    }
    if (s->state != SWX_ST_NEW || s->role != SWX_ROLE_INVITER) {
        return SWX_E_STATE;
    }
    if (out_cap < SWX_PAIR_MSG_LEN) {
        return SWX_E_LEN;
    }
    ctx = (struct spake2_ctx_st *) s->spake;
    if (ctx == NULL) {
        return SWX_E_STATE;
    }
    if (seed != NULL) {
        if (SPAKE2_generate_msg_seeded(ctx, out, &n, SWX_PAIR_MSG_LEN,
                                       secret, secret_len, seed) != 1) {
            return SWX_E_CRYPTO;
        }
    } else if (SPAKE2_generate_msg(ctx, out, &n, SWX_PAIR_MSG_LEN,
                                   secret, secret_len) != 1) {
        return SWX_E_CRYPTO;
    }
    *out_len = n;    /* SWX_PAIR_MSG_LEN */
    return SWX_OK;
}

int swx_session_invite(swx_session *s,
                       const uint8_t *secret, size_t secret_len,
                       uint8_t *out, size_t out_cap, size_t *out_len)
{
    return invite_impl(s, secret, secret_len, NULL, out, out_cap, out_len);
}

int swx_session_invite_seeded(swx_session *s,
                              const uint8_t *secret, size_t secret_len,
                              const uint8_t seed[SWX_GATE_SEED_LEN],
                              uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (seed == NULL) {
        return SWX_E_ARG;
    }
    return invite_impl(s, secret, secret_len, seed, out, out_cap, out_len);
}

int swx_session_reply(swx_session *s,
                      const uint8_t *secret, size_t secret_len,
                      const uint8_t *invite, size_t invite_len,
                      uint8_t *out, size_t out_cap, size_t *out_len)
{
    struct spake2_ctx_st *ctx;
    uint8_t pake_raw[SPAKE2_MAX_KEY_SIZE];
    uint8_t confirm[SWX_PAIR_CONFIRM_LEN];
    size_t n = 0, key_len = 0;
    int ret;

    if (s == NULL || invite == NULL || out == NULL || out_len == NULL) {
        return SWX_E_ARG;
    }
    if ((ret = secret_check(secret, secret_len)) != SWX_OK) {
        return ret;
    }
    if (s->state != SWX_ST_NEW || s->role != SWX_ROLE_RESPONDER) {
        return SWX_E_STATE;
    }
    if (invite_len != SWX_PAIR_MSG_LEN) {
        return SWX_E_FORMAT;
    }
    if (out_cap < SWX_PAIR_REPLY_LEN) {
        return SWX_E_LEN;
    }
    ctx = (struct spake2_ctx_st *) s->spake;
    if (ctx == NULL) {
        return SWX_E_STATE;
    }

    /* B's own share first, then the DH over A's share. A wrong 暗号 is
     * undetectable HERE (garbage keys, no confirmation path to B) — the
     * inviter's finish() rejects it and the first AEAD message settles
     * the rest (§4/§15). */
    if (SPAKE2_generate_msg(ctx, out, &n, SWX_PAIR_MSG_LEN,
                            secret, secret_len) != 1) {
        return SWX_E_CRYPTO;
    }
    if (SPAKE2_process_msg(ctx, pake_raw, &key_len, sizeof pake_raw,
                           invite, invite_len) != 1) {
        return SWX_E_CRYPTO;
    }
    if ((ret = confirm_calc(confirm, pake_raw)) != SWX_OK ||
        (ret = derive(s, pake_raw)) != SWX_OK) {
        sodium_memzero(pake_raw, sizeof pake_raw);
        return ret;
    }
    memcpy(out + SWX_PAIR_MSG_LEN, confirm, SWX_PAIR_CONFIRM_LEN);
    *out_len = SWX_PAIR_REPLY_LEN;

    sodium_memzero(pake_raw, sizeof pake_raw);
    sodium_memzero(confirm, sizeof confirm);
    spake_burn(s);    /* responder burns pairing material immediately */
    return SWX_OK;
}

int swx_session_finish(swx_session *s, const uint8_t *reply, size_t reply_len)
{
    struct spake2_ctx_st *ctx;
    /* 重试快照(真机 BUG 修复 2026-11):SPAKE2_process_msg 单次消费——
     * 成功即把 ctx->state 推进到 key_generated,confirm 不匹配时若不回滚,
     * 发起方对后续任何回复码重试都会被 state 检查拒绝(表现为"暗号始终
     * 不一致")。§4/§5 的设计行为是"邀请码不必重发,B 重发回复码即可",
     * 故失败路径把 ctx 原样还原到 process_msg 之前。结构体含 my_name/
     * their_name 指针,但快照与还原都作用于同一活分配,指针值来回一致,
     * 无双重释放(swx_session.c 对该结构本就有 spake_burn 的 white-box
     * 先例);栈上副本用后即清(与 pake_raw 同级纪律)。 */
    struct spake2_ctx_st snapshot;
    uint8_t pake_raw[SPAKE2_MAX_KEY_SIZE];
    uint8_t confirm[SWX_PAIR_CONFIRM_LEN];
    size_t key_len = 0;
    int ret;

    if (s == NULL || reply == NULL) {
        return SWX_E_ARG;
    }
    if (s->state != SWX_ST_NEW || s->role != SWX_ROLE_INVITER) {
        return SWX_E_STATE;
    }
    if (reply_len != SWX_PAIR_REPLY_LEN) {
        return SWX_E_FORMAT;
    }
    ctx = (struct spake2_ctx_st *) s->spake;
    if (ctx == NULL) {
        return SWX_E_STATE;
    }

    memcpy(&snapshot, ctx, sizeof snapshot);
    if (SPAKE2_process_msg(ctx, pake_raw, &key_len, sizeof pake_raw,
                           reply, SWX_PAIR_MSG_LEN) != 1) {
        /* 份额解码失败:state 通常未被消费,回滚同样无害 */
        memcpy(ctx, &snapshot, sizeof snapshot);
        sodium_memzero(&snapshot, sizeof snapshot);
        return SWX_E_CRYPTO;
    }
    if ((ret = confirm_calc(confirm, pake_raw)) != SWX_OK) {
        memcpy(ctx, &snapshot, sizeof snapshot);
        sodium_memzero(&snapshot, sizeof snapshot);
        sodium_memzero(pake_raw, sizeof pake_raw);
        return ret;
    }
    /* 暗号一致性在这里裁决:confirm 不匹配 = 双端密钥不同,永不建立。
     * 回滚后发起方可凭同一邀请码重试下一条回复码 */
    if (sodium_memcmp(confirm, reply + SWX_PAIR_MSG_LEN,
                      SWX_PAIR_CONFIRM_LEN) != 0) {
        memcpy(ctx, &snapshot, sizeof snapshot);
        sodium_memzero(&snapshot, sizeof snapshot);
        sodium_memzero(pake_raw, sizeof pake_raw);
        sodium_memzero(confirm, sizeof confirm);
        return SWX_E_CRYPTO;
    }
    ret = derive(s, pake_raw);

    sodium_memzero(pake_raw, sizeof pake_raw);
    sodium_memzero(confirm, sizeof confirm);
    sodium_memzero(&snapshot, sizeof snapshot);
    spake_burn(s);    /* inviter burns pairing material on completion */
    return ret;
}

int swx_session_sas(const swx_session *s, char out[SWX_SAS_DIGITS + 1])
{
    if (s == NULL || out == NULL) {
        return SWX_E_ARG;
    }
    /* established but imported sessions have no SAS (prk is gone) */
    if (s->state != SWX_ST_ESTABLISHED || s->sas[0] == '\0') {
        return SWX_E_STATE;
    }
    memcpy(out, s->sas, SWX_SAS_DIGITS + 1);
    return SWX_OK;
}

int swx_session_role(const swx_session *s)
{
    if (s == NULL || s->state == SWX_ST_DEAD) {
        return 0;
    }
    return s->role;
}

/* ---- padding ---- */

int swx_session_set_padding(swx_session *s, int enabled, uint32_t threshold_b64)
{
    if (s == NULL) {
        return SWX_E_ARG;
    }
    if (s->state == SWX_ST_DEAD) {
        return SWX_E_STATE;
    }
    if (enabled) {
        if (threshold_b64 < SWX_PAD_THRESHOLD_MIN ||
            threshold_b64 > SWX_PAD_THRESHOLD_MAX ||
            (threshold_b64 & 3u) != 0) {
            return SWX_E_ARG;
        }
        s->pad_threshold = (uint16_t) threshold_b64;
    }
    s->pad_on = (uint8_t) (enabled ? 1 : 0);
    return SWX_OK;
}

/* ---- counters ---- */

void swx_session_counters(const swx_session *s,
                          uint64_t *send_next, uint64_t *recv_hwm)
{
    if (s == NULL) {
        return;
    }
    if (send_next != NULL) {
        *send_next = s->send_next;
    }
    if (recv_hwm != NULL) {
        *recv_hwm = s->recv_hwm;
    }
}

/* ---- sealing core (one frame) ---- */

static int seal_frame(swx_session *s, uint8_t type,
                      const uint8_t *pt, size_t pt_len,
                      const uint8_t fp[SWX_FINGERPRINT_LEN],
                      uint32_t idx, uint32_t total,
                      uint8_t *wire_out, size_t wire_cap, size_t *wire_len)
{
    uint8_t key[32];
    uint8_t nonce[SWX_NONCE_LEN];
    uint8_t aad[SWX_AAD_LEN];
    uint8_t *ct;
    unsigned long long ct_len = 0;
    swx_frame f;
    uint8_t dir = (s->role == SWX_ROLE_INVITER) ? SWX_DIR_INVITER
                                                : SWX_DIR_RESPONDER;
    uint64_t counter = s->send_next;
    int ret;

    /* 计数器耗尽保护(三方审计四轮;三十一轮上限钳位):UINT64_MAX
     * 之外,(INT64_MAX, UINT64_MAX) 区间在 JNI 转有符号 Long 后
     * 变负数、持久化后 import 拒收,会话无法恢复——上限统一
     * SWX_COUNTER_MAX=INT64_MAX(2^63 帧在现实中不可达,防御的
     * 是恶意对端构造与损坏状态) */
    if (counter > SWX_COUNTER_MAX) {
        return SWX_E_STATE;
    }
    if (pt_len > SWX_FILE_PIECE_DEFAULT) {
        return SWX_E_LEN;
    }
    if (wire_cap < swx_frame_size(pt_len + SWX_TAG_LEN)) {
        return SWX_E_LEN;
    }
    ct = (uint8_t *) sodium_malloc(pt_len + SWX_TAG_LEN);
    if (ct == NULL) {
        return SWX_E_LEN;
    }

    if ((ret = swx_msg_key(key, s->session_key, dir, counter)) != SWX_OK) {
        goto out;
    }
    randombytes_buf(nonce, sizeof nonce);
    aad_build(aad, type, s->suite, counter, fp, idx, total);
    if (crypto_aead_chacha20poly1305_ietf_encrypt(
            ct, &ct_len, pt, (unsigned long long) pt_len,
            aad, SWX_AAD_LEN, NULL, nonce, key) != 0) {
        sodium_memzero(key, sizeof key);
        ret = SWX_E_CRYPTO;
        goto out;
    }
    sodium_memzero(key, sizeof key);

    memset(&f, 0, sizeof f);
    f.type = type;
    f.suite = s->suite;
    f.counter = counter;
    f.nonce = nonce;
    f.fingerprint = fp;
    f.chunk_index = idx;
    f.total_chunks = total;
    f.ct = ct;
    f.ct_len = (size_t) ct_len;
    if ((ret = swx_frame_encode(wire_out, wire_cap, wire_len, &f)) == SWX_OK) {
        /* transmission mask: header regions XOR-masked before the frame
         * leaves the core; the nonce region stays in the clear */
        uint8_t ks[SWX_MASK_LEN];
        ret = mask_keystream(ks, s->session_key, nonce);
        if (ret == SWX_OK) {
            ret = swx_frame_apply_mask(wire_out, *wire_len, ks);
        }
        sodium_memzero(ks, sizeof ks);
    }
    if (ret == SWX_OK) {
        s->send_next++;    /* counter consumed only on success */
        memcpy(s->last_fp, fp, SWX_FINGERPRINT_LEN);
        s->last_counter = counter;
        s->last_idx = idx;
        s->last_total = total;
    }

out:
    sodium_free(ct);
    return ret;
}

/* ---- text channel ---- */

static int seal_text_int(swx_session *s,
                         const uint8_t *pt, size_t pt_len,
                         uint8_t fp_out[SWX_FINGERPRINT_LEN],
                         char *pieces, size_t piece_stride,
                         uint32_t pieces_cap, uint32_t *n_pieces,
                         size_t pt_piece_target)
{
    uint8_t fp[SWX_FINGERPRINT_LEN];
    uint8_t *piece;
    size_t target;           /* plaintext size of a full piece */
    uint32_t total;
    int pad_base64;          /* 0x80 标记明文充盈(base64 出站路径) */
    int ret;

    if (s == NULL || pt == NULL || pieces == NULL || n_pieces == NULL) {
        return SWX_E_ARG;
    }
    if (s->state != SWX_ST_ESTABLISHED) {
        return SWX_E_STATE;
    }
    if (piece_stride < SWX_MAX_PIECE_B64 + 1) {
        return SWX_E_ARG;
    }
    if (pt_len > SWX_TEXT_MAX_PT) {
        return SWX_E_LEN;
    }

    if (pt_piece_target > 0) {
        /* 伪装出站(§16.8): 显式分片明文目标 = T×H/8−66,钳制物理上限;
         * 充盈在编码输出层(disguise 的 ≥T 下限语义),base64 明文标记不打 */
        target = pt_piece_target > SWX_MAX_PT_PIECE ? SWX_MAX_PT_PIECE
                                                    : pt_piece_target;
        if (target < 1) {
            target = 1;
        }
        pad_base64 = 0;
    } else {
        target = s->pad_on ? pad_target(s->pad_threshold) : SWX_MAX_PT_PIECE;
        pad_base64 = s->pad_on;
    }
    total = (uint32_t) ((pt_len + target - 1) / target);
    if (total == 0) {
        total = 1;    /* empty message occupies one piece */
    }
    if (total > pieces_cap || total > SWX_TEXT_MAX_PIECES) {
        return SWX_E_LEN;
    }

    randombytes_buf(fp, sizeof fp);
    piece = (uint8_t *) sodium_malloc(SWX_MAX_PT_PIECE);
    if (piece == NULL) {
        return SWX_E_LEN;
    }

    *n_pieces = 0;
    for (uint32_t i = 0; i < total; i++) {
        size_t off = (size_t) i * target;
        size_t seg = pt_len - off;
        size_t piece_pt;
        if (seg > target) {
            seg = target;
        }
        uint8_t wire[SWX_MAX_FRAME_BIN];
        size_t wire_len = 0;

        int padded = 0;
        if (pad_base64 && seg + 2 <= target) {
            /* [pt][0x80][0x00+]: the marker always carries at least one
             * 0x00, so plaintext legitimately ending in 0x80 (UTF-8
             * "呀" = E5 91 80) survives the receiver's strip. A piece
             * with room for only the lone 0x80 (or none) goes out
             * unpadded — its base64 still encodes to exactly the
             * threshold, so nothing leaks. */
            padded = 1;
            piece_pt = target;
            sodium_memzero(piece, piece_pt);
            memcpy(piece, pt + off, seg);
            piece[seg] = 0x80;
        } else {
            piece_pt = seg;
            memcpy(piece, pt + off, seg);
        }

        /* 填充存在性走线格式(三十六轮 NEW-01):带标记的片打
         * SWX_TYPE_TEXT_PADDED,接收端只对该类型剥标记;裸片/伪装片/
         * 无余量末片保持 SWX_TYPE_TEXT,按字节精确交付,标记歧义
         * 从根上消除(此前明文尾部恰为 [.. 0x80 0x00] 会被误剥) */
        ret = seal_frame(s, padded ? SWX_TYPE_TEXT_PADDED : SWX_TYPE_TEXT,
                         piece, piece_pt, fp, i, total,
                         wire, sizeof wire, &wire_len);
        if (ret != SWX_OK) {
            goto out;
        }
        ret = swx_b64_encode(pieces + (size_t) i * piece_stride,
                             piece_stride, wire, wire_len);
        if (ret != SWX_OK) {
            goto out;
        }
        (*n_pieces)++;
    }

    memcpy(s->last_fp, fp, sizeof fp);
    if (fp_out != NULL) {
        memcpy(fp_out, fp, sizeof fp);
    }
    ret = SWX_OK;

out:
    /* 明文片用毕即清(三方审计三十八轮):piece 持用户文本明文——
     *  sodium_free 在守护页未启用的构建(见 libsodium CMake 宏)
     *  退化为普通 free 不擦内容;守护态下亦走 munmap 不擦物理页。
     *  显式清零两态通吃;成功/失败共用此出口,一次清零覆盖全部
     *  迭代残留(前几片的明文字节在 seg 之外仍驻留) */
    sodium_memzero(piece, SWX_MAX_PT_PIECE);
    sodium_free(piece);
    return ret;
}

int swx_session_seal_text(swx_session *s,
                          const uint8_t *pt, size_t pt_len,
                          uint8_t fp_out[SWX_FINGERPRINT_LEN],
                          char *pieces, size_t piece_stride,
                          uint32_t pieces_cap, uint32_t *n_pieces)
{
    return seal_text_int(s, pt, pt_len, fp_out, pieces, piece_stride,
                         pieces_cap, n_pieces, 0);
}

/* 伪装出站(§16.8): 显式分片明文目标 pt_piece_target(0 = 旧行为)。
 * base64 片不产出(明文标记充盈关闭),调用方自行按片字节渲染外衣。 */
int swx_session_seal_text_capped(swx_session *s,
                                 const uint8_t *pt, size_t pt_len,
                                 uint8_t fp_out[SWX_FINGERPRINT_LEN],
                                 char *pieces, size_t piece_stride,
                                 uint32_t pieces_cap, uint32_t *n_pieces,
                                 size_t pt_piece_target)
{
    return seal_text_int(s, pt, pt_len, fp_out, pieces, piece_stride,
                         pieces_cap, n_pieces, pt_piece_target);
}

static int reasm_stash(swx_session *s, const swx_frame *v,
                       const uint8_t *pt, size_t pt_len)
{
    swx_reasm *r = s->reasm;

    if (v->total_chunks == 0 || v->total_chunks > SWX_REASM_MAX_PIECES ||
        v->chunk_index >= v->total_chunks) {
        return SWX_E_FORMAT;
    }
    if (r == NULL || r->total != v->total_chunks ||
        memcmp(r->fp, v->fingerprint, SWX_FINGERPRINT_LEN) != 0) {
        /* new logical message: abandon any incomplete predecessor */
        if (r == NULL) {
            r = (swx_reasm *) sodium_malloc(sizeof *r);
            if (r == NULL) {
                return SWX_E_LEN;
            }
            s->reasm = r;
        }
        reasm_reset(r);
        memcpy(r->fp, v->fingerprint, SWX_FINGERPRINT_LEN);
        r->total = v->total_chunks;
    }
    if (r->have[v->chunk_index]) {
        return SWX_E_FORMAT;    /* duplicate index */
    }
    memcpy(r->buf + (size_t) v->chunk_index * SWX_MAX_PT_PIECE, pt, pt_len);
    r->len[v->chunk_index] = pt_len;
    r->have[v->chunk_index] = 1;
    r->got++;
    r->used += pt_len;
    return SWX_OK;
}

/* Shared open path for data frames. view_out (nullable) receives a copy of
 * the decoded view; hdr is caller-owned scratch that receives the unmasked
 * 50-byte header — view pointers into it must not outlive the caller. */
static int open_data(swx_session *s, uint8_t want_type,
                     const uint8_t *wire, size_t wire_len,
                     uint8_t fp_out[SWX_FINGERPRINT_LEN], swx_frame *view_out,
                     uint8_t hdr[SWX_DATA_FIXED_LEN],
                     uint8_t *pt_out, size_t pt_cap, size_t *pt_len)
{
    swx_frame v;
    uint8_t key[32];
    uint8_t ks[SWX_MASK_LEN];
    uint8_t aad[SWX_AAD_LEN];
    unsigned long long m_len = 0;
    uint8_t dir;
    int ret;

    /* 参数检查先行(三方审计二十九轮 NEW-01):dir 计算曾在此处
     *  直接解引用 s->role,NULL 句柄先崩(SIGSEGV)而非 SWX_E_ARG;
     *  pt_out 是 AEAD 解密目标,同样纳入检查 */
    if (s == NULL || wire == NULL || pt_len == NULL || hdr == NULL ||
        pt_out == NULL) {
        return SWX_E_ARG;
    }
    dir = (s->role == SWX_ROLE_INVITER) ? SWX_DIR_RESPONDER
                                        : SWX_DIR_INVITER;
    if (s->state != SWX_ST_ESTABLISHED) {
        return SWX_E_STATE;
    }
    if (wire_len < SWX_DATA_FIXED_LEN + SWX_TAG_LEN) {
        return SWX_E_FORMAT;
    }
    /* transmission mask: unmask a local header copy, then parse it
     * (wrong session / tampered header or nonce -> garbage magic) */
    memcpy(hdr, wire, SWX_DATA_FIXED_LEN);
    ret = mask_keystream(ks, s->session_key,
                         wire + SWX_HEADER_LEN + SWX_COUNTER_LEN);
    if (ret == SWX_OK) {
        ret = swx_frame_apply_mask(hdr, SWX_DATA_FIXED_LEN, ks);
    }
    sodium_memzero(ks, sizeof ks);
    if (ret != SWX_OK) {
        return ret;
    }
    if ((ret = swx_frame_parse_data(&v, hdr, wire, wire_len)) != SWX_OK) {
        return ret;
    }
    /* 文本通道双类型(三十六轮 NEW-01):SWX_TYPE_TEXT=裸片(明文无
     * 0x80 标记,按字节精确交付),SWX_TYPE_TEXT_PADDED=带标记充盈片
     * (接收端剥标记);填充存在性由线格式承载而非猜测。文件通道
     * 恒 SWX_TYPE_FILE 精确匹配 */
    if (v.type != want_type &&
        !(want_type == SWX_TYPE_TEXT && v.type == SWX_TYPE_TEXT_PADDED)) {
        return SWX_E_TYPE;
    }
    /* 保留 counter 拒收(三方审计四轮;三十一轮上限钳位):超过
     * SWX_COUNTER_MAX=INT64_MAX 的计数器在 AEAD 与状态更新之前
     * 拒绝——合法对端永不达到(发送侧同限),携带者只能来自恶意
     * 构造或损坏状态;若放行,认证成功会把 recv_hwm 推到 JNI 有
     * 符号域之外,持久化后该会话无法通过 import 恢复 */
    if (v.counter > SWX_COUNTER_MAX) {
        return SWX_E_FORMAT;
    }
    if (v.counter <= s->recv_hwm) {
        /* 乱序补片豁免(2026-11,所有者指示"对号入座式组装"):同指纹的
         * 进行中消息放行到认证与槽位查重——重放已收片由 have[idx] 拒,
         * 旧消息片(指纹不同/重组器空闲)仍 REPLAY,高水位的消息间防重放
         * 不变;伪造帧无密钥过不了 AEAD(密钥绑定 counter+AAD 绑定
         * 指纹/片序)。逐片交付把粘贴顺序交给了用户,乱序从边缘变常态。 */
        const swx_reasm *r = s->reasm;
        if (r == NULL || r->total == 0 || r->got >= r->total ||
            memcmp(r->fp, v.fingerprint, SWX_FINGERPRINT_LEN) != 0) {
            return SWX_E_REPLAY;
        }
    }
    if (v.ct_len > SWX_FILE_PIECE_DEFAULT + SWX_TAG_LEN ||
        v.ct_len < SWX_TAG_LEN || pt_cap < v.ct_len - SWX_TAG_LEN) {
        return SWX_E_LEN;
    }
    if ((ret = swx_msg_key(key, s->session_key, dir, v.counter)) != SWX_OK) {
        return ret;
    }
    aad_build(aad, v.type, v.suite, v.counter, v.fingerprint,
              v.chunk_index, v.total_chunks);
    ret = crypto_aead_chacha20poly1305_ietf_decrypt(
        pt_out, &m_len, NULL, v.ct, (unsigned long long) v.ct_len,
        aad, SWX_AAD_LEN, v.nonce, key);
    sodium_memzero(key, sizeof key);
    if (ret != 0) {
        return SWX_E_CRYPTO;
    }

    /* authentic frame: advance high-water and record bookkeeping.
     * max semantics: out-of-order pieces admitted via the in-flight
     * exemption carry a lower counter than the hwm already reached —
     * they must never pull it back (a regressed hwm would let replays
     * of higher-counter pieces slip past the gate). */
    /* 高水位推进点(三方审计二十九轮 NEW-02 语义明示):认证成功
     *  即消费——此后的一切失败(含调用方 pt_cap 不足的 SWX_E_LEN)
     *  都不回滚,重试同帧必 E_REPLAY;调用方必须按最大容量
     *  (SWX_TEXT_MAX_PT)提供缓冲,该语义由 host 回归测试钉死 */
    if (v.counter > s->recv_hwm) {
        s->recv_hwm = v.counter;
    }
    memcpy(s->last_fp, v.fingerprint, SWX_FINGERPRINT_LEN);
    s->last_counter = v.counter;
    s->last_idx = v.chunk_index;
    s->last_total = v.total_chunks;
    if (fp_out != NULL) {
        memcpy(fp_out, v.fingerprint, SWX_FINGERPRINT_LEN);
    }
    if (view_out != NULL) {
        *view_out = v;
    }
    *pt_len = (size_t) m_len;
    return SWX_OK;
}

int swx_session_open_text(swx_session *s,
                          const uint8_t *wire, size_t wire_len,
                          uint8_t fp_out[SWX_FINGERPRINT_LEN],
                          uint8_t *pt_out, size_t pt_cap, size_t *pt_len)
{
    swx_frame v;
    uint8_t scratch[SWX_MAX_PT_PIECE];
    uint8_t hdr[SWX_DATA_FIXED_LEN];
    size_t raw_len = 0, len;
    int ret;

    if (wire_len > SWX_MAX_FRAME_BIN) {
        return SWX_E_FORMAT;    /* text channel pieces are base64-bounded */
    }
    ret = open_data(s, SWX_TYPE_TEXT, wire, wire_len, fp_out, &v,
                    hdr, scratch, sizeof scratch, &raw_len);
    if (ret != SWX_OK) {
        /* 栈上明文用毕即清(三方审计二十七轮将来项,清账批):失败
         *  路径 scratch 可能已写入部分明文,一并清 */
        sodium_memzero(scratch, sizeof scratch);
        return ret;
    }

    /* 只剥带标记的片(三十六轮 NEW-01):填充存在性由帧类型
     * SWX_TYPE_TEXT_PADDED 携带;裸片/伪装片按字节精确交付,
     * 明文尾部 [.. 0x80 0x00] 不再被误判(审计 C2 80 00 复现) */
    len = v.type == SWX_TYPE_TEXT_PADDED ? pad_strip(scratch, raw_len) : raw_len;

    if (v.total_chunks == 1) {
        /* 十五轮 SWX-AUDIT-29:单片消息唯一合法 idx=0——原先直接
         * 返回明文绕过了 reasm_stash 的边界检查,total=1 而 idx≠0
         * 的认证帧会被当正常文本接受(idx≥total 属帧格式非法) */
        if (v.chunk_index != 0) {
            sodium_memzero(scratch, sizeof scratch);
            return SWX_E_FORMAT;
        }
        if (pt_cap < len) {
            /* E_LEN=消息已消费(NEW-02 语义):认证已过、高水位已
             *  推进,重试同帧必 E_REPLAY;缓冲不足不是可重试错误 */
            sodium_memzero(scratch, sizeof scratch);
            return SWX_E_LEN;
        }
        memcpy(pt_out, scratch, len);
        *pt_len = len;
        /* 十五轮 SWX-AUDIT-32:单片=一条新逻辑消息,须终结旧的未完成
         * 重组状态(与 reasm_stash"新指纹弃旧"同语义);否则 A0→B→A1
         * 时序下,扣留的旧片凭指纹豁免在 B 交付后再度完成 A(旧消息
         * 在新消息之后二次交付,违反重组状态机设计规则) */
        if (s->reasm != NULL) {
            reasm_reset(s->reasm);
        }
        sodium_memzero(scratch, sizeof scratch);
        return SWX_OK;
    }

    /* multi-piece: stash, assemble when the last piece arrives */
    if ((ret = reasm_stash(s, &v, scratch, len)) != SWX_OK) {
        sodium_memzero(scratch, sizeof scratch);
        return ret;
    }
    sodium_memzero(scratch, sizeof scratch);    /* 本片已入重组器,副本即清 */
    {
        swx_reasm *r = s->reasm;
        if (r->got < r->total) {
            return SWX_E_PARTIAL;
        }
        if (r->used > pt_cap) {
            return SWX_E_LEN;
        }
        size_t off = 0;
        for (uint32_t i = 0; i < r->total; i++) {
            memcpy(pt_out + off,
                   r->buf + (size_t) i * SWX_MAX_PT_PIECE, r->len[i]);
            off += r->len[i];
        }
        *pt_len = off;
        reasm_reset(r);    /* ready for the next logical message */
    }
    return SWX_OK;
}

int swx_session_open_file_frame(swx_session *s,
                                const uint8_t *wire, size_t wire_len,
                                uint8_t fp_out[SWX_FINGERPRINT_LEN],
                                uint8_t *pt_out, size_t pt_cap, size_t *pt_len)
{
    uint8_t hdr[SWX_DATA_FIXED_LEN];
    return open_data(s, SWX_TYPE_FILE, wire, wire_len, fp_out, NULL,
                     hdr, pt_out, pt_cap, pt_len);
}

int swx_session_reasm_state(const swx_session *s,
                            uint32_t *got, uint32_t *total)
{
    const swx_reasm *r;

    if (s == NULL || got == NULL || total == NULL) {
        return SWX_E_ARG;
    }
    r = s->reasm;
    if (r == NULL || r->total == 0) {
        *got = 0;
        *total = 0;
        return SWX_OK;
    }
    *got = r->got;
    *total = r->total;
    return SWX_OK;
}

int swx_session_last_frame(const swx_session *s,
                           uint8_t fp_out[SWX_FINGERPRINT_LEN],
                           uint64_t *counter, uint32_t *chunk_index,
                           uint32_t *total_chunks)
{
    if (s == NULL) {
        return SWX_E_ARG;
    }
    if (s->state != SWX_ST_ESTABLISHED) {
        return SWX_E_STATE;
    }
    if (fp_out != NULL) {
        memcpy(fp_out, s->last_fp, SWX_FINGERPRINT_LEN);
    }
    if (counter != NULL) {
        *counter = s->last_counter;
    }
    if (chunk_index != NULL) {
        *chunk_index = s->last_idx;
    }
    if (total_chunks != NULL) {
        *total_chunks = s->last_total;
    }
    return SWX_OK;
}

/* ---- file channel ---- */

/* Plain-stream position of the next unfed byte (meta prefix included). */
static uint64_t file_plain_pos(const swx_file_sealer *se)
{
    return 4 + se->meta_len + se->fed;
}

/* Bytes the next seal_chunk call may accept: never spans a chunk boundary.
 * Zero-room happens exactly when the file is fully fed (possibly empty). */
static size_t file_room(const swx_file_sealer *se)
{
    uint64_t pos = file_plain_pos(se);
    uint64_t left = se->file_size - se->fed;
    uint64_t room = se->chunk_size - (pos % se->chunk_size);
    return (size_t) (left < room ? left : room);
}

int swx_file_seal_begin(swx_file_sealer **se, swx_session *s,
                        const uint8_t *meta, size_t meta_len,
                        uint64_t file_size, uint32_t chunk_size,
                        uint8_t fp_out[SWX_FINGERPRINT_LEN])
{
    swx_file_sealer *e;

    if (se == NULL || s == NULL || (meta == NULL && meta_len > 0)) {
        return SWX_E_ARG;
    }
    if (s->state != SWX_ST_ESTABLISHED) {
        return SWX_E_STATE;
    }
    if (meta_len > SWX_FILE_META_MAX) {
        return SWX_E_ARG;
    }
    if (chunk_size == 0) {
        chunk_size = SWX_FILE_PIECE_DEFAULT;
    }
    if (chunk_size < 256 || chunk_size > SWX_FILE_PIECE_DEFAULT ||
        (uint64_t) meta_len + 4 + SWX_TAG_LEN >= chunk_size) {
        return SWX_E_ARG;
    }
    /* 文件总长域检查(三方审计三轮):file_size 经 JNI 的 jlong 有符号转
     * 换可携带负数回绕值(-1 → UINT64_MAX),4+meta+size 加法再回绕令
     * total_chunks 算出极小值,seal_done 提前为真,产出不完整 .swx。
     * 先单项钳 file_size(防左式加法自身回绕),再钳总长——上界
     * UINT32_MAX×chunk_size 同时保证分片数落在 uint32 域内(远小于
     * UINT64_MAX,加法安全);Kotlin 层 require(size>=0) 是第一道,
     * 此为第三道纵深 */
    if (file_size > (uint64_t) UINT32_MAX * chunk_size) {
        return SWX_E_ARG;
    }
    if ((uint64_t) meta_len + 4 + file_size > (uint64_t) UINT32_MAX * chunk_size) {
        return SWX_E_ARG;
    }

    e = (swx_file_sealer *) sodium_malloc(sizeof *e);
    if (e == NULL) {
        return SWX_E_LEN;
    }
    sodium_memzero(e, sizeof *e);
    e->s = s;
    e->chunk_size = chunk_size;
    e->meta_len = (uint32_t) meta_len;
    e->file_size = file_size;
    e->total_plain = 4 + (uint64_t) meta_len + file_size;
    if (meta_len > 0) {
        memcpy(e->meta, meta, meta_len);
    }
    randombytes_buf(e->fp, sizeof e->fp);

    memcpy(s->last_fp, e->fp, sizeof e->fp);
    if (fp_out != NULL) {
        memcpy(fp_out, e->fp, sizeof e->fp);
    }
    *se = e;
    return SWX_OK;
}

size_t swx_file_chunk_room(const swx_file_sealer *se)
{
    if (se == NULL || se->fed >= se->file_size) {
        return 0;
    }
    return file_room(se);
}

uint32_t swx_file_total_chunks(const swx_file_sealer *se)
{
    if (se == NULL) {
        return 0;
    }
    return (uint32_t) ((se->total_plain + se->chunk_size - 1) / se->chunk_size);
}

int swx_file_seal_done(const swx_file_sealer *se)
{
    return se != NULL && se->emitted >= swx_file_total_chunks(se);
}

void swx_file_seal_free(swx_file_sealer *se)
{
    if (se == NULL) {
        return;
    }
    sodium_memzero(se, sizeof *se);
    sodium_free(se);
}

/* Feeding contract: every call passes exactly swx_file_chunk_room() bytes
 * (the final call passes the remainder; an empty file passes zero bytes
 * once to emit the metadata-only chunk). Chunks therefore never span a
 * chunk boundary and indices stay unique. */
int swx_file_seal_chunk(swx_file_sealer *se,
                        const uint8_t *data, size_t data_len,
                        uint8_t *wire_out, size_t wire_cap, size_t *wire_len)
{
    uint8_t *pt;
    size_t pt_len, head = 0, room;
    uint32_t idx, total;
    int ret;

    if (se == NULL || (data == NULL && data_len > 0) || wire_out == NULL ||
        wire_len == NULL) {
        return SWX_E_ARG;
    }
    total = swx_file_total_chunks(se);
    if (se->emitted >= total) {
        return SWX_E_STATE;
    }
    room = file_room(se);
    if (data_len != room) {
        return SWX_E_ARG;
    }

    idx = se->emitted;
    pt = (uint8_t *) sodium_malloc(se->chunk_size);
    if (pt == NULL) {
        return SWX_E_LEN;
    }
    sodium_memzero(pt, se->chunk_size);

    if (se->fed == 0) {
        put32be(pt, se->meta_len);
        memcpy(pt + 4, se->meta, se->meta_len);
        head = 4 + se->meta_len;
    }
    /* 零长拷贝守卫(三方审计三十一轮,UBSan 实证):data==NULL 与
     *  data_len==0 是空文件的合法输入(参数检查明示允许),但
     *  memcpy(dst, NULL, 0) 仍是 UB——空块直接跳过 */
    if (data_len > 0) {
        memcpy(pt + head, data, data_len);
    }
    pt_len = head + data_len;

    if (se->s->pad_on && se->fed + data_len == se->file_size &&
        pt_len < se->chunk_size) {
        /* pad the final chunk to the full bucket: [pt][0x80][0x00*] */
        pt[pt_len] = 0x80;
        pt_len = se->chunk_size;
    }

    ret = seal_frame(se->s, SWX_TYPE_FILE, pt, pt_len, se->fp, idx, total,
                     wire_out, wire_cap, wire_len);
    if (ret == SWX_OK) {
        se->fed += data_len;
        se->emitted++;
    }
    /* 明文块用毕即清(三方审计三十八轮):pt 持文件内容与首片元数据
     *  (文件名明文 JSON),同 seal_text_int 的清零理由;成功/失败
     *  共用此出口 */
    sodium_memzero(pt, se->chunk_size);
    sodium_free(pt);
    return ret;
}

/* ---- state export/import (§6) ---- */

#define SWX_STATE_MAGIC "SWXS"
#define SWX_STATE_VER   1
#define SWX_STATE_LEN   60    /* magic4 ver1 role1 suite1 flags1 thresh2 rsv2
                              * key32 blake2b-128(16) */

int swx_session_export(const swx_session *s,
                       uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t blob[SWX_STATE_LEN];

    if (s == NULL || out == NULL || out_len == NULL) {
        return SWX_E_ARG;
    }
    if (s->state != SWX_ST_ESTABLISHED) {
        return SWX_E_STATE;
    }
    if (out_cap < sizeof blob) {
        return SWX_E_LEN;
    }

    memcpy(blob, SWX_STATE_MAGIC, 4);
    blob[4] = SWX_STATE_VER;
    blob[5] = s->role;
    blob[6] = s->suite;
    blob[7] = (uint8_t) (s->pad_on ? 1 : 0);
    blob[8] = (uint8_t) (s->pad_threshold >> 8);
    blob[9] = (uint8_t) s->pad_threshold;
    blob[10] = 0;
    blob[11] = 0;
    memcpy(blob + 12, s->session_key, 32);
    crypto_generichash(blob + 44, 16, blob, 44, NULL, 0);

    memcpy(out, blob, sizeof blob);
    *out_len = sizeof blob;
    sodium_memzero(blob, sizeof blob);
    return SWX_OK;
}

int swx_state_flip_role(uint8_t *blob, size_t len)
{
    uint8_t mac[16];

    if (blob == NULL || len != SWX_STATE_LEN ||
        memcmp(blob, SWX_STATE_MAGIC, 4) != 0 || blob[4] != SWX_STATE_VER) {
        return SWX_E_IO;
    }
    crypto_generichash(mac, 16, blob, 44, NULL, 0);
    if (memcmp(mac, blob + 44, 16) != 0) {
        return SWX_E_IO;
    }
    if (blob[5] == SWX_ROLE_INVITER) {
        blob[5] = SWX_ROLE_RESPONDER;
    } else if (blob[5] == SWX_ROLE_RESPONDER) {
        blob[5] = SWX_ROLE_INVITER;
    } else {
        return SWX_E_IO;
    }
    crypto_generichash(blob + 44, 16, blob, 44, NULL, 0);
    return SWX_OK;
}

int swx_session_import(swx_session **out,
                       const uint8_t *in, size_t in_len,
                       uint64_t send_next, uint64_t recv_hwm)
{
    uint8_t mac[16];
    uint16_t thresh;
    swx_session *s = NULL;
    int ret;

    if (out == NULL || in == NULL) {
        return SWX_E_ARG;
    }
    if (in_len != SWX_STATE_LEN || memcmp(in, SWX_STATE_MAGIC, 4) != 0 ||
        in[4] != SWX_STATE_VER) {
        return SWX_E_IO;
    }
    crypto_generichash(mac, 16, in, 44, NULL, 0);
    if (memcmp(mac, in + 44, 16) != 0) {
        return SWX_E_IO;
    }
    if (in[5] != SWX_ROLE_INVITER && in[5] != SWX_ROLE_RESPONDER) {
        return SWX_E_IO;
    }
    if (in[6] != SWX_SUITE_CHACHA) {
        return SWX_E_UNSUPPORTED;
    }
    thresh = (uint16_t) ((in[8] << 8) | in[9]);
    if ((in[7] & 1) &&
        (thresh < SWX_PAD_THRESHOLD_MIN || thresh > SWX_PAD_THRESHOLD_MAX ||
         (thresh & 3u) != 0)) {
        return SWX_E_IO;
    }
    /* 计数器 fail-closed(三方审计三轮;三十一轮上限钳位):
     *  send_next==0 属号段未初始化或持久层损坏回滚,静默恢复成 1
     *  会重用旧号(重用号破坏防重放,跳号无害但回滚不是跳号);
     *  超过 SWX_COUNTER_MAX=INT64_MAX 令 JNI 转有符号 Long 变负
     *  (持久化后不可恢复,MAX 回绕同属);recv_hwm 同限。一律拒,
     *  不产生活会话;检查在 session_alloc 之前,拒绝路径零分配
     *  零泄漏 */
    if (send_next == 0 || send_next > SWX_COUNTER_MAX ||
        recv_hwm > SWX_COUNTER_MAX) {
        return SWX_E_IO;
    }

    if ((ret = session_alloc(&s)) != SWX_OK) {
        return ret;
    }
    s->state = SWX_ST_ESTABLISHED;
    s->role = in[5];
    s->suite = in[6];
    s->pad_on = in[7] & 1;
    s->pad_threshold = thresh;
    memcpy(s->session_key, in + 12, 32);
    s->sas[0] = '\0';    /* prk is gone; SAS exists only at pairing time */
    s->send_next = send_next;
    s->recv_hwm = recv_hwm;
    *out = s;
    return SWX_OK;
}
