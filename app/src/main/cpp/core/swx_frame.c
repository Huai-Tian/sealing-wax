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
#include "swx_frame.h"

#include <string.h>

static void swx_store64be(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t) (v & 0xff);
        v >>= 8;
    }
}

static uint64_t swx_load64be(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

static void swx_store32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static uint32_t swx_load32be(const uint8_t *p)
{
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) |
           ((uint32_t) p[2] << 8) | (uint32_t) p[3];
}

size_t swx_frame_size(size_t ct_len)
{
    /* 溢出饱和(三方审计三十轮 NEW-06):固定头+密文长在 ct_len
     *  巨大时回绕成小值,曾令 encode 的容量检查失效后超大
     *  memcpy SIGSEGV(审计构造 ct_len=SIZE_MAX-49 复现);
     *  饱和到 SIZE_MAX 令一切现实的 out_cap < need 成立,
     *  调用方安全走 SWX_E_LEN */
    if (ct_len > SIZE_MAX - SWX_DATA_FIXED_LEN) {
        return SIZE_MAX;
    }
    return SWX_DATA_FIXED_LEN + ct_len;
}

int swx_frame_encode(uint8_t *out, size_t out_cap, size_t *out_len,
                     const swx_frame *f)
{
    if (out == NULL || out_len == NULL || f == NULL) {
        return SWX_E_ARG;
    }
    if (f->suite != SWX_SUITE_CHACHA) {
        return SWX_E_FORMAT;
    }

    if (f->type != SWX_TYPE_TEXT && f->type != SWX_TYPE_FILE &&
        f->type != SWX_TYPE_TEXT_PADDED) {
        return SWX_E_TYPE;
    }
    /* 分片字段关系防御(批LL 三十轮 P4,三十轮 API 建议):与 decode
     * 侧的格式不变量对齐(total>=1 且 idx<total)——现有调用点(文
     * 本重组器/文件封缄器)已约束,此为对内部调用者的独立防线,
     * 产出帧永远不携带非法分片字段上 wire */
    if (f->total_chunks == 0 || f->chunk_index >= f->total_chunks) {
        return SWX_E_FORMAT;
    }
    if (f->nonce == NULL || f->fingerprint == NULL ||
        (f->ct == NULL && f->ct_len > 0)) {
        return SWX_E_ARG;
    }
    size_t need = swx_frame_size(f->ct_len);
    if (out_cap < need) {
        return SWX_E_LEN;
    }
    memcpy(out, SWX_MAGIC, SWX_MAGIC_LEN);
    out[4] = f->type;
    out[5] = f->suite;
    swx_store64be(out + SWX_HEADER_LEN, f->counter);
    memcpy(out + SWX_HEADER_LEN + SWX_COUNTER_LEN, f->nonce, SWX_NONCE_LEN);
    memcpy(out + 26, f->fingerprint, SWX_FINGERPRINT_LEN);
    swx_store32be(out + 42, f->chunk_index);
    swx_store32be(out + 46, f->total_chunks);
    if (f->ct_len > 0) {
        memcpy(out + SWX_DATA_FIXED_LEN, f->ct, f->ct_len);
    }
    *out_len = need;
    return SWX_OK;
}

int swx_frame_decode(swx_frame *out, const uint8_t *in, size_t in_len)
{
    if (out == NULL || in == NULL) {
        return SWX_E_ARG;
    }
    if (in_len < SWX_HEADER_LEN) {
        return SWX_E_FORMAT;
    }
    if (memcmp(in, SWX_MAGIC, SWX_MAGIC_LEN) != 0) {
        return SWX_E_FORMAT;
    }

    memset(out, 0, sizeof(*out));
    out->type = in[4];
    out->suite = in[5];

    if (out->suite != SWX_SUITE_CHACHA) {
        return SWX_E_UNSUPPORTED;
    }

    if (out->type != SWX_TYPE_TEXT && out->type != SWX_TYPE_FILE &&
        out->type != SWX_TYPE_TEXT_PADDED) {
        return SWX_E_TYPE;
    }
    if (in_len < SWX_DATA_FIXED_LEN + SWX_TAG_LEN) {
        return SWX_E_FORMAT;
    }
    out->counter = swx_load64be(in + SWX_HEADER_LEN);
    out->nonce = in + SWX_HEADER_LEN + SWX_COUNTER_LEN;
    out->fingerprint = in + 26;
    out->chunk_index = swx_load32be(in + 42);
    out->total_chunks = swx_load32be(in + 46);
    /* 分片字段关系=格式不变量(三十六轮):total==0 与 idx>=total 在
     *  公共解析层统一拒,不再依赖文本重组器/文件 Kotlin 层各自为政
     *  (合法发送端恒写 total>=1 且 idx<total;认证帧携带非法字段=
     *  恶意对端或损坏状态,fail-closed) */
    if (out->total_chunks == 0 || out->chunk_index >= out->total_chunks) {
        return SWX_E_FORMAT;
    }
    out->ct = in + SWX_DATA_FIXED_LEN;
    out->ct_len = in_len - SWX_DATA_FIXED_LEN;
    return SWX_OK;
}

int swx_frame_apply_mask(uint8_t *buf, size_t len, const uint8_t ks[SWX_MASK_LEN])
{
    if (buf == NULL || ks == NULL) {
        return SWX_E_ARG;
    }
    if (len < SWX_DATA_FIXED_LEN) {
        return SWX_E_LEN;
    }
    for (size_t i = 0; i < SWX_HEADER_LEN + SWX_COUNTER_LEN; i++) {
        buf[i] ^= ks[i];
    }
    for (size_t i = 26; i < SWX_DATA_FIXED_LEN; i++) {
        buf[i] ^= ks[SWX_HEADER_LEN + SWX_COUNTER_LEN + (i - 26)];
    }
    return SWX_OK;
}

int swx_frame_parse_data(swx_frame *out, const uint8_t hdr[SWX_DATA_FIXED_LEN],
                         const uint8_t *wire, size_t wire_len)
{
    if (out == NULL || hdr == NULL || wire == NULL) {
        return SWX_E_ARG;
    }
    if (wire_len < SWX_DATA_FIXED_LEN + SWX_TAG_LEN) {
        return SWX_E_FORMAT;
    }
    if (memcmp(hdr, SWX_MAGIC, SWX_MAGIC_LEN) != 0) {
        return SWX_E_FORMAT;
    }

    memset(out, 0, sizeof(*out));
    out->type = hdr[4];
    out->suite = hdr[5];

    if (out->suite != SWX_SUITE_CHACHA) {
        return SWX_E_UNSUPPORTED;
    }
    if (out->type != SWX_TYPE_TEXT && out->type != SWX_TYPE_FILE &&
        out->type != SWX_TYPE_TEXT_PADDED) {
        return SWX_E_TYPE;
    }

    out->counter = swx_load64be(hdr + SWX_HEADER_LEN);
    out->nonce = wire + SWX_HEADER_LEN + SWX_COUNTER_LEN; /* never masked */
    out->fingerprint = hdr + 26;
    out->chunk_index = swx_load32be(hdr + 42);
    out->total_chunks = swx_load32be(hdr + 46);
    /* 分片字段关系=格式不变量(三十六轮):同 swx_frame_decode,
     *  total==0 与 idx>=total 在公共解析层统一拒 */
    if (out->total_chunks == 0 || out->chunk_index >= out->total_chunks) {
        return SWX_E_FORMAT;
    }
    out->ct = wire + SWX_DATA_FIXED_LEN;
    out->ct_len = wire_len - SWX_DATA_FIXED_LEN;
    return SWX_OK;
}

int swx_frame_aad(uint8_t *aad_out, const uint8_t *wire, size_t wire_len)
{
    if (aad_out == NULL || wire == NULL) {
        return SWX_E_ARG;
    }
    if (wire_len < SWX_DATA_FIXED_LEN) {
        return SWX_E_FORMAT;
    }
    /* header + counter */
    memcpy(aad_out, wire, SWX_HEADER_LEN + SWX_COUNTER_LEN);
    /* fingerprint + chunk index + total chunks (skipping the nonce) */
    memcpy(aad_out + SWX_HEADER_LEN + SWX_COUNTER_LEN, wire + 26, 24);
    return SWX_OK;
}

/* ---- base64 ---- */

static const char SWX_B64_TAB[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t swx_b64_encoded_len(size_t bin_len)
{
    /* 溢出饱和(三方审计三十五轮):两级回绕——bin_len+2 在
     *  bin_len>SIZE_MAX-2 时回绕,(groups)*4 在 groups>SIZE_MAX/4
     *  时回绕,均会令长度缩成小值;饱和到 SIZE_MAX 使一切现实的
     *  out_cap 检查必然失败,调用方安全走 SWX_E_LEN。自然值恒为
     *  4 的倍数而 SIZE_MAX%4==3,饱和值与自然值域不重叠 */
    if (bin_len > SIZE_MAX - 2) {
        return SIZE_MAX;
    }
    size_t groups = (bin_len + 2) / 3;
    if (groups > SIZE_MAX / 4) {
        return SIZE_MAX;
    }
    return groups * 4;
}

int swx_b64_encode(char *out, size_t out_cap,
                   const uint8_t *in, size_t in_len)
{
    if (out == NULL || in == NULL) {
        return SWX_E_ARG;
    }
    size_t need = swx_b64_encoded_len(in_len);
    /* 写 need 字符加 NUL 共需 need+1 字节,等价写法 out_cap<=need;
     *  need 饱和为 SIZE_MAX 时 need+1 回绕成 0 会误过原检查,
     *  此写法对饱和值与自然值均正确拒绝 */
    if (out_cap <= need) {
        return SWX_E_LEN;
    }

    size_t o = 0, i = 0;
    while (i + 3 <= in_len) {
        uint32_t v = ((uint32_t) in[i] << 16) | ((uint32_t) in[i + 1] << 8) |
                     in[i + 2];
        out[o++] = SWX_B64_TAB[(v >> 18) & 63];
        out[o++] = SWX_B64_TAB[(v >> 12) & 63];
        out[o++] = SWX_B64_TAB[(v >> 6) & 63];
        out[o++] = SWX_B64_TAB[v & 63];
        i += 3;
    }

    size_t rem = in_len - i;
    if (rem == 1) {
        uint32_t v = (uint32_t) in[i] << 16;
        out[o++] = SWX_B64_TAB[(v >> 18) & 63];
        out[o++] = SWX_B64_TAB[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (rem == 2) {
        uint32_t v = ((uint32_t) in[i] << 16) | ((uint32_t) in[i + 1] << 8);
        out[o++] = SWX_B64_TAB[(v >> 18) & 63];
        out[o++] = SWX_B64_TAB[(v >> 12) & 63];
        out[o++] = SWX_B64_TAB[(v >> 6) & 63];
        out[o++] = '=';
    }
    out[o] = '\0';
    return SWX_OK;
}

static int swx_b64_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int swx_b64_decode(uint8_t *out, size_t out_cap, size_t *out_len,
                   const char *in, size_t in_len)
{
    if (out == NULL || out_len == NULL || in == NULL) {
        return SWX_E_ARG;
    }
    if (in_len == 0) {
        *out_len = 0; /* empty roundtrips to empty */
        return SWX_OK;
    }
    if ((in_len & 3) != 0) {
        return SWX_E_FORMAT;
    }

    size_t pad = 0;
    if (in[in_len - 1] == '=') pad++;
    if (in[in_len - 2] == '=') pad++;
    size_t data_len = in_len - pad;
    for (size_t i = 0; i < data_len; i++) {
        if (in[i] == '=') {
            return SWX_E_FORMAT; /* '=' is legal only at the very end */
        }
    }

    size_t groups = in_len / 4;
    size_t need = groups * 3 - pad;
    if (out_cap < need) {
        return SWX_E_LEN;
    }

    size_t o = 0;
    for (size_t g = 0; g < groups; g++) {
        const char *p = in + g * 4;
        int v0 = swx_b64_val(p[0]);
        int v1 = swx_b64_val(p[1]);
        int v2 = (g * 4 + 2 < data_len) ? swx_b64_val(p[2]) : 0;
        int v3 = (g * 4 + 3 < data_len) ? swx_b64_val(p[3]) : 0;
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
            return SWX_E_FORMAT;
        }
        /* 规范编码校验(三方审计三十四轮 NEW-06,RFC 4648 canonical):
         *  末组未用位须零——双填充 v1 低 4 位、单填充 v2 低 2 位;
         *  此前 AA== 与 AB== 解出同一字节,非规范编码静默通过 */
        if (g == groups - 1) {
            if (pad == 2 && (v1 & 0xF) != 0) {
                return SWX_E_FORMAT;
            }
            if (pad == 1 && (v2 & 0x3) != 0) {
                return SWX_E_FORMAT;
            }
        }
        uint32_t v = ((uint32_t) v0 << 18) | ((uint32_t) v1 << 12) |
                     ((uint32_t) v2 << 6) | (uint32_t) v3;
        out[o++] = (uint8_t) (v >> 16);
        if (g * 4 + 2 < data_len) out[o++] = (uint8_t) (v >> 8);
        if (g * 4 + 3 < data_len) out[o++] = (uint8_t) v;
    }
    *out_len = o;
    return SWX_OK;
}
