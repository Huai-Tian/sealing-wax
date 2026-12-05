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

#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond) do {                                                     \
    if (!(cond)) {                                                           \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
        failures++;                                                          \
        return 1;                                                            \
    }                                                                        \
} while (0)

static int test_data_roundtrip(void)
{
    uint8_t nonce[SWX_NONCE_LEN], fp[SWX_FINGERPRINT_LEN];
    uint8_t ct[SWX_TAG_LEN + 100];
    uint8_t wire[512];
    size_t n = 0;

    for (int i = 0; i < SWX_NONCE_LEN; i++) nonce[i] = (uint8_t) (i * 7);
    for (int i = 0; i < SWX_FINGERPRINT_LEN; i++) fp[i] = (uint8_t) (0x5A ^ i);
    for (int i = 0; i < sizeof ct; i++) ct[i] = (uint8_t) (i * 3);

    swx_frame f;
    memset(&f, 0, sizeof f);
    f.type = SWX_TYPE_TEXT;
    f.suite = SWX_SUITE_CHACHA;
    f.counter = 0x0102030405060708ULL;
    f.nonce = nonce;
    f.fingerprint = fp;
    f.chunk_index = 2;
    f.total_chunks = 9;
    f.ct = ct;
    f.ct_len = sizeof ct;

    CHECK(swx_frame_encode(wire, sizeof wire, &n, &f) == SWX_OK);
    CHECK(n == SWX_DATA_FIXED_LEN + sizeof ct);

    swx_frame g;
    CHECK(swx_frame_decode(&g, wire, n) == SWX_OK);
    CHECK(g.type == SWX_TYPE_TEXT);
    CHECK(g.counter == 0x0102030405060708ULL);
    CHECK(memcmp(g.nonce, nonce, SWX_NONCE_LEN) == 0);
    CHECK(memcmp(g.fingerprint, fp, SWX_FINGERPRINT_LEN) == 0);
    CHECK(g.chunk_index == 2);
    CHECK(g.total_chunks == 9);
    CHECK(g.ct_len == sizeof ct);
    CHECK(memcmp(g.ct, ct, sizeof ct) == 0);

    /* file type roundtrip */
    f.type = SWX_TYPE_FILE;
    CHECK(swx_frame_encode(wire, sizeof wire, &n, &f) == SWX_OK);
    CHECK(swx_frame_decode(&g, wire, n) == SWX_OK);
    CHECK(g.type == SWX_TYPE_FILE);

    /* truncation below minimum (fixed + tag) must be rejected */
    CHECK(swx_frame_decode(&g, wire, SWX_DATA_FIXED_LEN + SWX_TAG_LEN - 1)
          == SWX_E_FORMAT);

    /* tampered magic must be rejected */
    wire[0] = 'X';
    CHECK(swx_frame_decode(&g, wire, n) == SWX_E_FORMAT);
    wire[0] = 'S';

    /* retired pairing types (0x01/0x02) and unknown types must be rejected
     * on the data channel — never parsed */
    CHECK(swx_frame_encode(wire, sizeof wire, &n, &f) == SWX_OK);
    wire[4] = 0x01;
    CHECK(swx_frame_decode(&g, wire, n) == SWX_E_TYPE);
    wire[4] = 0x02;
    CHECK(swx_frame_decode(&g, wire, n) == SWX_E_TYPE);
    wire[4] = 0x77;
    CHECK(swx_frame_decode(&g, wire, n) == SWX_E_TYPE);

    /* unknown suite must be rejected with UNSUPPORTED, never parsed */
    CHECK(swx_frame_encode(wire, sizeof wire, &n, &f) == SWX_OK);
    wire[5] = 0x02;
    CHECK(swx_frame_decode(&g, wire, n) == SWX_E_UNSUPPORTED);

    /* 三方审计三十六轮:填充类型走数据通道合法往返(idx=2 < total=9);
     * 分片字段关系=格式不变量——total==0 与 idx>=total 在公共解析层
     * 统一拒,不再依赖各调用方自查(此处钉死解析层行为) */
    f.type = SWX_TYPE_TEXT_PADDED;
    CHECK(swx_frame_encode(wire, sizeof wire, &n, &f) == SWX_OK);
    CHECK(swx_frame_decode(&g, wire, n) == SWX_OK);
    CHECK(g.type == SWX_TYPE_TEXT_PADDED);

    CHECK(swx_frame_encode(wire, sizeof wire, &n, &f) == SWX_OK);
    wire[46] = wire[47] = wire[48] = wire[49] = 0;    /* total = 0 */
    CHECK(swx_frame_decode(&g, wire, n) == SWX_E_FORMAT);

    CHECK(swx_frame_encode(wire, sizeof wire, &n, &f) == SWX_OK);
    wire[42] = 0; wire[43] = 0; wire[44] = 0; wire[45] = 9;  /* idx == total */
    CHECK(swx_frame_decode(&g, wire, n) == SWX_E_FORMAT);

    return failures ? 1 : 0;
}

static int test_aad(void)
{
    uint8_t wire[SWX_DATA_FIXED_LEN + 32];
    uint8_t aad[SWX_AAD_LEN], expect[SWX_AAD_LEN];

    for (int i = 0; i < (int) sizeof wire; i++) wire[i] = (uint8_t) i;

    CHECK(swx_frame_aad(aad, wire, sizeof wire) == SWX_OK);

    /* AAD = wire[0..14) || wire[26..50) */
    memcpy(expect, wire, 14);
    memcpy(expect + 14, wire + 26, 24);
    CHECK(memcmp(aad, expect, SWX_AAD_LEN) == 0);

    /* short wire must be rejected */
    CHECK(swx_frame_aad(aad, wire, SWX_DATA_FIXED_LEN - 1) == SWX_E_FORMAT);

    return failures ? 1 : 0;
}

static int test_b64(void)
{
    const uint8_t bin[] = { 0x00, 0x01, 0x02, 0xFE, 0xFF };
    char enc[64];
    uint8_t dec[64];
    size_t dn = 0;

    /* known vectors */
    CHECK(swx_b64_encode(enc, sizeof enc, bin, 3) == SWX_OK);
    CHECK(strcmp(enc, "AAEC") == 0);
    CHECK(swx_b64_encode(enc, sizeof enc, bin, 1) == SWX_OK);
    CHECK(strcmp(enc, "AA==") == 0);
    CHECK(swx_b64_encode(enc, sizeof enc, bin, 2) == SWX_OK);
    CHECK(strcmp(enc, "AAE=") == 0);
    CHECK(swx_b64_encode(enc, sizeof enc, bin, 5) == SWX_OK);
    CHECK(strcmp(enc, "AAEC/v8=") == 0); /* cross-checked against system base64 */

    /* roundtrip of all sizes 0..64 */
    uint8_t buf[64], back[64];
    char rtenv[128];
    for (int len = 0; len <= 64; len++) {
        for (int i = 0; i < len; i++) buf[i] = (uint8_t) (i * 31 + len);
        CHECK(swx_b64_encode(rtenv, sizeof rtenv, buf, (size_t) len) == SWX_OK);
        CHECK(strlen(rtenv) == swx_b64_encoded_len((size_t) len));
        CHECK(swx_b64_decode(back, sizeof back, &dn, rtenv, strlen(rtenv))
              == SWX_OK);
        CHECK(dn == (size_t) len);
        CHECK(memcmp(back, buf, (size_t) len) == 0);
    }

    /* rejections: bad length, bad char, newline, '=' in middle */
    CHECK(swx_b64_decode(back, sizeof back, &dn, "AAEC", 4) == SWX_OK);
    CHECK(swx_b64_decode(back, sizeof back, &dn, "AAEC", 3) == SWX_E_FORMAT);
    CHECK(swx_b64_decode(back, sizeof back, &dn, "AA=C", 4) == SWX_E_FORMAT);
    CHECK(swx_b64_decode(back, sizeof back, &dn, "AA\nC", 4) == SWX_E_FORMAT);
    CHECK(swx_b64_decode(back, sizeof back, &dn, "AA C", 4) == SWX_E_FORMAT);
    CHECK(swx_b64_decode(back, sizeof back, &dn, "A-EC", 4) == SWX_E_FORMAT);

    /* output cap too small */
    CHECK(swx_b64_decode(back, 2, &dn, "AAEC/v//", 8) == SWX_E_LEN);

    /* 三方审计三十四轮 NEW-06:末组未用位须零(RFC 4648 canonical)
     * ——AA==(v1='A'=0)合法;AB==(v1 低 4 位非零)拒;AAA=(v2='A'=0)
     * 合法;AAB=(v2 低 2 位非零)拒;此前非规范编码静默解出同一字节 */
    CHECK(swx_b64_decode(back, sizeof back, &dn, "AA==", 4) == SWX_OK);
    CHECK(dn == 1 && back[0] == 0x00);
    CHECK(swx_b64_decode(back, sizeof back, &dn, "AB==", 4) == SWX_E_FORMAT);
    CHECK(swx_b64_decode(back, sizeof back, &dn, "AAA=", 4) == SWX_OK);
    CHECK(dn == 2 && back[0] == 0x00 && back[1] == 0x00);
    CHECK(swx_b64_decode(back, sizeof back, &dn, "AAB=", 4) == SWX_E_FORMAT);

    /* 三方审计三十五轮:encoded_len 两级溢出(bin_len+2 与 groups*4)
     * 须饱和为 SIZE_MAX 而非回绕小值;自然值恒为 4 的倍数而
     *  SIZE_MAX%4==3,故饱和值与自然值域不重叠。临界长度
     *  3*(SIZE_MAX/4) 是最后一个自然值,再大 1 即进入饱和 */
    size_t max4 = SIZE_MAX / 4;
    CHECK(swx_b64_encoded_len(3 * max4) == 4 * max4);
    CHECK(swx_b64_encoded_len(3 * max4 + 1) == SIZE_MAX);
    CHECK(swx_b64_encoded_len(SIZE_MAX - 2) == SIZE_MAX);
    CHECK(swx_b64_encoded_len(SIZE_MAX - 1) == SIZE_MAX);
    CHECK(swx_b64_encoded_len(SIZE_MAX) == SIZE_MAX);

    return failures ? 1 : 0;
}

/* 三方审计三十轮 NEW-06:帧长度溢出——ct_len 巨大时固定头+密文长
 * 回绕成小值,encode 容量检查失效后超大 memcpy SIGSEGV(审计构造
 * ct_len=SIZE_MAX-49 复现);swx_frame_size 饱和到 SIZE_MAX 后
 * 一切现实 out_cap < need 成立,安全走 E_LEN */
static int test_frame_size_overflow(void)
{
    uint8_t nonce[SWX_NONCE_LEN], fp[SWX_FINGERPRINT_LEN];
    uint8_t small[64];
    swx_frame f;
    size_t n = 0;

    memset(&f, 0, sizeof f);
    f.type = SWX_TYPE_TEXT;
    f.suite = SWX_SUITE_CHACHA;
    f.nonce = nonce;
    f.fingerprint = fp;
    f.ct = small;
    f.ct_len = SIZE_MAX - SWX_DATA_FIXED_LEN;    /* 回绕构造 */
    /* 分片字段合法(批LL):本用例只测长度回绕面,不携带其他格式错
     * ——encode 的分片不变量校验(三十轮 P4)不应先于容量检查触
     * 发,构造合法 total/idx 令溢出路径独立命中 E_LEN */
    f.chunk_index = 0;
    f.total_chunks = 1;

    /* 饱和:size 返回 SIZE_MAX,而非回绕值 */
    CHECK(swx_frame_size(SIZE_MAX - SWX_DATA_FIXED_LEN) == SIZE_MAX);
    CHECK(swx_frame_size(SIZE_MAX - SWX_DATA_FIXED_LEN - 1) ==
          SIZE_MAX - 1);
    /* encode 拒而非崩(修复前此处 SIGSEGV) */
    CHECK(swx_frame_encode(small, sizeof small, &n, &f) == SWX_E_LEN);
    return 0;
}

int main(void)
{
    int r = 0;
    r |= test_data_roundtrip();
    r |= test_aad();
    r |= test_b64();
    r |= test_frame_size_overflow();
    if (failures == 0) {
        printf("test_frame: all passed\n");
    } else {
        printf("test_frame: %d failure(s)\n", failures);
    }
    return r;
}
