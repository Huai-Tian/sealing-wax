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
/* 配对码词数预算回归测试(2026-12 真机回归修复):33B 邀请/64B 回复
 * 载荷在任意收录包上 seal 必须成功且 open 字节精确往返。回归背景:
 * seal_pair 词数预算旧式名义字数公式(payload×8/5)在 en/ru 显示口径
 * H(空格摊薄)下低估约一半 → 产满词数流未编完 → 16 次自检重试耗尽
 * → E_LEN,en/ru 配对码全灭(host 复现坐实)。本测试对每个包各跑
 * 3 轮(CSPRNG 盐)双载荷,任何 seal 失败或往返不匹配即红。
 * 用法: test_pair_budget <pack.bin> (ctest 注册三包) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "swx_disguise.h"

static size_t cps(const char *s, size_t n)
{
    size_t c = 0, i = 0;
    while (i < n) {
        unsigned char b = (unsigned char) s[i];
        i += b < 0x80 ? 1 : (b & 0xE0) == 0xC0 ? 2 : (b & 0xF0) == 0xE0 ? 3 : 4;
        c++;
    }
    return c;
}

int main(int argc, char **argv)
{
    FILE *f;
    long n;
    uint8_t *data;
    swx_pack *p = NULL;
    uint8_t inv[33], rep[64], got[64];
    char out[4096];
    size_t out_len, spc;
    int ret, i, trial;

    if (argc < 2) { fprintf(stderr, "usage: %s <pack.bin>\n", argv[0]); return 2; }
    f = fopen(argv[1], "rb");
    fseek(f, 0, SEEK_END); n = ftell(f); rewind(f);
    data = malloc(n);
    if (fread(data, 1, n, f) != (size_t) n) return 2;
    fclose(f);

    if (swx_pack_load(data, n, &p) != SWX_OK) { fprintf(stderr, "load fail\n"); return 2; }
    uint16_t h = 0, hw = 0;
    swx_pack_density(p, &h, &hw);
    for (i = 0; i < 33; i++) inv[i] = (uint8_t) (i * 7 + 1);
    for (i = 0; i < 64; i++) rep[i] = (uint8_t) (i * 13 + 5);

    for (trial = 0; trial < 3; trial++) {
        /* 批H-3(审计二轮 #5):out_len 先归零再调用,失败路径不读
         *  未初始化值;先查返回值再消费输出 */
        out_len = 0;
        ret = swx_disguise_seal_pair(p, inv, sizeof inv, 40, NULL, out, sizeof out, &out_len);
        if (ret != 0) {
            printf("invite: ret=%d (non-zero exit)\n", ret);
            return 1;
        }
        spc = 0;
        for (i = 0; i < (int) out_len; i++) if (out[i] == ' ') spc++;
        printf("invite: ret=%d bytes=%zu cps=%zu 空格=%zu(词≈%zu) 字/词=%.2f\n",
               ret, out_len, cps(out, out_len), spc, spc + 1,
               spc ? cps(out, out_len) / (double) (spc + 1) : 0);
        if (ret == 0) {
            ret = swx_disguise_open_pair(p, out, out_len, got, sizeof inv);
            printf("  open: ret=%d %s\n", ret,
                   ret == 0 && memcmp(got, inv, sizeof inv) == 0 ? "roundtrip OK" : "MISMATCH");
            if (ret != 0) return 1;
        }

        out_len = 0;
        ret = swx_disguise_seal_pair(p, rep, sizeof rep, 40, NULL, out, sizeof out, &out_len);
        if (ret != 0) {
            printf("reply: ret=%d (non-zero exit)\n", ret);
            return 1;
        }
        spc = 0;
        for (i = 0; i < (int) out_len; i++) if (out[i] == ' ') spc++;
        printf("reply : ret=%d bytes=%zu cps=%zu 空格=%zu(词≈%zu) 字/词=%.2f\n",
               ret, out_len, cps(out, out_len), spc, spc + 1,
               spc ? cps(out, out_len) / (double) (spc + 1) : 0);
        if (ret == 0) {
            ret = swx_disguise_open_pair(p, out, out_len, got, sizeof rep);
            printf("  open: ret=%d %s\n", ret,
                   ret == 0 && memcmp(got, rep, sizeof rep) == 0 ? "roundtrip OK" : "MISMATCH");
            if (ret != 0) return 1;
        } else return 1;
    }
    printf("[H=%u HW=%u 需求: invite=%.1f reply=%.1f 词(熵式)]\n", h, hw,
           45 * 8000.0 / hw, 76 * 8000.0 / hw);
    swx_pack_free(p);
    free(data);
    return 0;
}
