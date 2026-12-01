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
/* 语言包加载器模糊测试(批E',§16.4 收录纪律的对抗面):
 *
 * 导入通道开放(批D')后 swx_pack_load 的输入不再是自产自销的
 * assets 内置件,而是任意外部 .bin——加载器成为不可信输入的
 * 系统边界。本测试以确定性 PRNG(种子写死,失败可复现)对合法
 * zh 包做四类结构变异,万次喂入,断言全程不崩溃:
 *   ①单字节随机翻转(词表/双精度表随机位置随机掩码)
 *   ②随机截断(长度域爆破:偏移与长度字段互斥的常见结构伤)
 *   ③头部 64B 内随机 4 字节写随机 u32(v3 头字段定向爆破:
 *     表偏移/表长/H/HW 的越界值)
 *   ④头部 16B 全重写+尾部置 0xFF(magic 与尾部哨兵同时毁)
 * 判据纪律与 test_disguise 损坏段同款:返回 SWX_OK 时句柄必
 * 非空且立即回收(万次防泄漏,RSS 稳定);返回非 OK 时 out 必
 * 为 NULL(拒收不半建对象)。能走完全部轮次=零崩溃。
 *
 * 跑法与 test_disguise 相同,SWX_TEST_PACK 由 CMake 编译期注入。 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "swx_disguise.h"

static int failures = 0;

#define CHECK(cond) do {                                                     \
    if (!(cond)) {                                                           \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
        failures++;                                                          \
        return 1;                                                            \
    }                                                                        \
} while (0)

/* 拒收软断言:计入失败但不中断(继续喂后续轮次,失败面要全量暴露) */
#define CHECK2(cond) do {                                                   \
    if (!(cond)) {                                                         \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
        failures++;                                                        \
    }                                                                      \
} while (0)

/* 确定性 PRNG(xorshift32):种子写死,任何平台任何时刻跑同一
 * 变异序列,失败轮次号可复现(相对 rand(),去平台差异)。 */
static uint32_t rng_state = 0x5EED2026u;

static uint32_t rng(void)
{
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;
    return x;
}

static uint8_t *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    uint8_t *buf;
    long n;
    if (f == NULL)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) <= 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    buf = (uint8_t *) malloc((size_t) n);
    if (buf == NULL || fread(buf, 1, (size_t) n, f) != (size_t) n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *len = (size_t) n;
    return buf;
}

#define FUZZ_ROUNDS 10000

int main(void)
{
    const char *path = SWX_TEST_PACK;
    size_t pack_len;
    uint8_t *orig = slurp(path, &pack_len);
    uint8_t *mut;
    swx_pack *p;
    int rc;
    long ok = 0, rejected = 0;
    int round;

    CHECK(orig != NULL && pack_len > 64);
    mut = (uint8_t *) malloc(pack_len);
    CHECK(mut != NULL);

    for (round = 0; round < FUZZ_ROUNDS; round++) {
        size_t mlen = pack_len;
        memcpy(mut, orig, pack_len);
        switch (round & 3) {
        case 0:    /* ① 单字节随机翻转 */
            mut[rng() % pack_len] ^= (uint8_t) (rng() | 1u);
            break;
        case 1:    /* ② 随机截断(含 0 长度上界) */
            mlen = rng() % pack_len;
            break;
        case 2: {  /* ③ 头部字段定向爆破 */
            size_t off = rng() % 61;
            uint32_t v = rng();
            memcpy(mut + off, &v, 4);
            break;
        }
        default: { /* ④ 头部重写 + 尾部哨兵毁 */
            int i;
            for (i = 0; i < 16; i++)
                mut[i] = (uint8_t) rng();
            memset(mut + pack_len - 8, 0xFF, 8);
            break;
        }
        }

        p = NULL;
        rc = swx_pack_load(mut, mlen, &p);
        if (rc == SWX_OK) {
            CHECK2(p != NULL);
            swx_pack_free(p);    /* 万次防泄漏纪律 */
            ok++;
        } else {
            CHECK2(p == NULL);    /* 拒收不半建对象 */
            rejected++;
        }
        /* 每 500 轮穿插原包正例:万次拒收不残留全局污染,加载器
         * 始终健康(拒收路径静态可查,健康面动态自证) */
        if (round % 500 == 499) {
            p = NULL;
            CHECK2(swx_pack_load(orig, pack_len, &p) == SWX_OK && p != NULL);
            swx_pack_free(p);
            ok++;
        }
        /* 走到这里即本轮零崩溃(段错误/abort/死循环都到不了) */
    }

    printf("pack_fuzz: %d rounds, %ld loaded-freed, %ld rejected, seed ok\n",
           FUZZ_ROUNDS, ok, rejected);

    free(mut);
    free(orig);
    return failures != 0;
}
