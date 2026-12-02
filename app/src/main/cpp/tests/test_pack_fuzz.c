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

#include <sodium.h>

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
#define REHASH_ROUNDS 3000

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
    CHECK(sodium_init() >= 0);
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

    /* ---- 阶段2:重摘要结构变异(批G-4,审计 #9 覆盖缺口) ----
     * 旧四类变异不重算 BLAKE2b,全部被摘要哨兵拦在结构解析器门外
     * (10000 轮 0 loaded 的结构性原因)——万次只证明了"摘要检查
     * 不崩溃"。本阶段:数据体(词长/偏移/权重/上下文/词字节)随机
     * 1~8 字节变异 + 重算尾部摘要 → swx_pack_load 真正走进结构
     * 解析器(词长偏移一致性/词典序/SU 定标/上下文组/manifest 全链)。
     * 通过率天然低(结构不变量多),每轮拒/收都是解析路径的实弹
     * 锻炼;accepted 包(结构恰自洽的变异)再做全链 API 锻炼:
     * 密度/路由/名读 + 600B 帧一次 seal(畸形权重可 E_LEN,不崩溃
     * 即合格;成功则 open 字节比对)。 */
    {
        long accepted = 0;
        uint8_t *text = (uint8_t *) malloc(64 * 1024);
        uint8_t frame[600];
        uint8_t back[2048];
        size_t tlen, flen;
        int i;

        CHECK(text != NULL);
        for (i = 0; i < 600; i++) {
            frame[i] = (uint8_t) (i * 17 + 5);
        }
        for (round = 0; round < REHASH_ROUNDS; round++) {
            /* 变异区含头字段区(批I-3,审计三轮):body_lo=6(魔数/ver/
             *  flags 外)——wlen(15)/V(8..9)/K(14)/SU(10..13)/n_ctx(16)/
             * 密度毫位对(20..23)全部进入随机锻炼面;值域门与结构校验
             * 全链实弹。旧 body_lo=24 头部字段不可变,wlen 门从未被
             * 变异命中(审计指摘) */
            size_t body_lo = 6, body_hi = pack_len - 16;
            int nmut = 1 + (int) (rng() & 7);
            memcpy(mut, orig, pack_len);
            for (i = 0; i < nmut; i++) {
                size_t off = body_lo + rng() % (uint32_t) (body_hi - body_lo);
                mut[off] ^= (uint8_t) (rng() | 1u);
            }
            /* 重算摘要(与生产同算法:blake2b-128 覆盖除尾 16B 外整包) */
            if (crypto_generichash(mut + pack_len - 16, 16, mut, pack_len - 16,
                                   NULL, 0) != 0) {
                CHECK2(0);
                continue;
            }
            p = NULL;
            rc = swx_pack_load(mut, pack_len, &p);
            if (rc == SWX_OK) {
                CHECK2(p != NULL);
                /* accepted 包全链锻炼:API 面 + 一次 seal/open(词数用
                 * 包实测 HW 派生,畸形权重包 E_LEN 即合格——不崩溃) */
                uint16_t hh = 0, hww = 0;
                (void) swx_pack_name(p);
                (void) swx_pack_id(p);
                (void) swx_pack_density(p, &hh, &hww);
                (void) swx_pack_claims_cp(p, 0x4E2D);
                if (hww > 0) {
                    tlen = 0;
                    rc = swx_disguise_seal(p, frame, sizeof frame,
                                           (uint32_t) ((8 + 6 + sizeof frame) * 8 * 1000 / hww + 16),
                                           NULL, (char *) text, 64 * 1024 - 1, &tlen);
                    if (rc == SWX_OK && tlen > 0) {
                        rc = swx_disguise_open(p, (const char *) text, tlen,
                                               back, sizeof back, &flen);
                        CHECK2(rc != SWX_OK ||
                               (flen == sizeof frame &&
                                memcmp(back, frame, sizeof frame) == 0));
                    }
                }
                swx_pack_free(p);
                accepted++;
            } else {
                CHECK2(p == NULL);
                rejected++;
            }
        }
        printf("pack_fuzz rehash: %d rounds, %ld accepted-exercised\n",
               REHASH_ROUNDS, accepted);
        free(text);
    }

    printf("pack_fuzz: %d rounds, %ld loaded-freed, %ld rejected, seed ok\n",
           FUZZ_ROUNDS, ok, rejected);

    free(mut);
    free(orig);
    return failures != 0;
}
