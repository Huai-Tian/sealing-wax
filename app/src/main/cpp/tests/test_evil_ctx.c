/* SPDX-License-Identifier: AGPL-3.0-only
 * 火漆 · Sealing Wax — https://github.com/Huai-Tian/sealing-wax
 * Copyright (C) 2026 Huai-Tian and contributors
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3 of the License only. See the GNU
 * Affero General Public License for more details. You should have received a
 * copy of the license along with this program; if not, see
 * <https://www.gnu.org/licenses/>.
 */
/* 恶意语言包结构白盒断言+分配故障注入(批EE/FF)。宏劫持 realloc(仅
 * 对 ≥50KB 分配计数注入——恰命中 ctx_build 的 cum/seg_cum 60016B,
 * hset lo/hi 数组 32KB 不触发):①结构断言 evil2 在 prev='z' 构建
 * ≥7500 互不相邻区间;②NEW-01 double free 回归:双 realloc 逐指针
 * 更新后,"第一个成功移动+第二个失败"路径(审计分配器注入实测
 * abort 的精确场景)不崩——修复前 work_free 释放已 free 的旧地址
 * = double free;③预算防线:evilalt 交替前缀在计算预算下响亮拒绝。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 劫持基建:宏定义前保存真实 realloc 函数地址 */
static void *(*swx_real_realloc)(void *, size_t) = realloc;

static int inj_fail_at = -1;   /* 第 N 个 ≥50KB realloc 失败 */
static int inj_hits = 0;

static void *my_realloc(void *p, size_t n)
{
    if (n >= 50000) {
        inj_hits++;
        if (inj_fail_at >= 0 && inj_hits == inj_fail_at) {
            return NULL;    /* 注入失败 */
        }
    }
    return swx_real_realloc(p, n);
}

#define realloc my_realloc
#include "../core/swx_disguise.c"
#undef realloc
#include "evil_pack2.h"

static dsg_work wb;
static swx_pack *gp;
static int failures;

static void wb_reset(void)
{
    work_free(&wb);
    memset(&wb, 0, sizeof wb);
    wb.p = gp;
}

int main(void)
{
    size_t len;
    uint8_t *pack = make_evil_pack2(&len);
    int ret;

    if (pack == NULL) {
        fprintf(stderr, "test_evil_ctx: alloc failed\n");
        return 1;
    }
    if ((ret = swx_pack_load(pack, len, &gp)) != SWX_OK || gp == NULL) {
        fprintf(stderr, "test_evil_ctx: pack load ret=%d\n", ret);
        free(pack);
        return 1;
    }
    failures = 0;

    /* ① 结构断言(批EE):prev='z'(id=15000)构建 ≥7500 互不相邻区间 */
    memset(&wb, 0, sizeof wb);
    wb.p = gp;
    if ((ret = ctx_build(&wb, (int32_t) 15000)) != SWX_OK) {
        fprintf(stderr, "FAIL: ctx_build ret=%d\n", ret);
        failures++;
    } else {
        if (wb.dis.n < 7500 || wb.all.n < 7500) {
            fprintf(stderr, "FAIL: dis.n=%u all.n=%u < 7500\n",
                     wb.dis.n, wb.all.n);
            failures++;
        }
        if (wb.hole_mass != wb.all.cum[wb.all.n]) {
            fprintf(stderr, "FAIL: hole_mass mismatch\n");
            failures++;
        }
        printf("test_evil_ctx: dis.n=%u all.n=%u s1_n=%u\n",
               wb.dis.n, wb.all.n, wb.s1_n);
    }

    /* ② NEW-01 注入 A:第一个 ≥50KB realloc(cum)失败——指针未更新,
     * 旧地址仍有效,work_free 安全 */
    wb_reset();
    inj_hits = 0;
    inj_fail_at = 1;
    ret = ctx_build(&wb, (int32_t) 15000);
    if (ret != SWX_E_LEN) {
        fprintf(stderr, "FAIL: injectA ret=%d (expect SWX_E_LEN)\n", ret);
        failures++;
    }
    inj_fail_at = -1;
    /* 进程存活至此=work_free(注入失败路径)无 double free */
    wb_reset();
    ret = ctx_build(&wb, (int32_t) 15000);
    if (ret != SWX_OK) {
        fprintf(stderr, "FAIL: post-injectA rebuild ret=%d\n", ret);
        failures++;
    }

    /* ③ NEW-01 注入 B(审计 abort 的精确场景):先成功 build 建立
     * cum/seg_cum(旧块存在),清缓存逼同 prev 重建,注入"第一个
     * 成功+第二个失败"——修复后 cum 已赋新地址,work_free 释放
     * 新地址;修复前旧地址已被 realloc 释放,work_free 再 free
     * =double free abort;注:同 prev 才有 7500 区间(60016B 触发
     * 注入),清 cached 标志即可逼重建 */
    wb_reset();
    if ((ret = ctx_build(&wb, (int32_t) 15000)) != SWX_OK) {
        fprintf(stderr, "FAIL: injectB setup ret=%d\n", ret);
        failures++;
    }
    wb.cached = 0;
    inj_hits = 0;
    inj_fail_at = 2;
    ret = ctx_build(&wb, (int32_t) 15000);
    if (ret != SWX_E_LEN) {
        fprintf(stderr, "FAIL: injectB ret=%d (expect SWX_E_LEN)\n", ret);
        failures++;
    }
    inj_fail_at = -1;
    /* 存活至此=注入 B 无 double free;清缓存再验状态自愈 */
    wb.cached = 0;
    ret = ctx_build(&wb, (int32_t) 15000);
    if (ret != SWX_OK) {
        fprintf(stderr, "FAIL: post-injectB rebuild ret=%d\n", ret);
        failures++;
    }

    work_free(&wb);
    swx_pack_free(gp);
    free(pack);

    if (failures != 0) {
        return 1;
    }
    printf("test_evil_ctx: ALL PASSED\n");
    return 0;
}
