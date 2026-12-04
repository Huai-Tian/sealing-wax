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
/* 恶意语言包结构白盒断言(批EE 二十三轮,审计点名:批DD 的 evil1
 * 白盒实测 dis.n=1——字典序连续后缀的余段区间全重叠合并,测试没
 * 覆盖线性扫描放大的真结构;本测试 include 核心实现获得 static 符
 * 号,断言 evil2 在 prev='z' 上下文构建出 ≥7500 个互不相邻区间——
 * hset_mass_before 线性扫描放大的必要前提,配合 test_disguise 的
 * 黑盒计时构成完整回归:结构对+耗时对,缺一即退化可见) */
#include "../core/swx_disguise.c"
#include "evil_pack2.h"
#include <stdio.h>

int main(void)
{
    size_t len;
    uint8_t *pack = make_evil_pack2(&len);
    swx_pack *p = NULL;
    dsg_work w;
    int ret;
    int failures = 0;

    if (pack == NULL) {
        fprintf(stderr, "test_evil_ctx: alloc failed\n");
        return 1;
    }
    if ((ret = swx_pack_load(pack, len, &p)) != SWX_OK || p == NULL) {
        fprintf(stderr, "test_evil_ctx: pack load ret=%d\n", ret);
        free(pack);
        return 1;
    }

    /* prev='z'(id=15000):7500 延伸词的余段点洞互不相邻 */
    memset(&w, 0, sizeof w);
    w.p = p;
    if ((ret = ctx_build(&w, (int32_t) 15000)) != SWX_OK) {
        fprintf(stderr, "test_evil_ctx: ctx_build ret=%d\n", ret);
        failures++;
    } else {
        if (w.dis.n < 7500) {
            fprintf(stderr,
                     "FAIL: dis.n=%u < 7500 (不相邻区间结构缺失)\n",
                     w.dis.n);
            failures++;
        }
        if (w.all.n < 7500) {
            fprintf(stderr, "FAIL: all.n=%u < 7500\n", w.all.n);
            failures++;
        }
        /* 前缀和守恒:hole_cum 末项 == hole_mass(批EE 计算正确性) */
        if (w.hole_mass != w.all.cum[w.all.n]) {
            fprintf(stderr, "FAIL: hole_mass mismatch\n");
            failures++;
        }
        printf("test_evil_ctx: dis.n=%u all.n=%u s1_n=%u\n",
               w.dis.n, w.all.n, w.s1_n);
    }
    work_free(&w);
    swx_pack_free(p);
    free(pack);

    if (failures != 0) {
        return 1;
    }
    printf("test_evil_ctx: ALL PASSED\n");
    return 0;
}
