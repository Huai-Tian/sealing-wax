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

#ifdef SWX_TEST_PACK
    /* ④ zh 真实包扩展词探针(批GG 二十五轮):预算 4M 的尺寸依据——
     * 采样真实语种每词构建的扩展词扫描量(hi-lo),证明正常模型
     * 恒"数十词级"远低于预算;恶意包 7500+/前缀(evil2/alt/alt3)
     * 与真实分布的差距即预算护栏的合法性来源 */
    {
        FILE *f = fopen(SWX_TEST_PACK, "rb");
        uint8_t *zb;
        swx_pack *zp = NULL;
        long zlen;
        uint32_t step, w, samples = 0;
        uint64_t units = 0, maxu = 0, last;
        if (f == NULL) {
            fprintf(stderr, "FAIL: zh pack open\n");
            return 1;
        }
        fseek(f, 0, SEEK_END);
        zlen = ftell(f);
        fseek(f, 0, SEEK_SET);
        zb = (uint8_t *) malloc((size_t) zlen);
        if (zb == NULL || fread(zb, 1, (size_t) zlen, f) != (size_t) zlen) {
            fprintf(stderr, "FAIL: zh pack read\n");
            fclose(f);
            free(zb);
            return 1;
        }
        fclose(f);
        if ((ret = swx_pack_load(zb, (size_t) zlen, &zp)) != SWX_OK ||
            zp == NULL) {
            fprintf(stderr, "FAIL: zh pack load ret=%d\n", ret);
            free(zb);
            return 1;
        }
        memset(&wb, 0, sizeof wb);
        wb.p = zp;
        step = zp->V / 256;
        if (step == 0) {
            step = 1;
        }
        for (w = 0; w < zp->V; w += step) {
            last = wb.ctx_units;
            if (ctx_build(&wb, (int32_t) w) != SWX_OK) {
                fprintf(stderr, "FAIL: zh probe build w=%u\n", w);
                failures++;
                break;
            }
            {
                uint64_t u = wb.ctx_units - last;
                if (u > maxu) {
                    maxu = u;
                }
                units += u;
                samples++;
            }
        }
        printf("test_evil_ctx: zh probe V=%u samples=%u max=%llu "
               "avg=%llu\n", zp->V, samples,
               (unsigned long long) maxu,
               samples ? (unsigned long long) (units / samples) : 0ull);
        /* 真实语种护栏(批HH 口径更新):采样最大工作量 < 4000 units
         * (实测数十 units 级;恶意包 ~630k/构建)——若未来构表工序
         * 引入病态前缀,此处响亮失败 */
        if (maxu >= 4000) {
            fprintf(stderr, "FAIL: zh probe max=%llu >= 4000\n",
                    (unsigned long long) maxu);
            failures++;
        }
        work_free(&wb);
        /* 释放后清零(批HH):zh probe 释放的指针不留悬挂——白盒 ⑤
         * evilholes 用例的 wb_reset 会再次 work_free,未清零=double
         * free 堆损坏(实施实测教训入册) */
        memset(&wb, 0, sizeof wb);
        swx_pack_free(zp);
        free(zb);
    }
#endif

    /* ⑤ 点洞风暴白盒(批HH 二十六轮,审计 mhole 复刻):审计建议
     * "内部计算操作计数器,避免性能测试只能依靠某一台 CI 主机的
     * 绝对时间"——ctx_units 正是该计数器。单次构建终值断言区间
     * [500k,800k](预期 ~640k:预扣 9989+词字节 330k+查询 300k+
     * 点洞 56,位图消重后 28 点洞而非 279k),防计量模型漂移 */
    {
        size_t eh_len;
        uint8_t *eh = make_evil_holes(&eh_len);
        swx_pack *zhp = NULL;
        if (eh == NULL) {
            fprintf(stderr, "FAIL: evilholes alloc\n");
            return 1;
        }
        if ((ret = swx_pack_load(eh, eh_len, &zhp)) != SWX_OK || zhp == NULL) {
            fprintf(stderr, "FAIL: evilholes load ret=%d\n", ret);
            free(eh);
            return 1;
        }
        wb_reset();
        wb.p = zhp;   /* wb_reset 归位 evil2 包,此处改指 evilholes */
        if ((ret = ctx_build(&wb, (int32_t) 28)) != SWX_OK) {
            fprintf(stderr, "FAIL: evilholes build ret=%d\n", ret);
            failures++;
        } else {
            printf("test_evil_ctx: evilholes units=%llu dis.n=%u\n",
                   (unsigned long long) wb.ctx_units, wb.dis.n);
            if (wb.ctx_units < 500000 || wb.ctx_units > 800000) {
                fprintf(stderr, "FAIL: evilholes units=%llu out of "
                       "[500k,800k]\n",
                       (unsigned long long) wb.ctx_units);
                failures++;
            }
        }
        /* 位图消重跨构建自愈:第二构建(prev='y',位图应清零重建) */
        wb_reset();
        wb.p = zhp;
        if ((ret = ctx_build(&wb, (int32_t) 10018)) != SWX_OK) {
            fprintf(stderr, "FAIL: evilholes build2 ret=%d\n", ret);
            failures++;
        }
        work_free(&wb);
        swx_pack_free(zhp);
        free(eh);
    }

    if (failures != 0) {
        return 1;
    }
    printf("test_evil_ctx: ALL PASSED\n");
    return 0;
}
