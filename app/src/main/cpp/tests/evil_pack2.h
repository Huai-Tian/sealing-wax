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
#ifndef SWX_EVIL_PACK2_H
#define SWX_EVIL_PACK2_H

/* 恶意语言包构造器 II(批EE 二十三轮,审计白盒实测批DD 的 evil1 只
 * 产出 1 个合并区间——字典序连续后缀的余段区间全重叠;本构造复刻
 * 审计的 7,500 互不相邻区间结构):词典 = 前 15000 个 3 字节字典序
 * 枚举词(字节域 [33,121] 共 89 值,避开 'z' 及 '{|}~',保证任何
 * 余段的真前缀都不在词典中→无额外点洞,dis.n 精确可控)+ 'z' +
 * 7500 个 'z'+w_k 延伸词。ctx_build(prev='z') 扫 7500 个延伸词,
 * 余段 s=w_k 的区间 [lb(w_k), ub(w_k)) = 点洞 [pos(w_k), pos(w_k)+1)
 * ——w_k 之间被 g 词隔开→**7,500 个互不相邻点洞**,线性扫描放大
 * 的真结构。黑供 test_disguise 计时(黑盒)与 test_evil_ctx 结构
 * 断言(白盒)共享。写包用 memcpy 逐字段(UBSan 未对齐写教训)。 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

static void ep2_wr32(uint8_t *p, uint32_t v)
{
    memcpy(p, &v, 4);
}

static uint8_t *make_evil_pack2(size_t *out_len)
{
    /* 布局:词 0..14999 = 3 字节枚举(域 89);词 15000 = 'z';
     * 词 15001..22500 = 'z'+w_k(w_k=词 2k+1) */
    const uint32_t V = 22501;
    const uint32_t NW3 = 15000;    /* 3 字节词数(g/w 交替) */
    const uint32_t NZ = NW3;       /* 'z' 的 id */
    const uint32_t NEXT = 7500;    /* 延伸词数 */
    const uint32_t SU = 0x400000;
    const uint32_t PER = SU / V;            /* 186 */
    const uint32_t W0 = SU - PER * (V - 1);  /* 9304,余量归词 0 */
    const size_t blob_len = (size_t) NW3 * 3 + 1 + (size_t) NEXT * 4;
    const size_t total = 24 + (size_t) V + 4u * ((size_t) V + 1) +
                         blob_len + 8u * (size_t) V + 17u + 4 + 10 + 16;
    uint8_t *b = (uint8_t *) calloc(total, 1);
    uint32_t wl_off, woff_off, uni_off, cgrp_off, mf_off;
    uint32_t i, off_acc;
    uint8_t *blob;
    uint32_t wl;

    if (b == NULL) {
        return NULL;
    }
    memcpy(b, "SWXP", 4);
    b[4] = 3;      /* ver */
    b[5] = 0;      /* flags */
    b[6] = 0x04; b[7] = 0;                  /* id 0x0004 */
    b[8] = (uint8_t) (V & 0xFF); b[9] = (uint8_t) (V >> 8);
    ep2_wr32(b + 10, SU);
    b[14] = 8;    /* K */
    b[15] = 32;   /* wlen */
    ep2_wr32(b + 16, 1);    /* n_ctx=1(仅 BOS 组) */
    {   /* 密度毫位对:500/500(值域下限,均匀密度合法) */
        uint16_t hh = 500, hw = 500;
        memcpy(b + 20, &hh, 2);
        memcpy(b + 22, &hw, 2);
    }

    /* 词表:枚举词字节域 [33,121] 共 89 值(避开 'z' 与 '{|}~':
     * 余段真前缀必不在词典=无追加点洞,dis.n 精确) */
    wl_off = 24;
    woff_off = wl_off + (uint32_t) V;
    blob = b + woff_off + 4u * ((size_t) V + 1);
    off_acc = 0;
    for (i = 0; i < V; i++) {
        uint8_t *w = blob + off_acc;
        if (i < NW3) {
            uint32_t t = i;
            w[0] = (uint8_t) (33 + t / (89u * 89u));
            t %= 89u * 89u;
            w[1] = (uint8_t) (33 + t / 89u);
            w[2] = (uint8_t) (33 + t % 89u);
            wl = 3;
        } else if (i == NZ) {
            w[0] = 'z';
            wl = 1;
        } else {
            /* 延伸词 'z'+w_k:w_k = 词典词 2k+1(k=i-15001) */
            uint32_t k = i - NZ - 1;
            uint32_t t = 2 * k + 1;
            w[0] = 'z';
            w[1] = (uint8_t) (33 + t / (89u * 89u));
            t %= 89u * 89u;
            w[2] = (uint8_t) (33 + t / 89u);
            w[3] = (uint8_t) (33 + t % 89u);
            wl = 4;
        }
        b[wl_off + i] = (uint8_t) wl;
        ep2_wr32(b + woff_off + 4u * i, off_acc);
        off_acc += wl;
    }
    ep2_wr32(b + woff_off + 4u * V, (uint32_t) blob_len);
    if (off_acc != (uint32_t) blob_len) {
        free(b);
        return NULL;
    }

    /* uni/bo:均匀权重(零权重拒,总和精确=SU);逐字段写(UBSan 纪律) */
    uni_off = woff_off + 4u * ((size_t) V + 1) + (uint32_t) blob_len;
    for (i = 0; i < V; i++) {
        uint32_t v = (i == 0) ? W0 : PER;
        ep2_wr32(b + uni_off + 4u * i, v);
        ep2_wr32(b + uni_off + 4u * (V + i), v);   /* bo = uni 同款 */
    }

    /* 组 0 BOS: cid=V | n=2 | SB=0x10000 | 2×(succ u16, share u16)
     * 条目: 词 0 与 'z'(id=15000) 各半 */
    cgrp_off = uni_off + 8u * (size_t) V;
    {
        uint32_t cid = V, sb = 0x10000;
        uint16_t e[4] = { 0, 0x8000, (uint16_t) NZ, 0x8000 };
        memcpy(b + cgrp_off, &cid, 4);
        b[cgrp_off + 4] = 2;
        memcpy(b + cgrp_off + 5, &sb, 4);
        memcpy(b + cgrp_off + 9, e, 8);
    }
    mf_off = cgrp_off + 17;
    {
        uint32_t ml = 10;
        memcpy(b + mf_off, &ml, 4);
        memcpy(b + mf_off + 4, "pack=evil2 ", 10);
    }
    crypto_generichash(b + total - 16, 16, b, total - 16, NULL, 0);
    *out_len = total;
    return b;
}

/* 恶意语言包构造器 III(批FF 二十四轮 SWX-AUDIT-NEW-02,审计 evilalt
 * 复现的交替前缀击穿):词典 = 15000 个 3 字节枚举词(域 [33,113] 共
 * 81 值,避开 'x'/'z' 保序)+'x'+'z'+7500 个 'x'+w_k +7500 个
 * 'z'+w_k。x 与 z 上下文各有 7500 个扩展词(重建成本大)且互异——
 * "xz"交替输入每 token 缓存 miss 全量重建;计算预算(批FF)在
 * 累计 ~8000 词扫描/千级 token 处触顶拒绝。字典序:3B 词(首字节
 * ≤113)<'x'<'z'<'x'+w<'z'+w ✓ */
static uint8_t *make_evil_alt(size_t *out_len)
{
    /* V 上限 30000(SWX_PACK_V_MAX):15000 个 3B 词+2 个前缀词+
     * 2×7499 个延伸词=29999;x 用奇数位词 2k+1,z 用偶数位词 2j
     * (两批互异,各自递增保序) */
    const uint32_t V = 29999;
    const uint32_t NW3 = 14999;
    const uint32_t IX = NW3;          /* 'x' 的 id */
    const uint32_t IZ = 22499;        /* 'z' 的 id */
    const uint32_t NEXT = 7499;       /* 每前缀的延伸词数 */
    const uint32_t SU = 0x400000;
    const uint32_t PER = SU / V;            /* 139 */
    const uint32_t W0 = SU - PER * (V - 1);  /* 9283,余量归词 0 */
    const size_t blob_len = (size_t) NW3 * 3 + 2 + (size_t) NEXT * 8;
    const size_t total = 24 + (size_t) V + 4u * ((size_t) V + 1) +
                         blob_len + 8u * (size_t) V + 17u + 4 + 10 + 16;
    uint8_t *b = (uint8_t *) calloc(total, 1);
    uint32_t wl_off, woff_off, uni_off, cgrp_off, mf_off;
    uint32_t i, off_acc;
    uint8_t *blob;

    if (b == NULL) {
        return NULL;
    }
    memcpy(b, "SWXP", 4);
    b[4] = 3;
    b[5] = 0;
    b[6] = 0x05; b[7] = 0;                  /* id 低字节 5(审计 evilalt) */
    b[8] = (uint8_t) (V & 0xFF); b[9] = (uint8_t) (V >> 8);
    ep2_wr32(b + 10, SU);
    b[14] = 8;
    b[15] = 32;
    ep2_wr32(b + 16, 1);
    {
        uint16_t hh = 500, hw = 500;
        memcpy(b + 20, &hh, 2);
        memcpy(b + 22, &hw, 2);
    }

    wl_off = 24;
    woff_off = wl_off + (uint32_t) V;
    blob = b + woff_off + 4u * ((size_t) V + 1);
    off_acc = 0;
    for (i = 0; i < V; i++) {
        uint8_t *w = blob + off_acc;
        uint32_t wl;
        if (i < NW3) {
            uint32_t t = i;
            w[0] = (uint8_t) (33 + t / (81u * 81u));
            t %= 81u * 81u;
            w[1] = (uint8_t) (33 + t / 81u);
            w[2] = (uint8_t) (33 + t % 81u);
            wl = 3;
        } else if (i == IX) {
            w[0] = 'x';
            wl = 1;
        } else if (i == IZ) {
            w[0] = 'z';
            wl = 1;
        } else {
            /* 延伸词:前段 'x'+奇数位词(2k+1),后段 'z'+偶数位词(2j) */
            uint32_t k = (i < IZ) ? (i - IX - 1) : (i - IZ - 1);
            uint32_t t = (i < IZ) ? (2 * k + 1) : (2 * k);
            w[0] = (i < IZ) ? 'x' : 'z';
            w[1] = (uint8_t) (33 + t / (81u * 81u));
            t %= 81u * 81u;
            w[2] = (uint8_t) (33 + t / 81u);
            w[3] = (uint8_t) (33 + t % 81u);
            wl = 4;
        }
        b[wl_off + i] = (uint8_t) wl;
        ep2_wr32(b + woff_off + 4u * i, off_acc);
        off_acc += wl;
    }
    ep2_wr32(b + woff_off + 4u * V, (uint32_t) blob_len);
    if (off_acc != (uint32_t) blob_len) {
        free(b);
        return NULL;
    }

    uni_off = woff_off + 4u * ((size_t) V + 1) + (uint32_t) blob_len;
    for (i = 0; i < V; i++) {
        uint32_t v = (i == 0) ? W0 : PER;
        ep2_wr32(b + uni_off + 4u * i, v);
        ep2_wr32(b + uni_off + 4u * (V + i), v);
    }

    cgrp_off = uni_off + 8u * (size_t) V;
    {
        uint32_t cid = V, sb = 0x10000;
        uint16_t e[4] = { 0, 0x8000, (uint16_t) IX, 0x8000 };
        memcpy(b + cgrp_off, &cid, 4);
        b[cgrp_off + 4] = 2;
        memcpy(b + cgrp_off + 5, &sb, 4);
        memcpy(b + cgrp_off + 9, e, 8);
    }
    mf_off = cgrp_off + 17;
    {
        uint32_t ml = 10;
        memcpy(b + mf_off, &ml, 4);
        memcpy(b + mf_off + 4, "pack=alt  ", 10);
    }
    crypto_generichash(b + total - 16, 16, b, total - 16, NULL, 0);
    *out_len = total;
    return b;
}

/* 恶意语言包构造器 IV(批GG 二十五轮,双槽 LRU 的穿透对照):三前缀
 * x/y/z 各 9997 个 4B 延伸词(V 满配 30000)。轮换周期 3 > 槽位数 2,
 * "xyz"交替输入每 token 双槽恒 miss 全量重建——证明双槽不是无限防
 * 线,4M 计算预算在此兜底:每重建扣 ~9998 词,~400 token 触顶响亮
 * SWX_E_LEN。字典序:3B 词(域[33,113])<'x'+w<'y'+w<'z'+w(首字
 * 节 120<121<122,组内 w_k 递增)✓;三前缀共享同一 t 序列(组间互
 * 异不要求,组内有序即可)。 */
static uint8_t *make_evil_multi3(size_t *out_len)
{
    const uint32_t V = 30000;       /* V_MAX 满配 */
    const uint32_t NW3 = 6;         /* 3B 填充词(t=0..5) */
    const uint32_t NEXT = 9997;    /* 每前缀延伸词数 */
    const uint32_t IX = 6;          /* 'x' id */
    const uint32_t IY = IX + 1 + NEXT;      /* 10004 */
    const uint32_t IZ = IY + 1 + NEXT;      /* 20002 */
    const uint32_t SU = 0x400000;
    const uint32_t PER = SU / V;            /* 139 */
    const uint32_t W0 = SU - PER * (V - 1); /* 25443,余量归词 0 */
    const size_t blob_len = (size_t) NW3 * 3 + 3 + 3u * NEXT * 4;
    const size_t total = 24 + (size_t) V + 4u * ((size_t) V + 1) +
                         blob_len + 8u * (size_t) V + 17u + 4 + 10 + 16;
    uint8_t *b = (uint8_t *) calloc(total, 1);
    uint32_t wl_off, woff_off, uni_off, cgrp_off, mf_off;
    uint32_t i, off_acc;
    uint8_t *blob;

    if (b == NULL) {
        return NULL;
    }
    memcpy(b, "SWXP", 4);
    b[4] = 3;
    b[5] = 0;
    b[6] = 0x06; b[7] = 0;                  /* id 低字节 6(evil3) */
    b[8] = (uint8_t) (V & 0xFF); b[9] = (uint8_t) (V >> 8);
    ep2_wr32(b + 10, SU);
    b[14] = 8;
    b[15] = 32;
    ep2_wr32(b + 16, 1);
    {
        uint16_t hh = 500, hw = 500;
        memcpy(b + 20, &hh, 2);
        memcpy(b + 22, &hw, 2);
    }

    wl_off = 24;
    woff_off = wl_off + (uint32_t) V;
    blob = b + woff_off + 4u * ((size_t) V + 1);
    off_acc = 0;
    for (i = 0; i < V; i++) {
        uint8_t *w = blob + off_acc;
        uint32_t wl;
        if (i < NW3) {
            uint32_t t = i;
            w[0] = (uint8_t) (33 + t / (81u * 81u));
            t %= 81u * 81u;
            w[1] = (uint8_t) (33 + t / 81u);
            w[2] = (uint8_t) (33 + t % 81u);
            wl = 3;
        } else if (i == IX || i == IY || i == IZ) {
            w[0] = (uint8_t) (i == IX ? 'x' : (i == IY ? 'y' : 'z'));
            wl = 1;
        } else {
            /* 延伸词 p+w_k:w_k = 3B 编码 t=k(0..9996,组内递增) */
            uint32_t base = (i < IY) ? IX : ((i < IZ) ? IY : IZ);
            uint32_t k = i - base - 1;
            uint32_t t = k;
            w[0] = (uint8_t) (i < IY ? 'x' : (i < IZ ? 'y' : 'z'));
            w[1] = (uint8_t) (33 + t / (81u * 81u));
            t %= 81u * 81u;
            w[2] = (uint8_t) (33 + t / 81u);
            w[3] = (uint8_t) (33 + t % 81u);
            wl = 4;
        }
        b[wl_off + i] = (uint8_t) wl;
        ep2_wr32(b + woff_off + 4u * i, off_acc);
        off_acc += wl;
    }
    ep2_wr32(b + woff_off + 4u * V, (uint32_t) blob_len);
    if (off_acc != (uint32_t) blob_len) {
        free(b);
        return NULL;
    }

    uni_off = woff_off + 4u * ((size_t) V + 1) + (uint32_t) blob_len;
    for (i = 0; i < V; i++) {
        uint32_t v = (i == 0) ? W0 : PER;
        ep2_wr32(b + uni_off + 4u * i, v);
        ep2_wr32(b + uni_off + 4u * (V + i), v);
    }

    cgrp_off = uni_off + 8u * (size_t) V;
    {
        uint32_t cid = V, sb = 0x10000;
        uint16_t e[4] = { 0, 0x8000, (uint16_t) IX, 0x8000 };
        memcpy(b + cgrp_off, &cid, 4);
        b[cgrp_off + 4] = 2;
        memcpy(b + cgrp_off + 5, &sb, 4);
        memcpy(b + cgrp_off + 9, e, 8);
    }
    mf_off = cgrp_off + 17;
    {
        uint32_t ml = 10;
        memcpy(b + mf_off, &ml, 4);
        memcpy(b + mf_off + 4, "pack=alt3 ", 10);
    }
    crypto_generichash(b + total - 16, 16, b, total - 16, NULL, 0);
    *out_len = total;
    return b;
}

/* 恶意语言包构造器 V(批HH 二十六轮,审计 mhole 复刻):点洞风暴词
 * 典——三前缀 x/y/z 各 9989 个 32B 扩展词(p+28×'A'+3B 后缀),
 * 词典预置 28 个 'A'×k 真前缀词(k=1..28):每扩展词的余段 s(31B)
 * 有 28 个码点前缀命中词典→每词 28 次点洞(消重前 279k 次/构建,
 * 审计实测单次 Native 调用 12.006s 的真结构)。位图消重(批HH-2)
 * 后每 build 仅 28 个点洞;工作量计量(批HH-1)以 63 units/词
 * (33 词字节+30 查询)拦截。字典序:'A'×1<...<'A'×28<'x'+w<'y'+w
 * <'z'+w(65<120<121<122,组内 suffix 递增)✓ */
static uint8_t *make_evil_holes(size_t *out_len)
{
    const uint32_t V = 29998;
    const uint32_t NPA = 28;        /* 'A'×k 前缀词数 */
    const uint32_t NEXT = 9989;    /* 每前缀扩展词数 */
    const uint32_t IX = NPA;        /* 28 */
    const uint32_t IY = IX + 1 + NEXT;      /* 10018 */
    const uint32_t IZ = IY + 1 + NEXT;      /* 20008 */
    const uint32_t SU = 0x400000;
    const uint32_t PER = SU / V;            /* 139 */
    const uint32_t W0 = SU - PER * (V - 1); /* 25371,余量归词 0 */
    const size_t blob_len = (size_t) (NPA * (NPA + 1) / 2) + 3 +
                             3u * NEXT * 32;
    const size_t total = 24 + (size_t) V + 4u * ((size_t) V + 1) +
                         blob_len + 8u * (size_t) V + 17u + 4 + 10 + 16;
    uint8_t *b = (uint8_t *) calloc(total, 1);
    uint32_t wl_off, woff_off, uni_off, cgrp_off, mf_off;
    uint32_t i, off_acc;
    uint8_t *blob;

    if (b == NULL) {
        return NULL;
    }
    memcpy(b, "SWXP", 4);
    b[4] = 3;
    b[5] = 0;
    b[6] = 0x07; b[7] = 0;                  /* id 低字节 7(evil holes) */
    b[8] = (uint8_t) (V & 0xFF); b[9] = (uint8_t) (V >> 8);
    ep2_wr32(b + 10, SU);
    b[14] = 8;
    b[15] = 32;
    ep2_wr32(b + 16, 1);
    {
        uint16_t hh = 500, hw = 500;
        memcpy(b + 20, &hh, 2);
        memcpy(b + 22, &hw, 2);
    }

    wl_off = 24;
    woff_off = wl_off + (uint32_t) V;
    blob = b + woff_off + 4u * ((size_t) V + 1);
    off_acc = 0;
    for (i = 0; i < V; i++) {
        uint8_t *w = blob + off_acc;
        uint32_t wl;
        if (i < NPA) {
            /* 'A'×(i+1):1..28 字节,逐码点前缀词 */
            memset(w, 'A', i + 1);
            wl = i + 1;
        } else if (i == IX || i == IY || i == IZ) {
            w[0] = (uint8_t) (i == IX ? 'x' : (i == IY ? 'y' : 'z'));
            wl = 1;
        } else {
            /* 扩展词 p + 28×'A' + 3B 后缀(t=k 递增) */
            uint32_t base = (i < IY) ? IX : ((i < IZ) ? IY : IZ);
            uint32_t k = i - base - 1;
            uint32_t t = k;
            w[0] = (uint8_t) (i < IY ? 'x' : (i < IZ ? 'y' : 'z'));
            memset(w + 1, 'A', 28);
            w[29] = (uint8_t) (33 + t / (81u * 81u));
            t %= 81u * 81u;
            w[30] = (uint8_t) (33 + t / 81u);
            w[31] = (uint8_t) (33 + t % 81u);
            wl = 32;
        }
        b[wl_off + i] = (uint8_t) wl;
        ep2_wr32(b + woff_off + 4u * i, off_acc);
        off_acc += wl;
    }
    ep2_wr32(b + woff_off + 4u * V, (uint32_t) blob_len);
    if (off_acc != (uint32_t) blob_len) {
        free(b);
        return NULL;
    }

    uni_off = woff_off + 4u * ((size_t) V + 1) + (uint32_t) blob_len;
    for (i = 0; i < V; i++) {
        uint32_t v = (i == 0) ? W0 : PER;
        ep2_wr32(b + uni_off + 4u * i, v);
        ep2_wr32(b + uni_off + 4u * (V + i), v);
    }

    cgrp_off = uni_off + 8u * (size_t) V;
    {
        uint32_t cid = V, sb = 0x10000;
        uint16_t e[4] = { 0, 0x8000, (uint16_t) IX, 0x8000 };
        memcpy(b + cgrp_off, &cid, 4);
        b[cgrp_off + 4] = 2;
        memcpy(b + cgrp_off + 5, &sb, 4);
        memcpy(b + cgrp_off + 9, e, 8);
    }
    mf_off = cgrp_off + 17;
    {
        uint32_t ml = 10;
        memcpy(b + mf_off, &ml, 4);
        memcpy(b + mf_off + 4, "pack=hole ", 10);
    }
    crypto_generichash(b + total - 16, 16, b, total - 16, NULL, 0);
    *out_len = total;
    return b;
}

#endif /* SWX_EVIL_PACK2_H */