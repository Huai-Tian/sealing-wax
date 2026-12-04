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
#include "swx_disguise.h"

#include <sodium.h>
#include <stdlib.h>
#include <string.h>

/* ---- 包文件布局(与 tools/pack_build.py 严格一致,全部小端) ----
 * "SWXP" | ver u8 | flags u8 | id u16 | V u16 | SU u32 | K u8 | wlen u8
 * | n_ctx u32 | 词长 V×u8 | 词偏移 (V+1)×u32 | 词 UTF-8 字节串
 * | unigram 权重 V×u32(语料真值, word_mass 标尺)
 * | backoff 权重 V×u32(和 = SU; 模型 rest 桶, 高频句末标点降权)
 * | 上下文组 n_ctx 个(背靠背变长): ctx_id u32, n u8, SB u32,
 *   n×(succ u16, share u16)
 * | manifest_len u32 | manifest | blake2b-128
 *
 * 组头 SB 为该上下文的 bigram 定标; 条目存相对份额 share(u16),
 * 绝对权重 w_i = (share × SB) >> 16(定标修复 ver 2: 旧版 w 直接存 u16
 * 绝对值且 Σ 限 0x7FFF, topK 词权重塌至计数量纲, 分布被压平)。
 *
 * 组 0 为 BOS 哨兵行(cid = V), 目标分布 = 语料句首分布 P_init; 词组(cid<V
 * 且递增)的目标分布 = 句过程条件烘焙 v(w) = f_prev·Pinit(w) +
 * (1−f_prev)·句内条件(f_prev = prev 的句末概率)。这是语料真实生成过程
 * (逐句: 句首分布起, 句内条件演化, 句末词按 f 终结回句首)的忠实建模,
 * 平稳分布恒等于语料过程, 标点/字频自然还原(2026-11 深审计三轮定稿;
 * 文献对齐: Jurafsky n-gram 逐句生成 / Kneser-Ney 边际保持)。
 *
 * 词表按字典序(UTF-8 字节序即码点序), 贪心一致禁用区间因此连续。
 * 所有多字节字段经 rd16/rd32 字节序读取, 不做对齐假设(ARM 安全)。 */

#define SWX_DSG_VER        3
#define SWX_DSG_SALT       8      /* 流前置盐: rc 码窗起点=流首 5 字节,头部前置会使
                                    * 首词近点质量(真机实测发现:片片以同一词开头);
                                    * 盐让首词回到 unigram 分布,收端解出后跳过 */
#define SWX_DSG_HDR_DATA   6      /* 数据片流头(批B'): 0x00 | id | len u16 LE | words u16 LE, 帧在偏移 SALT+6 */
#define SWX_DSG_HDR_PAIR   4      /* 配对码流头(批B'): 0x00 | id | words u16 LE, 载荷在偏移 SALT+4 */
#define SWX_DSG_PIN_SLACK  8      /* 终止余量(字节), 严格大于重编码尾部 5 字节分歧区 */
#define SWX_RC_TOP         (1u << 24)
#define SWX_DSG_SU_MAX     ((1u << 24) - (1u << 16))  /* 保证 r = range/tot >= 1 */
#define SWX_DSG_SB_MAX     (1u << 23)  /* SB 上限; SB+SU ≤ 12.6M < 2^24 保 rc 不变式 */
/* 上下文构建计算预算(批FF/批GG/批HH 三轮演化):双槽 LRU(批GG)消化
 * k=2 前缀交替,本预算兜底 k>=3 轮换穿透;批HH 二十六轮 NEW-01 审计
 * 判言"预算必须覆盖真正发生的计算,而不能只统计一个方便测量的代理
 * 指标"——旧口径只计扩展词数,mhole 类词典(32B 长词+28 个真前缀)每
 * 词内部还有码点遍历/find_exact 二分/点洞插入(审计实测 279,692 次
 * 点洞/构建,单次 Native 调用 12.006s);新口径=工作量单位:词扫描
 * 1+词字节、find_exact 查询 1、点洞插入 2(含排序摊销),词循环内
 * 逐词拦截。上限 12M units 的尺寸依据:1 unit 最坏 ≈15 CPU 步(一次
 * 二分)⇒ 单次调用实际 ≤180M 步,Release 亚秒;合法 100k 字符大消息
 * (1.8M 词扫描)新口径 ≈5.4M units,12M 留 2.2x 余量(zh 探针实测
 * 正常模型每构建 max 22 词/数十 units,恒不触顶) */
#define SWX_DSG_CTX_BUDGET 12000000ULL
struct swx_pack {
    uint8_t *buf;            /* 整包副本(自有) */
    size_t len;
    uint8_t ver, flags8, K, wbytes_max;   /* wbytes_max = 词长最大字节(seal 消费);头部码点上限 wlen 只在加载期校验(局部) */
    uint16_t id, V;
    uint32_t SU, n_ctx;
    uint16_t h_mb, hw_mb;   /* v3 密度毫位对(批A',1.1.1): bit/字×1000, bit/词×1000 */
    const uint8_t *wl;       /* V × u8 词长(字节) */
    const uint8_t *woff;     /* (V+1) × u32 词偏移 */
    const uint8_t *blob;     /* 词字节串 */
    const uint8_t *uni;      /* V × u32 unigram 权重(语料真值, word_mass 标尺) */
    const uint8_t *bo;       /* V × u32 backoff 权重(模型 rest 桶, 高频句末标点降权) */
    const uint8_t *cgrp;     /* 上下文组区(背靠背变长组) */
    uint32_t *coff;          /* n_ctx+1 组偏移(派生, 自有) */
    uint64_t *ucum;          /* V+1 unigram 排他前缀和(派生, 自有; word_mass) */
    uint64_t *bocum;         /* V+1 backoff 排他前缀和(派生, 自有; 模型路径) */
    uint32_t *ctx_of;        /* V → 组槽号, 无 = n_ctx(派生, 自有) */
    uint32_t *blk;           /* 认领区段表 [lo0,hi0,lo1,hi1...](派生,自有) */
    uint32_t n_blk;          /* 区段数 */
    char name[SWX_PACK_NAME_MAX + 1];   /* manifest pack= 值(批H-1:容量与白名单门一致,64+NUL) */
};

/* ---- 小端读取 ---- */
static uint8_t rd8(const uint8_t *p) { return p[0]; }

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *) a, y = *(const uint32_t *) b;
    return x < y ? -1 : (x > y ? 1 : 0);
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t) (p[0] | (p[1] << 8));
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t) p[0] | ((uint32_t) p[1] << 8) |
           ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
}

/* ---- 加载 / 释放 ---- */

int swx_pack_load(const uint8_t *data, size_t len, swx_pack **out)
{
    swx_pack *p;
    const uint8_t *q;
    uint8_t mac[16];
    uint32_t i, prev_cid, s;
    uint64_t acc;
    uint8_t wlen;      /* 头部 offset 15 的词条码点上限(批H-1 校验用) */
    int ret = SWX_E_IO;

    if (data == NULL || out == NULL) {
        return SWX_E_ARG;
    }
    *out = NULL;
    /* 长度域先行(批G-2):整包上限在 memcmp/malloc 之前判定——超限输入
     * 连内容都不触碰;下限与魔数照旧 */
    if (len < 24 + 16 || len > SWX_PACK_MAX_BYTES ||
        memcmp(data, "SWXP", 4) != 0) {
        return len > SWX_PACK_MAX_BYTES ? SWX_E_LEN : SWX_E_IO;
    }
    if (rd8(data + 4) != SWX_DSG_VER) {
        return SWX_E_UNSUPPORTED;
    }
    if (sodium_init() < 0) {
        return SWX_E_IO;
    }

    p = (swx_pack *) calloc(1, sizeof *p);
    if (p == NULL) {
        return SWX_E_LEN;
    }
    p->buf = (uint8_t *) malloc(len);
    if (p->buf == NULL) {
        free(p);
        return SWX_E_LEN;
    }
    memcpy(p->buf, data, len);
    p->len = len;

    /* 摘要校验: blake2b-128 覆盖除尾部 16 字节外的整包 */
    if (crypto_generichash(mac, sizeof mac, p->buf, len - 16, NULL, 0) != 0 ||
        sodium_memcmp(mac, p->buf + len - 16, 16) != 0) {
        goto bad;
    }

    p->ver = rd8(p->buf + 4);
    p->flags8 = rd8(p->buf + 5);
    p->id = rd16(p->buf + 6);
    p->V = rd16(p->buf + 8);
    p->SU = rd32(p->buf + 10);
    p->K = rd8(p->buf + 14);
    wlen = rd8(p->buf + 15);          /* 批H-1:头部码点上限,此前未读未校验 */
    p->n_ctx = rd32(p->buf + 16);
    p->h_mb = rd16(p->buf + 20);    /* v3 密度毫位对(批A'): H=bit/字, HW=bit/词 */
    p->hw_mb = rd16(p->buf + 22);

    /* 批H-1 格式不变量(审计二轮 P2:资源放大):V 构表约定 30000(u16
     * 原可到 65535);wlen 构表 8/14,值域 1..32——超限即拒,叠加
     * 词条码点数校验(claims 遍历内)令 16MiB 恶意包的临时数组上界
     * = V×wlen×4B ≤ 3.84MB(旧按词表字节数分配可达 64MiB) */
    if (p->V > SWX_PACK_V_MAX || wlen == 0 || wlen > SWX_PACK_WLEN_MAX) {
        goto bad;
    }
    if (p->V == 0 || p->K == 0 || p->K > 64 || p->n_ctx == 0 || p->n_ctx > p->V + 1u ||
        p->SU == 0 || p->SU > SWX_DSG_SU_MAX) {
        goto bad;
    }
    /* 密度毫位值域(批A'):加载期拒异常包——密度是分片/词数预算的输入,
     * 异常值(0 或越界)令预算失真;500..30000 毫位 = 0.5..30 bit/字,
     * 500..60000 毫位 = 0.5..60 bit/词,合法语种模型全在其内 */
    if (p->h_mb < 500 || p->h_mb > 30000 || p->hw_mb < 500 || p->hw_mb > 60000) {
        goto bad;
    }

    /* 布局推进(三方审计二轮 2026-11:全部改为整数偏移 + 前置长度验证
     * 后才推进指针——C 指针算术越过 one-past-end 本身即 UB,与事后
     * 比较无关;blob 长度来自不可信包,必须先验证 ≤ 剩余空间再消费) */
    {
        size_t off = 24;    /* 相对 buf 的字节偏移(v3: 头 24B = ver2 头 + 密度毫位对) */
        /* 段1: 词长表 V B + 偏移表 4(V+1) B(尾部留 manifest_len 4B +
         * digest 16B 的 20B 余量,下同) */
        if (p->len < off + (size_t) p->V + 4u * ((size_t) p->V + 1) + 20) {
            goto bad;
        }
        p->wl = p->buf + off;
        off += p->V;
        p->woff = p->buf + off;
        off += 4u * ((size_t) p->V + 1);
        /* 段2: 词字节串(长度不可信,前置验证) */
        {
            uint32_t bl = rd32(p->woff + 4u * p->V);   /* woff 已在包内,读取安全 */
            if ((size_t) bl > p->len - off - 20) {
                goto bad;
            }
            p->blob = p->buf + off;
            off += bl;
        }
        /* 段3: uni 与 bo 两表各 4V B */
        if (p->len < off + 8u * (size_t) p->V + 20) {
            goto bad;
        }
        p->uni = p->buf + off;
        off += 4u * p->V;
        p->bo = p->buf + off;
        off += 4u * p->V;
        p->cgrp = p->buf + off;
    }

    /* 词长/偏移一致性: 偏移严格单调且与词长(字节)吻合。a>=b 拒
     *  零长词条(三方审计二十五轮:零长词空串天然"最小",有序校验
     *  拦不住,空词进词典统计模型错乱,纯空词模型可令编码循环凑
     *  不满目标字符数无界运行) */
    for (i = 0; i < p->V; i++) {
        uint32_t a = rd32(p->woff + 4u * i);
        uint32_t b = rd32(p->woff + 4u * i + 4);
        if (a >= b || rd8(p->wl + i) != b - a) {
            goto bad;
        }
    }

    /* 词典严格有序(三方审计发现,收录不变量): find_exact/lb_word/
     *  ub_prefix 的二分前提是无重复的 UTF-8 字节序;偏移单调 ≠ 词序
     *  单调,能重算摘要的包(导入通道开放后)可提供无序词典令切分与
     *  查找静默错乱,加载时逐对比较钉死(相邻词条共享偏移边界,
     *  woff[V] 即词字节串总长,区间皆在包内) */
    for (i = 0; i + 1 < p->V; i++) {
        uint32_t a = rd32(p->woff + 4u * i);
        uint32_t b = rd32(p->woff + 4u * (i + 1));
        uint32_t c = rd32(p->woff + 4u * (i + 2));
        const uint8_t *wa = p->blob + a;
        const uint8_t *wb = p->blob + b;
        size_t la = b - a, lb = c - b;
        int m = memcmp(wa, wb, la < lb ? la : lb);
        if (m > 0 || (m == 0 && la >= lb)) {
            goto bad;    /* word[i] >= word[i+1]: 逆序或重复词条 */
        }
    }

    /* 派生表 */
    p->ucum = (uint64_t *) calloc(p->V + 1, sizeof *p->ucum);
    p->bocum = (uint64_t *) calloc(p->V + 1, sizeof *p->bocum);
    p->ctx_of = (uint32_t *) malloc(sizeof(uint32_t) * p->V);
    p->coff = (uint32_t *) calloc(p->n_ctx + 1, sizeof *p->coff);
    if (p->ucum == NULL || p->bocum == NULL || p->ctx_of == NULL || p->coff == NULL) {
        ret = SWX_E_LEN;
        goto bad;
    }
    acc = 0;
    for (i = 0; i < p->V; i++) {
        uint32_t w = rd32(p->uni + 4u * i);
        if (w == 0) {
            goto bad;   /* 零权重词会制造零宽 CDF 区间 */
        }
        acc += w;
        p->ucum[i + 1] = acc;
    }
    if (acc != p->SU) {
        goto bad;
    }
    acc = 0;
    for (i = 0; i < p->V; i++) {
        uint32_t w = rd32(p->bo + 4u * i);
        if (w == 0) {
            goto bad;
        }
        acc += w;
        p->bocum[i + 1] = acc;
    }
    if (acc != p->SU) {
        goto bad;
    }
    memset(p->ctx_of, 0xFF, sizeof(uint32_t) * p->V);

    /* 上下文组(背靠背): 组 0 = BOS 哨兵行(cid=V, 句首分布);
     * 其余组: ctx_id u32 | n u8 | SB u32 | n×(succ u16, share u16)。
     * 整数偏移推进(三方审计二轮:组长 9+4n 来自不可信包,指针式
     * 推进越过 one-past-end 同属 UB,改为前置验证 + 偏移累加) */
    {
        size_t off = (size_t) (p->cgrp - p->buf);
        size_t limit_off = p->len - 20;   /* 尾部留 manifest_len 4B + 摘要 16B */
        prev_cid = 0;
        for (s = 0; s < p->n_ctx; s++) {
            uint32_t cid_, n, SB, sh_acc = 0, e;
            if (limit_off - off < 9) {
                goto bad;
            }
            p->coff[s] = (uint32_t) (off - (size_t) (p->cgrp - p->buf));
            cid_ = rd32(p->buf + off);
            n = rd8(p->buf + off + 4);
            SB = rd32(p->buf + off + 5);
            /* 组 0 必须是 BOS 哨兵(cid=V); 词组 cid<V 且严格递增 */
            if ((s == 0 ? (cid_ != p->V) : (cid_ >= p->V)) ||
                n == 0 || n > p->K || (s > 1 && cid_ <= prev_cid) ||
                SB == 0 || SB > SWX_DSG_SB_MAX) {
                goto bad;
            }
            if (limit_off - off < 9 + 4u * n) {
                goto bad;
            }
            for (e = 0; e < n; e++) {
                uint32_t succ = rd16(p->buf + off + 9 + 4u * e);
                uint32_t share = rd16(p->buf + off + 9 + 4u * e + 2);
                if (succ >= p->V || share == 0) {
                    goto bad;
                }
                if ((((uint64_t) share * SB) >> 16) == 0) {
                    goto bad;   /* 零宽 CDF 区间: 编码侧 range=0 死循环, 损包拒绝 */
                }
                sh_acc += share;
            }
            if (sh_acc > 0x10000u) {
                goto bad;   /* Σshare ≤ 65536: 保证 Σw_i ≤ SB, tot 不越 2^24 */
            }
            prev_cid = cid_;
            off += 9 + 4u * n;
        }
        p->coff[p->n_ctx] = (uint32_t) (off - (size_t) (p->cgrp - p->buf));
        if (off + 4 + rd32(p->buf + off) + 16 != p->len) {
            goto bad;   /* manifest 与尾部必须精确落满 */
        }

        /* 派生: 包名 = manifest 里 "pack=" 后到首个空格的段(§16.4 包标识)。
         *  批G-2 包名白名单(审计 P3#5/#6):[A-Za-z0-9._-] ≤64 字节,
         *  越界字符整包拒——非 ASCII/路径字符在 JNI Modified-UTF-8
         *  边界前拦下(实测非 BMP 名经 NewStringUTF 变 '?');Kotlin 导入
         *  落盘文件名同款白名单,无碰撞无逃逸两面对齐 */
        {
            const uint8_t *mf = p->buf + off + 4;
            size_t mf_len = rd32(p->buf + off);
            for (size_t b = 0; b + 5 <= mf_len; b++) {
                if (memcmp(mf + b, "pack=", 5) == 0) {
                    size_t j = b + 5, k = 0;
                    while (j < mf_len && mf[j] != ' ') {
                        uint8_t c = mf[j];
                        if (!((c >= 'A' && c <= 'Z') ||
                              (c >= 'a' && c <= 'z') ||
                              (c >= '0' && c <= '9') ||
                              c == '.' || c == '_' || c == '-') ||
                            k + 1 >= sizeof p->name) {   /* 批H-1:容量驱动门(旧 64 门 vs name[32] 实证越界) */
                            goto bad;
                        }
                        p->name[k++] = (char) mf[j++];
                    }
                    p->name[k] = '\0';
                    break;
                }
            }
        }
    }

    /* 派生: 认领区段表(多语种首字选路,§16.3)。词表全部码点收集、排序
     * 去重、连续段合并;区段半开 [lo,hi)。UTF-8 解码失败 = 损包拒绝。
     * 批H-1:分配上界改 V×wlen(码点数 ≤ 词数×每词码点上限,≤30000×
     * 32×4B=3.84MB)——旧按词表字节数分配,16MiB 恶意包可达 64MiB
     * 临时数组(审计实证 RSS 40.8MiB vs 输入 4.26MiB);同循环内逐词
     * 计码点数,>wlen 拒(格式不变量,防 200 字符词条)。 */
    {
        uint32_t *cps = (uint32_t *) malloc(((size_t) p->V * wlen + 1) * sizeof *cps);
        const size_t cp_cap = (size_t) p->V * wlen;   /* 批I-1:容量(分配冗余 +1) */
        size_t n_cp = 0;
        if (cps == NULL) {
            ret = SWX_E_LEN;
            goto bad;
        }
        for (i = 0; i < p->V; i++) {
            const uint8_t *w = p->blob + rd32(p->woff + 4u * i);
            size_t wb = rd8(p->wl + i), j = 0, w_cp = 0;
            while (j < wb) {
                uint32_t cp = w[j++];
                size_t extra = 0, nby;
                if (cp < 0x80) {
                    nby = 1;                    /* 1 字节码点 */
                } else if ((cp & 0xE0) == 0xC0) {
                    extra = 1; nby = 2; cp &= 0x1F;
                } else if ((cp & 0xF0) == 0xE0) {
                    extra = 2; nby = 3; cp &= 0x0F;
                } else if ((cp & 0xF8) == 0xF0) {
                    extra = 3; nby = 4; cp &= 0x07;
                } else {
                    free(cps);
                    goto bad;
                }
                while (extra > 0) {
                    if (j >= wb || (w[j] & 0xC0) != 0x80) {
                        free(cps);
                        goto bad;
                    }
                    cp = (cp << 6) | (uint32_t) (w[j++] & 0x3F);
                    extra--;
                }
                /* 严格 UTF-8(三方审计 2026-11:旧校验只查字节结构,
                 * overlong(C0 80→U+0000)、surrogate(ED A0 80→D800)、
                 * 超 U+10FFFF(F4 90..)、词内 NUL 均可混入认领区段) */
                if (nby == 1 && cp == 0) {
                    free(cps);
                    goto bad;
                } else if (nby == 2 && cp < 0x80) {
                    free(cps);
                    goto bad;
                } else if (nby == 3 &&
                           (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) {
                    free(cps);
                    goto bad;
                } else if (nby == 4 &&
                           (cp < 0x10000 || cp > 0x10FFFF)) {
                    free(cps);
                    goto bad;
                }
                /* 批G-2 词条字符域门(审计 P3#7/#5;批H-1 补 Bidi 隔离
                 * 控制符 2066-2069,审计二轮实证遗漏):词表是外衣输出
                 * 与贪心切分的字符宇宙——词内空白破坏 openPasted 行解析
                 * 与 tokenize 跳空一致性,控制/双向格式符造成显示误导,
                 * 非 BMP(4 字节)在 JNI Modified-UTF-8 边界变形致往返
                 * 必断(实测 NewStringUTF 变 '?')。拒绝:C0/C1 控制、
                 * DEL、空白类(空格/各型空格分隔符)、格式类(软连字符/
                 * 零宽/Bidi 控制+隔离 LRI/RLI/FSI/PDI/词连接符/BOM)、
                 * 行段分隔符、非 BMP。构表工序(pack_build)产物天然全
                 * BMP 无空白,门只拦手工/恶意包。 */
                if (nby == 4 || cp <= 0x1F || cp == 0x7F ||
                    (cp >= 0x80 && cp <= 0x9F) ||
                    cp == 0x20 || cp == 0x00A0 || cp == 0x1680 ||
                    (cp >= 0x2000 && cp <= 0x200A) ||
                    cp == 0x202F || cp == 0x205F || cp == 0x3000 ||
                    cp == 0x00AD || cp == 0x061C || cp == 0x180E ||
                    (cp >= 0x200B && cp <= 0x200F) ||
                    (cp >= 0x202A && cp <= 0x202E) ||
                    (cp >= 0x2060 && cp <= 0x2069) || cp == 0xFEFF ||
                    cp == 0x2028 || cp == 0x2029) {
                    free(cps);
                    goto bad;
                }
                /* 批I-1 容量写入前门(审计三轮 P1,ASan 实证):批H-1 把
                 * wlen 检查放在词末——超长词条的码点已全部写进数组,
                 * 词末才拒(审计构造 V=2/wlen=32/词 32+34 码点:容量 65
                 * 写 66,堆越界)。写入之前双门:单词 w_cp>=wlen(第
                 * wlen+1 个码点不再写)+总容量 n_cp>=V×wlen(防御深度,
                 * 数学上被 w_cp 门蕴含,零成本双保险)。 */
                if (w_cp >= wlen || n_cp >= cp_cap) {
                    free(cps);
                    goto bad;
                }
                cps[n_cp++] = cp;
                w_cp++;
            }
        }
        qsort(cps, n_cp, sizeof *cps, cmp_u32);
        {
            /* 去重 */
            size_t m = 0;
            for (size_t u = 0; u < n_cp; u++) {
                if (m == 0 || cps[u] != cps[m - 1]) {
                    cps[m++] = cps[u];
                }
            }
            /* 连续段合并 */
            uint32_t *blk = (uint32_t *) malloc((m ? m : 1) * 2 * sizeof *blk);
            if (blk == NULL) {
                free(cps);
                ret = SWX_E_LEN;
                goto bad;
            }
            uint32_t nb = 0;
            size_t u = 0;
            while (u < m) {
                uint32_t lo = cps[u], hi = cps[u];
                while (u + 1 < m && cps[u + 1] == hi + 1) {
                    u++;
                    hi = cps[u];
                }
                u++;
                blk[2 * nb] = lo;
                blk[2 * nb + 1] = hi + 1;
                nb++;
            }
            free(cps);
            {
                uint32_t *sh = (uint32_t *) realloc(blk, (nb ? nb : 1) * 2 * sizeof *blk);
                p->blk = sh != NULL ? sh : blk;
            }
            p->n_blk = nb;
        }
    }

    /* 词 id → 上下文槽(组 0 是 BOS 哨兵行, 不映射任何词) */
    q = p->cgrp;
    for (s = 1; s < p->n_ctx; s++) {
        p->ctx_of[rd32(q + p->coff[s])] = s;
    }

    /* 派生: 词字节上限(贪心切分的最长候选) */
    p->wbytes_max = 0;
    for (i = 0; i < p->V; i++) {
        if (rd8(p->wl + i) > p->wbytes_max) {
            p->wbytes_max = rd8(p->wl + i);
        }
    }

    *out = p;
    return SWX_OK;

bad:
    swx_pack_free(p);
    return ret;
}

void swx_pack_free(swx_pack *p)
{
    if (p == NULL) {
        return;
    }
    free(p->blk);
    free(p->coff);
    free(p->ctx_of);
    free(p->ucum);
    free(p->bocum);
    free(p->buf);
    free(p);
}

/* 流头路由位 = 包 id 低 8 位(包内 id 为 u16,高 8 位不上线;
 * 收录断言低 8 位唯一,见 wire-spec §13.2) */
uint8_t swx_pack_id(const swx_pack *p)
{
    return p == NULL ? 0 : (uint8_t) (p->id & 0xFF);
}

/* 包密度毫位对读出(批A' v3):H = bit/字(ptCap 字数预算,替换 Kotlin 侧
 * 5.88 硬编码按包读);HW = bit/词(流头 words 声明链路用)。头字段
 * 加载期值域校验已拒异常包。 */
int swx_pack_density(const swx_pack *p, uint16_t *h_mb, uint16_t *hw_mb)
{
    if (p == NULL || h_mb == NULL || hw_mb == NULL) {
        return SWX_E_ARG;
    }
    *h_mb = p->h_mb;
    *hw_mb = p->hw_mb;
    return SWX_OK;
}

/* ---- 多语种路由导出(§16.3) ---- */

const char *swx_pack_name(const swx_pack *p)
{
    return p == NULL ? "" : p->name;
}

size_t swx_pack_block_count(const swx_pack *p)
{
    return p == NULL ? 0 : p->n_blk;
}

int swx_pack_block_at(const swx_pack *p, size_t i, uint32_t *lo, uint32_t *hi)
{
    if (p == NULL || i >= p->n_blk || lo == NULL || hi == NULL) {
        return SWX_E_ARG;
    }
    *lo = p->blk[2 * i];
    *hi = p->blk[2 * i + 1];
    return SWX_OK;
}

int swx_pack_claims_cp(const swx_pack *p, uint32_t cp)
{
    uint32_t lo = 0, hi;

    if (p == NULL || p->n_blk == 0) {
        return 0;
    }
    hi = p->n_blk;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (p->blk[2 * mid + 1] <= cp) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < p->n_blk && p->blk[2 * lo] <= cp;
}

/* ---- 词访问与字典序查找 ---- */

static const uint8_t *word_b(const swx_pack *p, uint32_t id, size_t *n)
{
    *n = rd8(p->wl + id);
    return p->blob + rd32(p->woff + 4u * id);
}

static uint32_t uni_w(const swx_pack *p, uint32_t id)
{
    return rd32(p->uni + 4u * id);
}

/* backoff 权重(模型 rest 桶; 与语料真值 unigram 分家) */
static uint32_t bo_w(const swx_pack *p, uint32_t id)
{
    return rd32(p->bo + 4u * id);
}

static int bytes_cmp(const uint8_t *a, size_t la, const uint8_t *b, size_t lb)
{
    size_t m = la < lb ? la : lb;
    int c = memcmp(a, b, m);
    if (c != 0) {
        return c;
    }
    return la < lb ? -1 : (la > lb ? 1 : 0);
}

/* 第一个 >= (s,n) 的词下标(不存在则 V) */
static uint32_t lb_word(const swx_pack *p, const uint8_t *s, size_t n)
{
    uint32_t lo = 0, hi = p->V;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        size_t wn;
        const uint8_t *w = word_b(p, mid, &wn);
        if (bytes_cmp(w, wn, s, n) < 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

/* 以 s 为前缀的词的连续区间终点: [lo, 返回值) 内的词全部以 s 为前缀。
 * lo 传 lb_word(s); 以 s 为前缀的词在字典序下连续, 二分找边界。 */
static uint32_t ub_prefix(const swx_pack *p, uint32_t lo,
                          const uint8_t *s, size_t n)
{
    uint32_t hi = p->V;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        size_t wn;
        const uint8_t *w = word_b(p, mid, &wn);
        if (wn >= n && memcmp(w, s, n) == 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

static int find_exact(const swx_pack *p, const uint8_t *s, size_t n,
                      uint32_t *id)
{
    uint32_t i = lb_word(p, s, n);
    if (i >= p->V) {
        return 0;
    }
    size_t wn;
    const uint8_t *w = word_b(p, i, &wn);
    if (wn == n && memcmp(w, s, n) == 0) {
        *id = i;
        return 1;
    }
    return 0;
}

double swx_pack_word_mass(const swx_pack *p, const char *word)
{
    uint32_t id;

    if (p == NULL || word == NULL) {
        return -1.0;
    }
    if (!find_exact(p, (const uint8_t *) word, strlen(word), &id)) {
        return -1.0;
    }
    return (double) uni_w(p, id) / (double) p->SU;
}

/* ---- 确定性填充流(xorshift64*, 测试与向量用) ---- */

static uint64_t xs_next(uint64_t *s)
{
    uint64_t x = *s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *s = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static void xs_seed(uint64_t *s, const uint8_t seed[16])
{
    uint64_t a = 0, b = 0;
    memcpy(&a, seed, 8);
    memcpy(&b, seed + 8, 8);
    *s = a ^ b ^ 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < 8; i++) {
        xs_next(s);
    }
}

/* 流前置盐(SWX_DSG_SALT 字节): CSPRNG, 或确定性 seed 模式(测试与向量)。
 * 盐只服务于码窗起点的均匀性(首词分布),收端解出后跳过,不参与任何语义。 */
static void fill_salt(uint8_t *salt, const uint8_t seed[16])
{
    uint64_t st, r;

    if (seed == NULL) {
        randombytes_buf(salt, SWX_DSG_SALT);
        return;
    }
    xs_seed(&st, seed);
    r = xs_next(&st);
    memcpy(salt, &r, 8 <= SWX_DSG_SALT ? 8 : SWX_DSG_SALT);
    for (int i = 8; i < SWX_DSG_SALT; i += 8) {
        r = xs_next(&st);
        memcpy(salt + i, &r, (size_t) (SWX_DSG_SALT - i < 8 ? SWX_DSG_SALT - i : 8));
    }
}

/* ---- 字节供给: 前段固定, 之后惰性填充(CSPRNG 或确定性) ---- */

typedef struct {
    const uint8_t *fixed;
    size_t fixed_len, fixed_pos;
    int csprng;
    uint64_t xs;
    uint8_t pad[64];
    size_t pad_pos, pad_len;
    uint64_t served;
} dsg_feed;

static uint8_t feed_byte(dsg_feed *f)
{
    uint8_t b;
    if (f->fixed_pos < f->fixed_len) {
        b = f->fixed[f->fixed_pos++];
    } else {
        if (f->pad_pos == f->pad_len) {
            if (f->csprng) {
                randombytes_buf(f->pad, sizeof f->pad);
            } else {
                uint64_t r = xs_next(&f->xs);
                memcpy(f->pad, &r, 8);
                for (int k = 8; k < 64; k += 8) {
                    r = xs_next(&f->xs);
                    memcpy(f->pad + k, &r, 8);
                }
            }
            f->pad_pos = 0;
            f->pad_len = sizeof f->pad;
        }
        b = f->pad[f->pad_pos++];
    }
    f->served++;
    return b;
}

static void feed_init(dsg_feed *f, const uint8_t *fixed, size_t fixed_len,
                      const uint8_t seed[16])
{
    memset(f, 0, sizeof *f);
    f->fixed = fixed;
    f->fixed_len = fixed_len;
    f->csprng = seed == NULL;
    if (seed != NULL) {
        xs_seed(&f->xs, seed);
    }
}

/* ---- 输出字节累积 ---- */

typedef struct {
    uint8_t *b;
    size_t cap, len;
} dsg_bytes;

static int dpush(dsg_bytes *o, uint8_t c)
{
    if (o->len == o->cap) {
        size_t nc = o->cap ? o->cap * 2 : 256;
        uint8_t *nb = (uint8_t *) realloc(o->b, nc);
        if (nb == NULL) {
            return SWX_E_LEN;
        }
        o->b = nb;
        o->cap = nc;
    }
    o->b[o->len++] = c;
    return SWX_OK;
}

/* ---- 区间编码器(整数算术编码, 全域 floor 边界分割) ---- */

typedef struct {
    uint64_t low;
    uint32_t range;
    uint8_t cache;
    uint64_t cachesz;
    dsg_bytes out;
} rc_enc;

static void rc_enc_init(rc_enc *e)
{
    memset(e, 0, sizeof *e);
    e->range = 0xFFFFFFFFu;
    e->cache = 0;
    e->cachesz = 1;
}

static int rc_enc_shiftlow(rc_enc *e)
{
    int ret;
    if ((uint32_t) e->low < 0xFF000000u || (int) (e->low >> 32) != 0) {
        uint8_t carry = (uint8_t) (e->low >> 32);
        uint8_t temp = e->cache;
        do {
            if ((ret = dpush(&e->out, (uint8_t) (temp + carry))) != SWX_OK) {
                return ret;
            }
            temp = 0xFF;
        } while (--e->cachesz > 0);
        e->cache = (uint8_t) (e->low >> 24);
        e->cachesz = 1;
    } else {
        e->cachesz++;
    }
    e->low = (uint32_t) e->low << 8;
    return SWX_OK;
}

/* 逐符号全域 floor 边界: 底边 b_i = (cum×range)/tot, 顶边
 * b_j = ((cum+freq)×range)/tot, 末符号顶边直接取 range(吸收最后的
 * floor 残差, 保 flush 精确终止)。
 * 边界逐 floor 精确铺满 [0, range), **无除法余量区(幻影区)**。
 * 旧 LZMA 式 r = range/tot 商除法的余量区由"末符号"吸收, 在采样
 * (seal)方向把约 2~4% 的符号质量整体倒给字典序最大的词(全角标点
 * ？；…), 实测输出 ？超自然 2.2 倍、语料 171 次的 ；输出 1.3 万个
 * (2026-11 深审计五轮实锤, 唯一发射路径即幻影区)。全域边界从构造
 * 上消灭该质量类别。
 * 不变式: 进入时 range >= 2^24 且 tot = SB+SU−洞 <= 12.6M < 2^24,
 * 故 range/tot > 1.33, 每个权重 >= 1 的符号区间宽度 >= 1, 无零宽。 */
static int rc_enc_sym(rc_enc *e, uint64_t cum, uint32_t freq, uint32_t tot,
                      int is_last)
{
    int ret;
    uint64_t bi = (cum * e->range) / tot;
    uint64_t bj = is_last ? e->range
                          : (((uint64_t) cum + freq) * e->range) / tot;
    if (bj <= bi) {
        return SWX_E_LEN;   /* 零宽区间: 不变式被破坏(损包/病态) */
    }
    e->low += bi;
    e->range = (uint32_t) (bj - bi);
    while (e->range < SWX_RC_TOP) {
        e->range <<= 8;
        if ((ret = rc_enc_shiftlow(e)) != SWX_OK) {
            return ret;
        }
    }
    return SWX_OK;
}

static int rc_enc_flush(rc_enc *e)
{
    int ret;
    for (int i = 0; i < 5; i++) {
        if ((ret = rc_enc_shiftlow(e)) != SWX_OK) {
            return ret;
        }
    }
    return SWX_OK;
}

/* ---- 区间解码器: 编码即采样, 解码即复原 ---- */

typedef struct {
    uint32_t code;
    uint32_t range;
    dsg_feed *feed;
} rc_dec;

static void rc_dec_init(rc_dec *d, dsg_feed *f)
{
    memset(d, 0, sizeof *d);
    d->range = 0xFFFFFFFFu;
    d->feed = f;
    for (int i = 0; i < 5; i++) {
        d->code = (d->code << 8) | feed_byte(f);   /* B[0] 被移出 = 前导零 */
    }
}

/* 解码位置 f = ceil((code+1)×tot/range) − 1, 与编码边界严格互逆:
 * code ∈ [b_i, b_{i+1}) ⟺ cum_i ≤ f < cum_i+freq_i。f 恒 < tot,
 * 无吸收区路由(全域边界分割下幻影区不存在)。 */
static uint64_t rc_dec_freq(const rc_dec *d, uint32_t tot)
{
    uint64_t a = ((uint64_t) d->code + 1) * tot + d->range - 1;
    return a / d->range - 1;
}

static void rc_dec_update(rc_dec *d, uint64_t cum, uint32_t freq,
                          uint32_t tot, int is_last)
{
    uint64_t bi = (cum * d->range) / tot;
    uint64_t bj = is_last ? d->range
                          : (((uint64_t) cum + freq) * d->range) / tot;
    d->code = (uint32_t) (d->code - bi);
    d->range = (uint32_t) (bj - bi);
    while (d->range < SWX_RC_TOP) {
        d->range <<= 8;
        d->code = (d->code << 8) | feed_byte(d->feed);
    }
}

/* ---- 禁用区间集合(排序合并后的不相交 [lo,hi)) ---- */

typedef struct {
    uint32_t *lo, *hi;
    uint32_t n, cap;
    /* 洞质量前缀和(批EE 二十三轮):cum[i]=Σ_{j<i}(bocum[hi[j]]-
     * bocum[lo[j]]),hset_mass_before 二分用;merge 后由 ctx_build 重算
     * (n 变化);仅 all 槽使用,dis 恒 NULL */
    uint64_t *cum;
} dsg_hset;

static int hset_add(dsg_hset *h, uint32_t lo, uint32_t hi)
{
    if (lo >= hi) {
        return SWX_OK;
    }
    if (h->n == h->cap) {
        uint32_t nc = h->cap ? h->cap * 2 : 64;
        uint32_t *a = (uint32_t *) realloc(h->lo, nc * sizeof *a);
        if (a == NULL) {
            return SWX_E_LEN;
        }
        h->lo = a;
        uint32_t *b = (uint32_t *) realloc(h->hi, nc * sizeof *b);
        if (b == NULL) {
            return SWX_E_LEN;
        }
        h->hi = b;
        h->cap = nc;
    }
    h->lo[h->n] = lo;
    h->hi[h->n] = hi;
    h->n++;
    return SWX_OK;
}

/* 归并排序递归体(批DD 二十二轮 P2):区间的 lo/hi 配对搬移——插入
 * 排序对恶意前缀词典最坏 O(n²)(30k 词合法包+20 字符输入实测
 * 解码 13.4s,阻塞 sessionDispatcher);归并 O(n log n),lo 相等时
 * 取左半(稳定)——相等 lo 的重叠区间在下方合并段必然归一,次序
 * 不影响结果 */
static void hset_sort_rec(dsg_hset *h, uint32_t *tlo, uint32_t *thi,
                          uint32_t l, uint32_t r)
{
    uint32_t i, j, k, m;
    if (r - l < 2) {
        return;
    }
    m = l + (r - l) / 2;
    hset_sort_rec(h, tlo, thi, l, m);
    hset_sort_rec(h, tlo, thi, m, r);
    i = l;
    j = m;
    k = l;
    while (i < m && j < r) {
        if (h->lo[j] < h->lo[i]) {
            tlo[k] = h->lo[j];
            thi[k] = h->hi[j];
            j++;
        } else {
            tlo[k] = h->lo[i];
            thi[k] = h->hi[i];
            i++;
        }
        k++;
    }
    while (i < m) {
        tlo[k] = h->lo[i];
        thi[k] = h->hi[i];
        i++;
        k++;
    }
    while (j < r) {
        tlo[k] = h->lo[j];
        thi[k] = h->hi[j];
        j++;
        k++;
    }
    for (k = l; k < r; k++) {
        h->lo[k] = tlo[k];
        h->hi[k] = thi[k];
    }
}

/* 归并排序 + 合并重叠/相邻区间(批DD:插入排序→归并,配对搬移;批EE
 * 二十三轮 SWX-AUDIT-02:临时缓冲分配失败直接响亮返回资源错误,
 * 删除插入排序回退——不可信词典不退回 O(n²) 算法,审计原话) */
static int hset_merge(dsg_hset *h)
{
    uint32_t i, k;
    if (h->n > 1) {
        uint32_t *tlo = (uint32_t *) malloc(h->n * sizeof *tlo);
        uint32_t *thi = (uint32_t *) malloc(h->n * sizeof *thi);
        if (tlo == NULL || thi == NULL) {
            free(tlo);
            free(thi);
            return SWX_E_LEN;
        }
        hset_sort_rec(h, tlo, thi, 0, h->n);
        free(tlo);
        free(thi);
    }
    k = 0;
    for (i = 0; i < h->n; i++) {
        if (k > 0 && h->lo[i] <= h->hi[k - 1]) {
            if (h->hi[i] > h->hi[k - 1]) {
                h->hi[k - 1] = h->hi[i];
            }
        } else {
            h->lo[k] = h->lo[i];
            h->hi[k] = h->hi[i];
            k++;
        }
    }
    h->n = k;
    return SWX_OK;
}

static int hset_contains(const dsg_hset *h, uint32_t id)
{
    uint32_t lo = 0, hi = h->n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (h->hi[mid] <= id) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < h->n && h->lo[lo] <= id;
}

/* 完全落在 id 之前的洞的 unigram 总质量(批EE 二十三轮 SWX-AUDIT-01:
 * 原逐 token 从头线性扫——不可信词典可造数千互不相邻区间,每 token
 * 放大;改洞质量前缀和+二分最后一个 hi<=id 的洞,线性→对数) */
static uint64_t hset_mass_before(const dsg_hset *h, uint32_t id)
{
    uint32_t lo = 0, hi = h->n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (h->hi[mid] <= id) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    /* lo = 计入洞数,前缀和即质量(merge 后 ctx_build 必重算 cum,
     * 本函数只在 ctx_build 成功后调用) */
    return h->cum[lo];
}

static int hset_clone(dsg_hset *dst, const dsg_hset *src)
{
    if (dst->cap < src->n) {
        uint32_t nc = src->n;
        uint32_t *a = (uint32_t *) realloc(dst->lo, nc * sizeof *a);
        if (a == NULL) {
            return SWX_E_LEN;
        }
        dst->lo = a;
        uint32_t *b = (uint32_t *) realloc(dst->hi, nc * sizeof *b);
        if (b == NULL) {
            return SWX_E_LEN;
        }
        dst->hi = b;
        dst->cap = nc;
    }
    /* 零长拷贝守卫(三方审计三十一轮,UBSan 实证):src->n==0 时
     *  lo/hi 可为 NULL,memcpy(NULL,NULL,0) 仍是 UB——BOS 首词
     *  上下文的正常编码路径即可触发,构造极端输入非必要 */
    if (src->n > 0) {
        memcpy(dst->lo, src->lo, src->n * sizeof *src->lo);
        memcpy(dst->hi, src->hi, src->n * sizeof *src->hi);
    }
    dst->n = src->n;
    return SWX_OK;
}

/* ---- 上下文模型(逐上下文惰性构建) ---- */

/* LRU 备槽快照(批GG 二十五轮):live 上下文降级时指针所有权整体
 * 移入;命中时逐字段交换升回 live——零构建零分配 */
typedef struct {
    int valid;
    int32_t prev;
    uint32_t s1_n;
    uint16_t *s1_w;
    uint32_t *s1_b;
    uint64_t *s1_cum;
    uint64_t sb;
    uint32_t cap_s1;
    dsg_hset dis;
    dsg_hset all;
    uint64_t hole_mass;
    uint32_t last_word;
    uint64_t tot;
    uint64_t *seg_cum;
} dsg_ctx_snap;

typedef struct {
    const swx_pack *p;
    int32_t prev;
    /* stage1: 可用条目(存序, 已剔禁用) */
    uint32_t s1_n;
    uint16_t *s1_w;
    uint32_t *s1_b;
    uint64_t *s1_cum;      /* s1_n + 1 前缀和 */
    uint64_t sb;           /* SB' = Σ B_i */
    /* 禁用洞(仅贪心一致禁用): stage1 剔除判据 */
    dsg_hset dis;
    /* 合并洞(禁用 ∪ stage1 点洞): backoff 行走判据;cum 前缀和随
     * ctx_build 重算(批EE) */
    dsg_hset all;
    uint64_t hole_mass;    /* 合并洞 unigram 总质量 */
    /* 段基前缀和(批EE 二十三轮 SWX-AUDIT-01):seg_cum[k]=段 k 的基
     * (段 k ∈ [hi_{k-1}, lo_k),k=0..n,空段质量 0),ctx_decode
     * backoff 段间二分用——随每次 ctx_build 重建(缓存命中不重算) */
    uint64_t *seg_cum;
    uint32_t last_word;    /* 吸收余量的末符号(最高非洞词) */
    uint64_t tot;
    uint32_t cap_s1;
    /* 上下文缓存标志(批DD 二十二轮 P2):cached=1 且 prev 相同
     * 时 ctx_build 直接复用;dsg_work 由 memset 归零,跨 stream
     * 不残留 */
    int cached;
    /* 计算预算累计(批FF 二十四轮 SWX-AUDIT-NEW-02):每次 open/
     * undress 调用累计的构建工作量——批HH 二十六轮 NEW-01 口径升级
     * (词扫描 1+词字节、find_exact 查询 1、点洞插入 2,计量细节见
     * ctx_build 词循环);memset 归零=每次调用独立预算 */
    uint64_t ctx_units;
    /* LRU 备槽(批GG 二十五轮 NEW-02):live 字段之外的第二份完整
     * 上下文(指针所有权随槽移动,O(1) 换入换出)——双槽 LRU 令
     * x,z,x,z 交替完全命中(单槽被交替击穿是审计实测 22s 的根);
     * 更多前缀(k≥3)穿透双槽,由预算兜底(审计建议缓存+预算并设) */
    dsg_ctx_snap save;
    /* 点洞位图(批HH-2 二十六轮 NEW-01 配套):本 build 内已插入点洞
     * 的词 id 标记——mhole 类"公共真前缀"词典每扩展词重插同一批点洞
     * (审计实测 279,692 次插入/构建),位图消重后仅 28 次;归并排序
     * 本消重叠,语义等价,纯性能优化;懒分配,每次重建清零 */
    uint8_t *hole_bm;
    /* open 侧: 贪心切分出的词 id 序列 */
    uint32_t *ids;
    size_t n_ids, cap_ids;
} dsg_work;

static int work_reserve_s1(dsg_work *w, uint32_t need)
{
    if (w->cap_s1 < need) {
        uint32_t nc = w->cap_s1 ? w->cap_s1 * 2 : 64;
        while (nc < need) {
            nc *= 2;
        }
        uint16_t *a = (uint16_t *) realloc(w->s1_w, nc * sizeof *w->s1_w);
        if (a == NULL) {
            return SWX_E_LEN;
        }
        w->s1_w = a;
        uint32_t *b = (uint32_t *) realloc(w->s1_b, nc * sizeof *w->s1_b);
        if (b == NULL) {
            return SWX_E_LEN;
        }
        w->s1_b = b;
        uint64_t *c = (uint64_t *) realloc(w->s1_cum, (nc + 1) * sizeof *w->s1_cum);
        if (c == NULL) {
            return SWX_E_LEN;
        }
        w->s1_cum = c;
        w->cap_s1 = nc;
    }
    return SWX_OK;
}

static void work_free(dsg_work *w)
{
    free(w->s1_w);
    free(w->s1_b);
    free(w->s1_cum);
    free(w->dis.lo);
    free(w->dis.hi);
    free(w->dis.cum);
    free(w->all.lo);
    free(w->all.hi);
    free(w->all.cum);
    free(w->seg_cum);
    /* 备槽(批GG):LRU 槽内的数组同样归 free */
    free(w->save.s1_w);
    free(w->save.s1_b);
    free(w->save.s1_cum);
    free(w->save.dis.lo);
    free(w->save.dis.hi);
    free(w->save.dis.cum);
    free(w->save.all.lo);
    free(w->save.all.hi);
    free(w->save.all.cum);
    free(w->save.seg_cum);
    free(w->hole_bm);
    free(w->ids);
}

static int work_push_id(dsg_work *w, uint32_t id)
{
    if (w->n_ids == w->cap_ids) {
        size_t nc = w->cap_ids ? w->cap_ids * 2 : 256;
        uint32_t *a = (uint32_t *) realloc(w->ids, nc * sizeof *w->ids);
        if (a == NULL) {
            return SWX_E_LEN;
        }
        w->ids = a;
        w->cap_ids = nc;
    }
    w->ids[w->n_ids++] = id;
    return SWX_OK;
}

/* 构建上下文 prev(词 id; 负值 = BOS, 走组 0 句首哨兵行)。
 *
 * 贪心一致禁用(§16.2): 无空格输出被接收端按最长匹配唯一切分。若
 * prev 之后输出词 w, 且词表里存在 u = prev·s(以 prev 为真前缀的延伸
 * 词) 且 s 与 w 可比较(s ⊑ w 或 w ⊑ s), 则 prev·w 前缀上能匹配出更长
 * 的 u, 切分歧义出现。因此对每个延伸词 u 的余段 s, 禁用所有与 s 可
 * 比较的词: 以 s 为前缀的词是字典序连续区间 [lb(s), ub(s)), s 的真前
 * 缀且为词者是点洞。发送端禁用后, 接收端贪心切分恒等于原词序列。 */
/* live 降级到 save 槽(批GG 二十五轮):旧 save(LRU victim)释放,
 * live 的指针所有权整体移入 save,live 清零供重建——双 miss 时调用;
 * live 无效(首建/失败后)只清 save */
static void ctx_demote_live(dsg_work *w)
{
    free(w->save.s1_w);
    free(w->save.s1_b);
    free(w->save.s1_cum);
    free(w->save.dis.lo);
    free(w->save.dis.hi);
    free(w->save.dis.cum);
    free(w->save.all.lo);
    free(w->save.all.hi);
    free(w->save.all.cum);
    free(w->save.seg_cum);
    w->save.s1_w = NULL;
    w->save.s1_b = NULL;
    w->save.s1_cum = NULL;
    memset(&w->save.dis, 0, sizeof w->save.dis);
    memset(&w->save.all, 0, sizeof w->save.all);
    w->save.seg_cum = NULL;
    w->save.s1_n = 0;
    w->save.sb = 0;
    w->save.cap_s1 = 0;
    w->save.hole_mass = 0;
    w->save.tot = 0;
    w->save.valid = 0;
    if (w->cached) {
        w->save.valid = 1;
        w->save.prev = w->prev;
        w->save.s1_n = w->s1_n;
        w->save.s1_w = w->s1_w;
        w->save.s1_b = w->s1_b;
        w->save.s1_cum = w->s1_cum;
        w->save.sb = w->sb;
        w->save.cap_s1 = w->cap_s1;
        w->save.dis = w->dis;
        w->save.all = w->all;
        w->save.hole_mass = w->hole_mass;
        w->save.last_word = w->last_word;
        w->save.tot = w->tot;
        w->save.seg_cum = w->seg_cum;
        /* live 清零(指针已让渡,防后续 realloc 触碰已移入的数组) */
        w->s1_w = NULL;
        w->s1_b = NULL;
        w->s1_cum = NULL;
        memset(&w->dis, 0, sizeof w->dis);
        memset(&w->all, 0, sizeof w->all);
        w->seg_cum = NULL;
        w->s1_n = 0;
        w->sb = 0;
        w->cap_s1 = 0;
    }
}

/* save 命中升槽(批GG):请求的上下文与 live 逐字段指针交换——
 * 零构建零分配,两前缀交替在双槽内恒命中 */
static void ctx_swap_slots(dsg_work *w)
{
    dsg_ctx_snap t = w->save;
    w->save.valid = 1;
    w->save.prev = w->prev;
    w->save.s1_n = w->s1_n;
    w->save.s1_w = w->s1_w;
    w->save.s1_b = w->s1_b;
    w->save.s1_cum = w->s1_cum;
    w->save.sb = w->sb;
    w->save.cap_s1 = w->cap_s1;
    w->save.dis = w->dis;
    w->save.all = w->all;
    w->save.hole_mass = w->hole_mass;
    w->save.last_word = w->last_word;
    w->save.tot = w->tot;
    w->save.seg_cum = w->seg_cum;
    w->s1_n = t.s1_n;
    w->s1_w = t.s1_w;
    w->s1_b = t.s1_b;
    w->s1_cum = t.s1_cum;
    w->sb = t.sb;
    w->cap_s1 = t.cap_s1;
    w->dis = t.dis;
    w->all = t.all;
    w->hole_mass = t.hole_mass;
    w->last_word = t.last_word;
    w->tot = t.tot;
    w->seg_cum = t.seg_cum;
    w->cached = 1;
    w->prev = t.prev;
}

static int ctx_build(dsg_work *w, int32_t prev)
{
    const swx_pack *p = w->p;
    uint32_t i;
    int ret;

    /* 上下文缓存(批DD 二十二轮 P2):dress/undress 两循环对每个
     * 输入词都构建 prev 的上下文——同 prev 重复构建是 CPU DoS
     * 的主放大器(20 字符 10 词交替,每次重排 30k 区间);prev
     * 相同直接复用,失败路径不置位(下次重建) */
    if (w->cached && w->prev == prev) {
        return SWX_OK;
    }
    /* save 槽命中(批GG):升槽零构建——单槽被 x,z 交替击穿是审计
     * 实测 22s 的根,双槽令两前缀交替恒命中 */
    if (w->save.valid && w->save.prev == prev) {
        ctx_swap_slots(w);
        return SWX_OK;
    }
    /* 双 miss:live 降级到 save(旧 save 释放),live 清零重建 */
    ctx_demote_live(w);
    w->cached = 0;
    w->prev = prev;
    w->s1_n = 0;
    w->sb = 0;
    w->dis.n = 0;
    w->all.n = 0;
    w->hole_mass = 0;
    p = w->p;

    /* 1) 贪心一致禁用洞(仅存在真前词时; BOS 无前词无禁用, 直接走句首行) */
    if (prev >= 0) {
        size_t pw_n;
        const uint8_t *pw = word_b(p, (uint32_t) prev, &pw_n);
        uint32_t lo = lb_word(p, pw, pw_n);
        uint32_t hi = ub_prefix(p, lo, pw, pw_n);
        /* 预算预扣(批GG 二十五轮 NEW-02):本次扫描量先判后扫——
         * 超出即拒,不执行最后一次越限构建(审计点名的时序:旧序
         * 允许最后一次使累计越限,下一次调用才拒绝);本预扣拦"词数
         * 风暴"(evil3 类),批HH 词循环内的字节/查询/点洞计量拦
         * "长词风暴"(mhole 类 32B 词,审计实测单次调用 12s) */
        if (w->ctx_units + (uint64_t) (hi - lo) > SWX_DSG_CTX_BUDGET) {
            return SWX_E_LEN;
        }
        w->ctx_units += (uint64_t) (hi - lo);
        /* 点洞位图(批HH-2):懒分配+每 build 清零——归并排序本消重叠,
         * 预消重语义等价,纯性能优化(mhole 279k 重复点洞→28) */
        if (w->hole_bm == NULL) {
            w->hole_bm = (uint8_t *) calloc((p->V + 7) / 8, 1);
            if (w->hole_bm == NULL) {
                return SWX_E_LEN;
            }
        } else {
            memset(w->hole_bm, 0, (p->V + 7) / 8);
        }
        /* 连续重复跳过(批DD):不同延伸词的相同余段 s 产生重复
         * 区间/点洞,提前跳过减排序负担(合并段本消重叠,此处
         * 只省搬移量) */
        uint32_t last_slo = 0xFFFFFFFFu, last_shi = 0;
        for (i = lo; i < hi; i++) {
            size_t uw_n, s_n, j;
            const uint8_t *uw, *s;
            uint32_t slo, shi;
            if (i == (uint32_t) prev) {
                continue;   /* 真前缀: 自身不算延伸 */
            }
            uw = word_b(p, i, &uw_n);
            s = uw + pw_n;
            s_n = uw_n - pw_n;
            /* 工作量计量(批HH-1 二十六轮 NEW-01):词扫描+码点遍历
             * 字节——审计判言"预算必须覆盖真正发生的计算",旧口径只
             * 计词数,32B 长词的内部遍历全在预算外 */
            w->ctx_units += 1 + (uint64_t) uw_n;
            slo = lb_word(p, s, s_n);
            shi = ub_prefix(p, slo, s, s_n);
            if (slo != last_slo || shi != last_shi) {
                if ((ret = hset_add(&w->dis, slo, shi)) != SWX_OK) {
                    return ret;
                }
                last_slo = slo;
                last_shi = shi;
            }
            /* s 的真前缀(码点边界)且是词 → 点洞 */
            j = 0;
            while (j < s_n) {
                j++;                            /* 码点首字节 */
                while (j < s_n && (s[j] & 0xC0) == 0x80) {
                    j++;                        /* 连续字节 */
                }
                if (j < s_n) {                  /* 真前缀边界 */
                    uint32_t q;
                    /* find_exact 计量(批HH-1):查询本身即二分成本,
                     * 无论命中与否 */
                    w->ctx_units++;
                    if (find_exact(p, s, j, &q)) {
                        /* 位图消重(批HH-2):同 build 重复点洞跳过 */
                        uint8_t bm = (uint8_t) (1u << (q & 7));
                        if (!(w->hole_bm[q >> 3] & bm)) {
                            w->hole_bm[q >> 3] |= bm;
                            w->ctx_units += 2;   /* 点洞+排序摊销 */
                            if ((ret = hset_add(&w->dis, q, q + 1)) != SWX_OK) {
                                return ret;
                            }
                        }
                    }
                }
            }
            /* 扫描内拦截(批HH-1):逐词检查——审计实测 12s 正是每次
             * build 各自不超、累计超的形态,逐词拦保证单次调用亚秒 */
            if (w->ctx_units > SWX_DSG_CTX_BUDGET) {
                return SWX_E_LEN;
            }
        }
    }
    if ((ret = hset_merge(&w->dis)) != SWX_OK) {
        return ret;
    }

    /* 2) stage1: prev<0 → 组 0(BOS 句首哨兵行, 逐上下文烘焙分布);
     * 否则 prev 的 top-K 后继表(存序), 剔禁用条目(BOS 的禁用集为空)。
     * 组头 SB u32 + 条目 (succ u16, share u16); 绝对权重 w = (share×SB)>>16 */
    {
        uint32_t slot = prev < 0 ? 0u : p->ctx_of[prev];
        if (slot != 0xFFFFFFFFu) {
            const uint8_t *g = p->cgrp + p->coff[slot];
            uint32_t n = rd8(g + 4);
            uint32_t SB = rd32(g + 5);
            if ((ret = work_reserve_s1(w, n)) != SWX_OK) {
                return ret;
            }
            for (i = 0; i < n; i++) {
                uint32_t succ = rd16(g + 9 + 4u * i);
                uint32_t share = rd16(g + 9 + 4u * i + 2);
                uint32_t bw = (uint32_t) (((uint64_t) share * SB) >> 16);
                if (hset_contains(&w->dis, succ)) {
                    continue;
                }
                w->s1_w[w->s1_n] = (uint16_t) succ;
                w->s1_b[w->s1_n] = bw;
                w->s1_n++;
                w->sb += bw;
            }
            w->s1_cum[0] = 0;
            for (i = 0; i < w->s1_n; i++) {
                w->s1_cum[i + 1] = w->s1_cum[i] + w->s1_b[i];
            }
        }
    }

    /* 3) 合并洞 = 禁用洞 ∪ stage1 点洞(stage1 词从 backoff 中剔除) */
    if ((ret = hset_clone(&w->all, &w->dis)) != SWX_OK) {
        return ret;
    }
    for (i = 0; i < w->s1_n; i++) {
        if ((ret = hset_add(&w->all, w->s1_w[i], w->s1_w[i] + 1)) != SWX_OK) {
            return ret;
        }
    }
    if ((ret = hset_merge(&w->all)) != SWX_OK) {
        return ret;
    }

    /* 4) 洞质量前缀和 + 段基前缀和(批EE 二十三轮 SWX-AUDIT-01:
     * hset_mass_before/ctx_decode 段间行走的二分依据;段 k ∈
     * [hi_{k-1}, lo_k),k=0..all.n,空段质量 0,seg_cum[k]=段 k 基。
     * realloc 逐指针更新(批FF 二十四轮 SWX-AUDIT-NEW-01):第一个
     * 成功立即赋回——第二个失败返回时 work_free 释放的是新地址
     * (双 realloc 一起做+最后统一赋值会在"第一次成功移动+第二次
     * 失败"时留下已释放的旧指针,错误清理 double free,审计分配
     * 器注入实测复现 abort) */
    {
        size_t nc = (size_t) w->all.n + 2;
        uint64_t *tmp = (uint64_t *) realloc(w->all.cum, nc * sizeof *tmp);
        if (tmp == NULL) {
            return SWX_E_LEN;
        }
        w->all.cum = tmp;
        tmp = (uint64_t *) realloc(w->seg_cum, nc * sizeof *tmp);
        if (tmp == NULL) {
            return SWX_E_LEN;
        }
        w->seg_cum = tmp;
        uint64_t *hc = w->all.cum;
        uint64_t *sc = w->seg_cum;
        hc[0] = 0;
        for (i = 0; i < w->all.n; i++) {
            hc[i + 1] = hc[i] + (p->bocum[w->all.hi[i]] - p->bocum[w->all.lo[i]]);
        }
        sc[0] = 0;
        for (i = 0; i <= w->all.n; i++) {
            uint32_t slo = (i == 0) ? 0u : w->all.hi[i - 1];
            uint32_t shi = (i < w->all.n) ? w->all.lo[i] : p->V;
            sc[i + 1] = sc[i] + ((shi > slo)
                                     ? (p->bocum[shi] - p->bocum[slo])
                                     : 0u);
        }
    }

    /* 5) 洞质量 / 末符号 / 总频 */
    w->hole_mass = w->all.cum[w->all.n];
    w->last_word = p->V - 1;
    while (w->last_word > 0 && hset_contains(&w->all, w->last_word)) {
        w->last_word--;
    }
    w->tot = w->sb + p->SU - w->hole_mass;
    if (w->tot == 0 || w->tot >= SWX_RC_TOP) {
        return SWX_E_FORMAT;   /* 病态上下文: 无可编码符号 */
    }
    w->cached = 1;   /* 缓存置位(批DD):下次同 prev 直接复用 */
    return SWX_OK;
}

/* ---- 模型逆函数: 频率位 f → 词 + (cum, freq, is_last) ---- */

static int ctx_decode(dsg_work *w, uint64_t f, uint32_t *word,
                      uint64_t *cum, uint32_t *freq, int *is_last)
{
    const swx_pack *p = w->p;

    if (f < w->sb) {
        /* stage1 扫描(存序) */
        uint64_t c = 0;
        for (uint32_t i = 0; i < w->s1_n; i++) {
            if (f < c + w->s1_b[i]) {
                *word = w->s1_w[i];
                *cum = c;
                *freq = w->s1_b[i];
                *is_last = 0;
                return SWX_OK;
            }
            c += w->s1_b[i];
        }
    } else if (f < w->tot) {
        /* backoff: 段间二分定位(批EE 二十三轮 SWX-AUDIT-01:原逐段
         * 线性累加 seg_base——不可信词典数千互不相邻区间时每 token
         * 放大;seg_cum 前缀和+二分,空段质量 0 时"最大 k 使
         * seg_cum[k]<=f2"自动跳过空段,与线性行走语义等价) */
        uint64_t f2 = f - w->sb;
        uint32_t ka = 0, kb = w->all.n + 1;
        while (ka < kb) {
            uint32_t mid = ka + (kb - ka + 1) / 2;
            if (w->seg_cum[mid] <= f2) {
                ka = mid;
            } else {
                kb = mid - 1;
            }
        }
        {
            /* 段 ka ∈ [hi_{ka-1}, lo_ka):基 = seg_cum[ka] */
            uint32_t lo = (ka == 0) ? 0u : w->all.hi[ka - 1];
            uint32_t hi = (ka < w->all.n) ? w->all.lo[ka] : p->V;
            if (hi > lo) {
                /* 段内二分: 最大 wd 使 bocum[wd] - bocum[lo] <= f2 - seg_base */
                uint64_t t = f2 - w->seg_cum[ka];
                uint32_t a = lo, b = hi - 1;
                while (a < b) {
                    uint32_t mid = a + (b - a + 1) / 2;
                    if (p->bocum[mid] - p->bocum[lo] <= t) {
                        a = mid;
                    } else {
                        b = mid - 1;
                    }
                }
                *word = a;
                *cum = w->sb + p->bocum[a] - hset_mass_before(&w->all, a);
                *is_last = (a == w->last_word);
                *freq = *is_last ? (uint32_t) (w->tot - *cum)
                                 : bo_w(p, a);
                return SWX_OK;
            }
        }
    }

    /* 兜底(频率位 >= tot): 全域边界分割下正常流不会走到这里
     * (f 恒 < tot), 保留为病态输入的安全网, 路由到末符号 */
    {
        uint32_t lw = w->last_word;
        *word = lw;
        *cum = w->sb + p->bocum[lw] - hset_mass_before(&w->all, lw);
        *freq = (uint32_t) (w->tot - *cum);
        *is_last = 1;
    }
    return SWX_OK;
}

/* ---- 模型正函数: 词 → (cum, freq, is_last) ---- */

static int ctx_encode(dsg_work *w, uint32_t word, uint64_t *cum,
                      uint32_t *freq, int *is_last)
{
    const swx_pack *p = w->p;

    if (word >= p->V) {
        return SWX_E_FORMAT;
    }
    for (uint32_t i = 0; i < w->s1_n; i++) {
        if (w->s1_w[i] == word) {
            *cum = w->s1_cum[i];
            *freq = w->s1_b[i];
            *is_last = 0;
            return SWX_OK;
        }
    }
    if (hset_contains(&w->all, word)) {
        return SWX_E_FORMAT;   /* 禁用词: 贪心一致性不允许在此出现 */
    }
    *cum = w->sb + p->bocum[word] - hset_mass_before(&w->all, word);
    *is_last = (word == w->last_word);
    *freq = *is_last ? (uint32_t) (w->tot - *cum) : bo_w(p, word);
    if (*freq == 0) {
        return SWX_E_FORMAT;   /* 零频符号: rc 区间宽 0, 拒绝而非死循环 */
    }
    return SWX_OK;
}

/* ---- seal: 固定流(流头+载荷) → 伪装文本(解码即采样) ---- */

/* ---- 空格显示层(批C',1.1.1 定案) ----
 * 空格不属于词语(不进词表、不计词数),仅是 seal 产出时的显示间隔;
 * flags bit0 语种开关(zh=0 连写零变化,en/ru=1 词间空格)。
 * token 类别(按词表 token 首码点): 0=字母词(含连字符词) 1=闭合标点
 * (贴前词,后空格: .,!?;:) ] ») 2=开启标点(前空格,贴后词: ( [ «)
 * 3=破折号(前后空格: — –)。空格判定查表:
 *   prev\cur | 词 闭合 开启 破折
 *   词       | ␣  贴   ␣   ␣
 *   闭合     | ␣  贴   ␣   ␣
 *   开启     | 贴  ␣   ␣   ␣
 *   破折     | ␣  ␣   ␣   ␣
 * 例: "watch out! you" / "said («privet» da" / "kak — eto"。
 * 引号 " ' 不进 en/ru 词表(开闭方向同字符两难,构表剥离即丢弃,
 * 见 pack_build.py DROP 集合),产出永不出现。 */

static int spc_cls(const uint8_t *b, size_t n)
{
    uint32_t cp;

    if (n == 0) {
        return 0;
    }
    if (b[0] < 0x80) {
        cp = b[0];
    } else if (n >= 2 && (b[0] & 0xE0) == 0xC0) {
        cp = ((uint32_t) (b[0] & 0x1F) << 6) | (b[1] & 0x3F);
    } else if (n >= 3 && (b[0] & 0xF0) == 0xE0) {
        cp = ((uint32_t) (b[0] & 0x0F) << 12) |
             ((uint32_t) (b[1] & 0x3F) << 6) | (b[2] & 0x3F);
    } else {
        return 0;   /* 4 字节或非法: 词类兜底 */
    }
    switch (cp) {
    case '.': case ',': case '!': case '?': case ';': case ':':
    case ')': case ']':
    case 0x00BB:   /* » */
        return 1;
    case '(': case '[':
    case 0x00AB:   /* « */
        return 2;
    case 0x2014: case 0x2013:   /* — – */
        return 3;
    default:
        return 0;   /* 字母词/连字符词(首字符是字母) */
    }
}

/* 空格判定真值表 spc_need[prev][cur](见上注记) */
static const unsigned char spc_need[4][4] = {
    /* prev\cur:  词  闭合 开启 破折 */
    /* 词   */ {  1,   0,   1,   1  },
    /* 闭合 */ {  1,   0,   1,   1  },
    /* 开启 */ {  0,   1,   1,   1  },
    /* 破折 */ {  1,   1,   1,   1  },
};

static int dsg_seal_stream(const swx_pack *p, const uint8_t *fixed,
                           size_t fixed_len, uint32_t declared_words,
                           const uint8_t seed[16], char *text_out,
                           size_t text_cap, size_t *text_len,
                           size_t *served_out)
{
    dsg_feed feed;
    rc_dec dec;
    dsg_work w;
    int32_t prev = -1;
    size_t out = 0, n_words = 0;
    int prev_cls = 0;                 /* 批C': 前一 token 空格类别(首 token 语义 0) */
    const int spc_on = (p->flags8 & 0x01) != 0;
    int ret;

    feed_init(&feed, fixed, fixed_len, seed);
    rc_dec_init(&dec, &feed);
    memset(&w, 0, sizeof w);
    w.p = p;

    for (;;) {
        uint64_t f, cum;
        uint32_t word, freq;
        int is_last;
        size_t wb;
        const uint8_t *b;

        if ((ret = ctx_build(&w, prev)) != SWX_OK) {
            goto done;
        }
        f = rc_dec_freq(&dec, (uint32_t) w.tot);
        if ((ret = ctx_decode(&w, f, &word, &cum, &freq, &is_last)) != SWX_OK) {
            goto done;
        }
        rc_dec_update(&dec, cum, freq, (uint32_t) w.tot, is_last);

        b = word_b(p, word, &wb);
        if (spc_on && out > 0) {
            /* 批C' 空格显示层: 按类别真值表判定词间空格(空格不计词数) */
            int cur = spc_cls(b, wb);
            if (spc_need[prev_cls][cur]) {
                if (out + 1 + wb > text_cap) {
                    ret = SWX_E_LEN;
                    goto done;
                }
                text_out[out++] = ' ';
            }
            prev_cls = cur;
        }
        if (out + wb > text_cap) {
            ret = SWX_E_LEN;
            goto done;
        }
        memcpy(text_out + out, b, wb);
        out += wb;
        n_words++;
        prev = (int32_t) word;

        /* 终止(批B',流头 words 声明): 产满声明词数即精确停止——词数是
         * 发送方意图值,事前可控;字数入流头有"编码前未知"的结构死结
         * (字数=产出属性,写入编码输入即改产出,迭代不收敛),词数无此
         * 结。流完整性(帧编完)由 wrapper 层自检重试兜底:终止后
         * served < fixed_len + PIN_SLACK = words 低估,words++ 重跑。
         * 字数充盈语义由 caller 预算间接保证(words × 平均词长 ≥ T)。 */
        if (n_words >= declared_words) {
            break;
        }
    }
    if (out >= text_cap) {
        ret = SWX_E_LEN;   /* 需为 NUL 留一字节 */
        goto done;
    }
    text_out[out] = '\0';
    *text_len = out;
    if (served_out != NULL) {
        *served_out = feed.served;
    }
    ret = SWX_OK;

done:
    work_free(&w);
    return ret;
}

/* ---- open: 伪装文本 → 重编码流(贪心切分 + 编码) ---- */

static int dsg_tokenize(const swx_pack *p, const uint8_t *text,
                        size_t text_len, dsg_work *w)
{
    size_t pos = 0;
    int ret;
    const int spc_on = (p->flags8 & 0x01) != 0;

    w->n_ids = 0;
    while (pos < text_len) {
        size_t maxb;
        uint32_t id = 0;
        int found = 0;
        if (spc_on) {
            /* 批C' 空格显示层: 显示空格跳过(不计词数,词数校验天然兼容) */
            while (pos < text_len && text[pos] == ' ') {
                pos++;
            }
            if (pos >= text_len) {
                break;
            }
        }
        maxb = p->wbytes_max;
        if (maxb > text_len - pos) {
            maxb = text_len - pos;
        }
        for (size_t l = maxb; l >= 1; l--) {
            if (find_exact(p, text + pos, l, &id)) {
                found = 1;
                break;
            }
        }
        if (!found) {
            return SWX_E_FORMAT;   /* 陌生字符: 全串校验如实失败 */
        }
        if ((ret = work_push_id(w, id)) != SWX_OK) {
            return ret;
        }
        pos += rd8(p->wl + id);
    }
    return SWX_OK;
}

static int dsg_open_stream(const swx_pack *p, const uint8_t *text,
                           size_t text_len, uint8_t **stream_out,
                           size_t *stream_len, size_t *n_words_out)
{
    dsg_work w;
    rc_enc enc;
    int32_t prev = -1;
    int ret;

    memset(&w, 0, sizeof w);
    w.p = p;
    ret = dsg_tokenize(p, text, text_len, &w);
    if (ret == SWX_OK) {
        rc_enc_init(&enc);
        for (size_t i = 0; i < w.n_ids && ret == SWX_OK; i++) {
            uint64_t cum;
            uint32_t freq;
            int is_last;
            if ((ret = ctx_build(&w, prev)) != SWX_OK) {
                break;
            }
            if ((ret = ctx_encode(&w, w.ids[i], &cum, &freq, &is_last)) != SWX_OK) {
                break;
            }
            if ((ret = rc_enc_sym(&enc, cum, freq, (uint32_t) w.tot, is_last)) != SWX_OK) {
                break;
            }
            prev = (int32_t) w.ids[i];
        }
        if (ret == SWX_OK) {
            ret = rc_enc_flush(&enc);
        }
        if (ret == SWX_OK) {
            *stream_out = enc.out.b;   /* 调用方接管(可能为 NULL 当零符号) */
            *stream_len = enc.out.len;
        } else {
            free(enc.out.b);
        }
    }
    if (n_words_out != NULL) {
        *n_words_out = w.n_ids;   /* 批B': 词数交 caller 与流头声明比对 */
    }
    work_free(&w);
    return ret;
}

/* ---- 公开 API ---- */

int swx_disguise_seal(const swx_pack *p, const uint8_t *frame, size_t frame_len,
                      uint32_t declared_words, const uint8_t seed[16],
                      char *text_out, size_t text_cap, size_t *text_len)
{
    uint8_t *fixed;
    size_t fixed_len, served = 0;
    uint32_t words;
    int ret;

    if (p == NULL || frame == NULL || text_out == NULL || text_len == NULL ||
        frame_len > 0xFFFF || declared_words == 0) {
        return SWX_E_ARG;
    }
    fixed = (uint8_t *) malloc(SWX_DSG_SALT + SWX_DSG_HDR_DATA + frame_len);
    if (fixed == NULL) {
        return SWX_E_LEN;
    }
    fixed_len = SWX_DSG_SALT + SWX_DSG_HDR_DATA + frame_len;
    words = declared_words;
    /* 自检重试(批B'):流头 words 低估(产满词数而帧未编完 = 该片永久
     * E_FORMAT)时 words++ 重跑,单调收敛,16 次上限防病态 */
    for (int attempt = 0; ; attempt++) {
        fill_salt(fixed, seed);
        fixed[SWX_DSG_SALT + 0] = 0x00;       /* rc 编码器前导零约定 */
        fixed[SWX_DSG_SALT + 1] = swx_pack_id(p);
        fixed[SWX_DSG_SALT + 2] = (uint8_t) (frame_len & 0xFF);
        fixed[SWX_DSG_SALT + 3] = (uint8_t) (frame_len >> 8);
        fixed[SWX_DSG_SALT + 4] = (uint8_t) (words & 0xFF);   /* 批B': words 声明 */
        fixed[SWX_DSG_SALT + 5] = (uint8_t) (words >> 8);
        if (frame_len > 0) {
            memcpy(fixed + SWX_DSG_SALT + SWX_DSG_HDR_DATA, frame, frame_len);
        }
        ret = dsg_seal_stream(p, fixed, fixed_len, words, seed,
                              text_out, text_cap, text_len, &served);
        if (ret != SWX_OK) {
            break;
        }
        if (served >= fixed_len + SWX_DSG_PIN_SLACK) {
            break;
        }
        if (attempt >= 16 || words >= 0xFFFF) {
            ret = SWX_E_LEN;
            break;
        }
        words++;
    }
    free(fixed);
    return ret;
}

int swx_disguise_open(const swx_pack *p, const char *text, size_t text_len,
                      uint8_t *frame_out, size_t frame_cap, size_t *frame_len)
{
    uint8_t *stream = NULL;
    size_t stream_len = 0, flen, n_words = 0;
    uint32_t declared;
    int ret;

    if (p == NULL || text == NULL || frame_out == NULL || frame_len == NULL ||
        text_len == 0) {
        return SWX_E_ARG;
    }
    /* 入口长度上限(三方审计四十八轮 P4,常量契约见头文件):
     * 超长文本在流解码分配之前即拒,防未来新调用路径把异常大
     * 输入拖进解码管线(现行 UI 粘贴上限 100k,合法产物远在
     * 1MiB 之下);恰在上限的输入照常进解码,由格式校验处置 */
    if (text_len > SWX_DSG_TEXT_MAX) {
        return SWX_E_LEN;
    }
    if ((ret = dsg_open_stream(p, (const uint8_t *) text, text_len,
                               &stream, &stream_len, &n_words)) != SWX_OK) {
        return ret;
    }
    if (stream_len < SWX_DSG_SALT + SWX_DSG_HDR_DATA ||
        stream[SWX_DSG_SALT + 0] != 0x00 ||
        stream[SWX_DSG_SALT + 1] != swx_pack_id(p)) {
        free(stream);
        return SWX_E_FORMAT;   /* 前导零与包标识: 不同语言包的文本如实拒绝 */
    }
    flen = rd16(stream + SWX_DSG_SALT + 2);
    /* 流长对齐(三方审计 2026-11:旧版只查输出缓冲容量,被截断的输入文本
     * 可令重编码流短于 flen 声称值, memcpy 越界读堆;open_pair 本有此
     * 检查而数据片路径遗漏)。流比帧短 = 截断流,如实格式错误 */
    if (stream_len < SWX_DSG_SALT + SWX_DSG_HDR_DATA + flen) {
        free(stream);
        return SWX_E_FORMAT;
    }
    /* 词数精确校验(批B'):tokenize 词数必须与流头声明 words u16 精确
     * 相等——多一词(追加)/少一词(截断)一律 E_FORMAT,根治外衣形态
     * 非规范化;0 声明非法(seal 侧 declared_words==0 即 E_ARG,
     * 不可能产出) */
    declared = rd16(stream + SWX_DSG_SALT + 4);
    if (declared == 0 || n_words != declared) {
        free(stream);
        return SWX_E_FORMAT;
    }
    if (frame_cap < flen) {
        free(stream);
        return SWX_E_LEN;
    }
    if (flen > 0) {
        memcpy(frame_out, stream + SWX_DSG_SALT + SWX_DSG_HDR_DATA, flen);
    }
    free(stream);
    *frame_len = flen;
    return SWX_OK;
}

/* 配对码充盈: 实际附加字数 = 均匀 [8, extra_chars] */
static uint32_t pair_extra(uint32_t extra_chars, const uint8_t seed[16])
{
    uint64_t span;
    if (extra_chars <= 8) {
        return extra_chars;
    }
    span = extra_chars - 8 + 1;
    if (seed != NULL) {
        uint64_t st;
        xs_seed(&st, seed);
        for (int i = 0; i < 16; i++) {
            xs_next(&st);       /* 与填充流不同的暖机次数 */
        }
        return 8 + (uint32_t) (xs_next(&st) % span);
    }
    {
        uint8_t rb[8];
        uint64_t v = 0;
        randombytes_buf(rb, sizeof rb);
        memcpy(&v, rb, sizeof rb);
        return 8 + (uint32_t) (v % span);
    }
}

int swx_disguise_seal_pair(const swx_pack *p, const uint8_t *payload,
                           size_t payload_len, uint32_t extra_chars,
                           const uint8_t seed[16], char *text_out,
                           size_t text_cap, size_t *text_len)
{
    uint8_t *fixed;
    size_t fixed_len, served = 0;
    uint32_t words;
    uint16_t h_mb, hw_mb;
    int ret;

    if (p == NULL || payload == NULL || text_out == NULL || text_len == NULL ||
        payload_len == 0 || payload_len > 0xFFFF) {
        return SWX_E_ARG;
    }
    if (swx_pack_density(p, &h_mb, &hw_mb) != SWX_OK || hw_mb == 0) {
        return SWX_E_ARG;
    }
    fixed = (uint8_t *) malloc(SWX_DSG_SALT + SWX_DSG_HDR_PAIR + payload_len);
    if (fixed == NULL) {
        return SWX_E_LEN;
    }
    fixed_len = SWX_DSG_SALT + SWX_DSG_HDR_PAIR + payload_len;
    /* 词数预算(批B';2026-12 真机回归修正):流需求走熵式
     * fixed_len×8×1000/HW_mb(每词自熵 HW/1000 位,与数据片路径
     * wax_jni need_stream 同式);充盈 extra 显示字按 H/HW 折词追加
     * (充盈语义不变);+16 词重试余量,低估由自检重试兜底(单调收敛,
     * 16 次上限)。旧式 (payload_len×8/5+12+extra)×H/HW 的"5 位/字"
     * 名义字数预算是 zh 时代标定(H_mb≈5880 下自洽),en/ru 显示口径
     * H(空格摊薄,1220/1257)下词数低估约一半——产满词数而流未编完,
     * 16 次重试(+16 词)补不回 30+ 词缺口,耗尽 → E_LEN:en/ru 出站
     * 配对码(邀请+回复)全灭,任何 en/ru 侧的配对动作必败(host 三包
     * 复现坐实,真机反馈 2026-12-01)。 */
    {
        uint32_t extra = pair_extra(extra_chars, seed);
        words = (uint32_t) ((uint64_t) fixed_len * 8 * 1000 / hw_mb)
              + (uint32_t) ((uint64_t) extra * h_mb / hw_mb) + 16;
        if (words > 0xFFFF) {
            words = 0xFFFF;
        }
    }

    for (int attempt = 0; ; attempt++) {
        fill_salt(fixed, seed);
        fixed[SWX_DSG_SALT + 0] = 0x00;
        fixed[SWX_DSG_SALT + 1] = swx_pack_id(p);
        fixed[SWX_DSG_SALT + 2] = (uint8_t) (words & 0xFF);   /* 批B': words 声明 */
        fixed[SWX_DSG_SALT + 3] = (uint8_t) (words >> 8);
        memcpy(fixed + SWX_DSG_SALT + SWX_DSG_HDR_PAIR, payload, payload_len);
        ret = dsg_seal_stream(p, fixed, fixed_len, words, seed,
                              text_out, text_cap, text_len, &served);
        if (ret != SWX_OK) {
            break;
        }
        if (served >= fixed_len + SWX_DSG_PIN_SLACK) {
            break;
        }
        if (attempt >= 16 || words >= 0xFFFF) {
            ret = SWX_E_LEN;
            break;
        }
        words++;
    }
    free(fixed);
    return ret;
}

int swx_disguise_open_pair(const swx_pack *p, const char *text, size_t text_len,
                           uint8_t *payload_out, size_t expect_len)
{
    uint8_t *stream = NULL;
    size_t stream_len = 0, n_words = 0;
    uint32_t declared;
    int ret;

    if (p == NULL || text == NULL || payload_out == NULL || text_len == 0 ||
        expect_len == 0 || expect_len > 0xFFFF) {
        return SWX_E_ARG;
    }
    /* native 层独立输入上限(批G-2,审计 P3#8):与头文件契约对齐,
     * 不依赖调用方(Kotlin undressPair 的 1024 守卫)先行截断;
     * 实测合法配对码上界 ~1000 码点,4096 留 4 倍余量 */
    if (text_len > SWX_DSG_PAIR_TEXT_MAX) {
        return SWX_E_LEN;
    }
    if ((ret = dsg_open_stream(p, (const uint8_t *) text, text_len,
                               &stream, &stream_len, &n_words)) != SWX_OK) {
        return ret;
    }
    if (stream_len < SWX_DSG_SALT + SWX_DSG_HDR_PAIR + expect_len ||
        stream[SWX_DSG_SALT + 0] != 0x00 ||
        stream[SWX_DSG_SALT + 1] != swx_pack_id(p)) {
        free(stream);
        return SWX_E_FORMAT;
    }
    /* 词数精确校验(批B',与数据片族统一): 追加词/截断词一律拒,
     * 根治外衣形态非规范化;0 声明非法(seal 侧不可产出) */
    declared = rd16(stream + SWX_DSG_SALT + 2);
    if (declared == 0 || n_words != declared) {
        free(stream);
        return SWX_E_FORMAT;
    }
    memcpy(payload_out, stream + SWX_DSG_SALT + SWX_DSG_HDR_PAIR, expect_len);
    free(stream);
    return SWX_OK;
}
