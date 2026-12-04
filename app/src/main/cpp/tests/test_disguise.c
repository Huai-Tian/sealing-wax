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
/* 密文语种伪装 C 核心测试(§16, 批次 B)。
 *
 * 覆盖: 语言包加载与损坏校验; 随机帧 seal→open 字节精确相等(贪心切分
 * 一致性由每个往返隐式验证: open 侧的最长匹配切分必须还原 seal 侧的词
 * 序列, 否则重编码不可能复现帧字节); 配对码 32/64B 往返; 确定性 seed
 * 向量; 目标字数充盈(≥T 下限语义,上界=拖延尾巴); 前导零/包标识/E_FORMAT 错误面。
 * 语言包路径由 CMake 以 SWX_TEST_PACK 传入(app assets 内置件)。 */
#include "swx_disguise.h"
#include "evil_pack2.h"

#include <sodium.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef SWX_TEST_PACK
#define SWX_TEST_PACK "zh-simplified.bin"
#endif

static int failures = 0;

#define CHECK(cond) do {                                                     \
    if (!(cond)) {                                                           \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
        failures++;                                                          \
        return 1;                                                            \
    }                                                                        \
} while (0)

#define CHECK2(cond) do {                                                   \
    if (!(cond)) {                                                           \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
        failures++;                                                          \
    }                                                                        \
} while (0)

/* 确定性测试随机源(仅测试数据, 与核心无关) */
static uint64_t t_rng = 0x243F6A8885A308D3ULL;
static uint64_t t_next(void)
{
    t_rng ^= t_rng >> 12;
    t_rng ^= t_rng << 25;
    t_rng ^= t_rng >> 27;
    return t_rng * 0x2545F4914F6CDD1DULL;
}

static uint8_t *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    uint8_t *buf;
    long n;
    if (f == NULL) {
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0) {
        fclose(f);
        return NULL;
    }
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

static size_t count_cps(const char *s, size_t n)
{
    size_t c = 0;
    for (size_t i = 0; i < n; i++) {
        if (((uint8_t) s[i] & 0xC0) != 0x80) {
            c++;
        }
    }
    return c;
}

/* mini 恶意包构造(批J-3,审计四轮建议:原始 V=2/wlen=32/32+34 复现
 * 用例永久入测):最小合法结构(V=2 词、BOS 组、manifest、BLAKE2b),
 * 词0='a'×w0,词1='a'×(w1-1)+'b'(字节序词0<词1);wlen 写 32。
 * w1=34 → 词1 第 33 码点写入前门拒(批I-1 修复;批H-1 版本先写
 * 完才拒=堆越界,ASan 实证容量 65 写 66);w1=32 → n_cp=64 恰满
 * 容量合法加载。 */
static uint8_t *make_mini_pack(size_t w0, size_t w1, size_t *out_len)
{
    size_t blob_len = w0 + w1;
    size_t total = 24 + 2 + 12 + blob_len + 8 + 8 + 17 + 4 + 10 + 16;
    uint8_t *b = (uint8_t *) calloc(total, 1);
    uint32_t wl_off, woff_off, uni_off, cgrp_off, mf_off;

    if (b == NULL) {
        return NULL;
    }
    memcpy(b, "SWXP", 4);
    b[4] = 3;      /* ver */
    b[5] = 0;      /* flags */
    b[6] = 0xAA; b[7] = 0x07;            /* id 0x07AA(小端 u16) */
    b[8] = 2; b[9] = 0;                  /* V=2 */
    {   /* SU=2^22 与密度毫位对(500/500 值域下限):小端 memcpy,单字节
         * 直写曾把 500 写成 0xF4(高字节丢)在密度值域门被拒 */
        uint32_t su = 0x400000;
        uint16_t hh = 500, hw = 500;
        memcpy(b + 10, &su, 4);
        memcpy(b + 20, &hh, 2);
        memcpy(b + 22, &hw, 2);
    }
    b[14] = 8;    /* K */
    b[15] = 32;   /* wlen */
    b[16] = 1; b[17] = b[18] = b[19] = 0;   /* n_ctx=1(仅 BOS 组) */
    wl_off = 24;
    b[wl_off] = (uint8_t) w0;
    b[wl_off + 1] = (uint8_t) w1;
    woff_off = 26;
    {   /* woff[0]=0, woff[1]=w0, woff[2]=w0+w1(小端 u32×3) */
        uint32_t o[3] = { 0, (uint32_t) w0, (uint32_t) (w0 + w1) };
        memcpy(b + woff_off, o, 12);
    }
    {   /* blob: 词0 'a'×w0, 词1 'a'×(w1-1)+'b' */
        uint8_t *blob = b + woff_off + 12;
        memset(blob, 'a', w0 + w1 - 1);
        blob[w0 + w1 - 1] = 'b';
    }
    uni_off = woff_off + 12 + blob_len;
    {   /* uni/bo 各 [SU/2, SU/2] 归一(非零) */
        uint32_t half = 0x200000;
        memcpy(b + uni_off, &half, 4);
        memcpy(b + uni_off + 4, &half, 4);
        memcpy(b + uni_off + 8, &half, 4);
        memcpy(b + uni_off + 12, &half, 4);
    }
    cgrp_off = uni_off + 16;
    {   /* 组0 BOS: cid=V(2) | n=2 | SB=0x10000 | 2×(succ u16, share u16) */
        uint32_t cid = 2, sb = 0x10000;
        uint16_t e[4] = { 0, 0x8000, 1, 0x8000 };
        memcpy(b + cgrp_off, &cid, 4);
        b[cgrp_off + 4] = 2;
        memcpy(b + cgrp_off + 5, &sb, 4);
        memcpy(b + cgrp_off + 9, e, 8);
    }
    mf_off = cgrp_off + 17;
    {   /* manifest_len=10 + "pack=mini test"截 10B("pack=mini ") */
        uint32_t ml = 10;
        memcpy(b + mf_off, &ml, 4);
        memcpy(b + mf_off + 4, "pack=mini ", 10);
    }
    crypto_generichash(b + total - 16, 16, b, total - 16, NULL, 0);
    *out_len = total;
    return b;
}

/* 恶意前缀词典构造(批DD 二十二轮 P2 性能回归,审计复现的 30k 词
 * CPU DoS 场景):V=30000,词0='!'、词1='a'、词2..29999='a'+后缀
 * (可打印 ASCII 按字节字典序逐长度枚举:单字节 94 / 双 8836 / 三
 * 21068)。prev='a' 的禁用洞构建扫满 29998 个延伸词,每个延伸词
 * 余段 s 贡献区间 [lb(s),ub(s))(随词序递增)+ 真前缀 'a'+X 的
 * 点洞(恒为词 2..95 的小值)——区间/点洞交替乱序,令插入排序最
 * 坏(审计实测该结构 20 字符解码 13.4s);uni/bo 均匀(SU/V 取整,
 * 余量归词 0 保总和精确)。 */
static uint8_t *make_evil_pack(size_t *out_len)
{
    const uint32_t V = 30000;
    const uint32_t SU = 0x400000;
    const uint32_t PER = SU / V;            /* 139 */
    const uint32_t W0 = SU - PER * (V - 1); /* 25443,余量归词 0 */
    const uint32_t NSUF = V - 2;            /* 后缀词数:词 2..V-1 */
    /* 后缀字典序 DFS 枚举('!' < '!!' < '!!"' < ... < '"' < ... < '~',
     * 长度≤3;第一遍累计 blob_len,第二遍写入——字典序=字节序+前缀
     * 在前,与加载器词典有序校验一致(单字节全排后才双字节是逆序,
     * 曾因此被拒,勘误入注) */
    uint8_t suf[3];
    uint32_t n_suf, blen, i;
    size_t blob_len, total;
    uint8_t *b;
    uint32_t wl_off, woff_off, uni_off, cgrp_off, mf_off;
    uint32_t off_acc;
    uint8_t *blob;
    uint32_t *woff;

    blob_len = 2;    /* 词 0='!'、词 1='a' */
    n_suf = 0;
    suf[0] = 33; suf[1] = 33; suf[2] = 33;
    blen = 1;
    while (n_suf < NSUF) {
        blob_len += 1 + blen;    /* 'a' + 后缀 */
        n_suf++;
        if (blen < 3) {
            suf[blen] = 33;
            blen++;
        } else {
            while (blen > 0 && suf[blen - 1] == 126) {
                blen--;
            }
            if (blen == 0) {
                break;    /* 3 字节域耗尽(NSUF 远小于域,不达) */
            }
            suf[blen - 1]++;
        }
    }
    if (n_suf != NSUF) {
        return NULL;    /* 域不足(94+94²+94³≫NSUF,防御) */
    }

    total = 24 + V + 4u * (V + 1) + blob_len + 8u * V + 17u + 4 + 10 + 16;
    b = (uint8_t *) calloc(total, 1);
    if (b == NULL) {
        return NULL;
    }
    memcpy(b, "SWXP", 4);
    b[4] = 3;      /* ver */
    b[5] = 0;      /* flags */
    b[6] = 0x02; b[7] = 0x7a;            /* id 0x7a02(审计 eviltest 同款) */
    b[8] = (uint8_t) (V & 0xFF); b[9] = (uint8_t) (V >> 8);
    memcpy(b + 10, &SU, 4);
    b[14] = 8;    /* K */
    b[15] = 32;   /* wlen */
    memcpy(b + 16, &(uint32_t) { 1 }, 4);    /* n_ctx=1(仅 BOS 组) */
    {   /* 密度毫位对:500/500(值域下限,均匀密度合法) */
        uint16_t hh = 500, hw = 500;
        memcpy(b + 20, &hh, 2);
        memcpy(b + 22, &hw, 2);
    }

    /* 词表:第二遍写入(词 0/1 固定,后缀按第一遍同序枚举) */
    wl_off = 24;
    woff_off = wl_off + V;
    blob = b + woff_off + 4u * (V + 1);
    woff = (uint32_t *) (b + woff_off);
    off_acc = 0;
    blob[off_acc] = '!';
    b[wl_off] = 1;
    woff[0] = 0;
    off_acc = 1;
    blob[off_acc] = 'a';
    b[wl_off + 1] = 1;
    woff[1] = 1;
    off_acc = 2;
    n_suf = 0;
    suf[0] = 33; suf[1] = 33; suf[2] = 33;
    blen = 1;
    while (n_suf < NSUF) {
        uint32_t wl = 1 + blen;
        uint8_t *w = blob + off_acc;
        w[0] = 'a';
        for (i = 0; i < blen; i++) {
            w[1 + i] = suf[i];
        }
        b[wl_off + 2 + n_suf] = (uint8_t) wl;
        woff[2 + n_suf] = off_acc;
        off_acc += wl;
        n_suf++;
        if (blen < 3) {
            suf[blen] = 33;
            blen++;
        } else {
            while (blen > 0 && suf[blen - 1] == 126) {
                blen--;
            }
            if (blen == 0) {
                break;
            }
            suf[blen - 1]++;
        }
    }
    woff[V] = (uint32_t) blob_len;
    if (off_acc != blob_len) {
        free(b);
        return NULL;
    }

    /* uni/bo:均匀权重(零权重拒,总和精确=SU);逐字段 memcpy(批EE
     * 二十三轮 UBSan 实证:uni_off%4==2,强转 32 位读写=未对齐
     * UB,审计在 test_disguise 上实测报出) */
    uni_off = woff_off + 4u * (V + 1) + blob_len;
    for (i = 0; i < V; i++) {
        uint32_t v = (i == 0) ? W0 : PER;
        ep2_wr32(b + uni_off + 4u * i, v);
        ep2_wr32(b + uni_off + 4u * (V + i), v);   /* bo = uni 同款 */
    }

    /* 组 0 BOS: cid=V | n=2 | SB=0x10000 | 2×(succ u16, share u16)
     * 条目: 词 0('!') 与词 1('a') 各半 */
    cgrp_off = uni_off + 8u * V;
    {
        uint32_t cid = V, sb = 0x10000;
        uint16_t e[4] = { 0, 0x8000, 1, 0x8000 };
        memcpy(b + cgrp_off, &cid, 4);
        b[cgrp_off + 4] = 2;
        memcpy(b + cgrp_off + 5, &sb, 4);
        memcpy(b + cgrp_off + 9, e, 8);
    }
    mf_off = cgrp_off + 17;
    {
        uint32_t ml = 10;
        memcpy(b + mf_off, &ml, 4);
        /* 尾空格=包名段终止符(mini 同款;此前 calloc 的 NUL 尾
         * 过不了包名白名单,诊断定位,勘误入注) */
        memcpy(b + mf_off + 4, "pack=evil ", 10);
    }
    crypto_generichash(b + total - 16, 16, b, total - 16, NULL, 0);
    *out_len = total;
    return b;
}

int main(void)
{
    uint8_t *pack;
    size_t pack_len = 0;
    swx_pack *p = NULL;
    uint8_t frame[3066], back[3066];
    /* 密度改版(句过程烘焙)后 3066B 满帧输出约 13KB(旧 7.4bit/字 时 9.9KB);
     * 64KB 留足全部档位余量 */
    static char text[65536];
    size_t tlen, flen;
    int ret;
    static uint16_t g_h_mb, g_hw_mb;   /* 批B':词数预算辅助用密度毫位对 */

    /* 词数预算(批B',与 JNI sealTextDisguised 同式):流消费需求+16 词
     * 余量;低估由 seal 自检重试兜底 */
    #define words_for(flen_) \
        ((uint32_t) ((uint64_t) (8 + 6 + (flen_)) * 8 * 1000 / g_hw_mb + 16))

    CHECK(sodium_init() >= 0);
    pack = slurp(SWX_TEST_PACK, &pack_len);
    CHECK(pack != NULL && pack_len > 100);

    /* ---- 加载器 ---- */
    CHECK(swx_pack_load(pack, pack_len, &p) == SWX_OK);
    CHECK(swx_pack_id(p) == 0xA1);
    /* v3 密度毫位对(批A';批G-3 重校准):zh H=4710 显示口径实测(3000
     * 帧大样本,批B' words 终止机制下 5880 旧口径失准,片长超 T 25%,
     * 2026-12 审计 CI 实证后重校准,复测比 1.000)锁包;变化即包错
     * 或 ptCap 预算行为回归 */
    {
        uint16_t h_mb = 0, hw_mb = 0;
        CHECK(swx_pack_density(p, &h_mb, &hw_mb) == SWX_OK);
        CHECK(h_mb == 4710 && hw_mb == 6577);
        g_h_mb = h_mb;
        g_hw_mb = hw_mb;
    }

    /* ---- 多语种路由 API(§16.3): 包名 + 认领区段表 + 首字选路 ---- */
    {
        CHECK(strcmp(swx_pack_name(p), "zh-simplified") == 0);
        size_t nb = swx_pack_block_count(p);
        CHECK(nb > 0);
        /* 区段升序不重叠;每段至少一个码点 */
        uint32_t prev_hi = 0;
        for (size_t b = 0; b < nb; b++) {
            uint32_t lo, hi;
            CHECK(swx_pack_block_at(p, b, &lo, &hi) == SWX_OK);
            CHECK(lo < hi);
            CHECK(b == 0 || lo >= prev_hi);
            prev_hi = hi;
        }
        /* 首字选路: CJK 汉字与全角标点在包内,base64 字符与拉丁字母不在 */
        CHECK(swx_pack_claims_cp(p, 0x4E2D) == 1);   /* 中 */
        CHECK(swx_pack_claims_cp(p, 0xFF0C) == 1);   /* ， */
        CHECK(swx_pack_claims_cp(p, 'A') == 0);
        CHECK(swx_pack_claims_cp(p, '/') == 0);
        CHECK(swx_pack_claims_cp(p, 0x0400) == 0);   /* 西里尔区(未收录) */
        CHECK(swx_pack_claims_cp(NULL, 'A') == 0);
    }

    /* ---- 词出场率 API(屏蔽词分档预警标尺,§16.6) ---- */
    {
        double m1 = swx_pack_word_mass(p, "的");
        double m2 = swx_pack_word_mass(p, "不存在的词");
        CHECK(m1 > 0.0 && m1 < 1.0);
        CHECK(m2 < 0.0);                /* 不在表内:恒不出场 */
        CHECK(swx_pack_word_mass(NULL, "的") < 0.0);
    }

    /* 损坏校验: 截断 / 魔数 / 摘要翻转 */
    {
        swx_pack *bad = NULL;
        CHECK(swx_pack_load(pack, pack_len - 1, &bad) != SWX_OK && bad == NULL);
        pack[0] ^= 0xFF;
        CHECK(swx_pack_load(pack, pack_len, &bad) != SWX_OK && bad == NULL);
        pack[0] ^= 0xFF;
        pack[pack_len / 2] ^= 0x01;
        CHECK(swx_pack_load(pack, pack_len, &bad) != SWX_OK && bad == NULL);
        pack[pack_len / 2] ^= 0x01;
    }

    /* ---- 批G-2 导入边界门:整包上限 / 包名白名单 / 词条字符域 ----
     * 门 2/3 均重算 BLAKE2b-128 摘要,专测"摘要正确但内容越界"的
     * 畸形包(常规随机变异在摘要哨兵即被拒,测不到这些门) */
    {
        swx_pack *bad = NULL;
        uint8_t *mut = (uint8_t *) malloc(pack_len);
        CHECK(mut != NULL);
        /* 门1: 整包字节上限(len 先行判定,不触碰缓冲内容) */
        CHECK(swx_pack_load(pack, (size_t) SWX_PACK_MAX_BYTES + 1, &bad)
              == SWX_E_LEN && bad == NULL);
        /* 门2: 包名白名单——manifest "pack=" 段注入 '/',重算摘要仍拒 */
        {
            int hit = 0;
            memcpy(mut, pack, pack_len);
            for (size_t i = 0; i + 5 < pack_len - 16; i++) {
                if (memcmp(mut + i, "pack=", 5) == 0) {
                    size_t j = i + 5;
                    while (j < pack_len - 16 && mut[j] != ' ') {
                        j++;
                    }
                    if (j < pack_len - 16) {
                        mut[j] = '/';
                        hit = 1;
                    }
                    break;
                }
            }
            CHECK(hit);
            crypto_generichash(mut + pack_len - 16, 16, mut, pack_len - 16, NULL, 0);
            CHECK(swx_pack_load(mut, pack_len, &bad) != SWX_OK && bad == NULL);
        }
        /* 门3: 词条字符域——词[0](zh 包首词=· U+00B7,2B,字节序锚)
         *  替换为 U+00A0 NBSP(C2 A0,空白类黑名单,2B 等长,序仍居首),
         *  重算摘要仍拒;若首词变位(zh 包不变量破),前置断言红 */
        {
            uint32_t V = (uint32_t) pack[8] | ((uint32_t) pack[9] << 8);
            size_t blob_off = 24 + (size_t) V + 4u * ((size_t) V + 1);
            uint32_t w0 = (uint32_t) pack[24 + V] |
                          ((uint32_t) pack[25 + V] << 8) |
                          ((uint32_t) pack[26 + V] << 16) |
                          ((uint32_t) pack[27 + V] << 24);
            CHECK(pack[24] == 2 && pack[blob_off + w0] == 0xC2 &&
                  pack[blob_off + w0 + 1] == 0xB7);
            memcpy(mut, pack, pack_len);
            mut[blob_off + w0 + 1] = 0xA0;    /* · → NBSP(U+00A0) */
            crypto_generichash(mut + pack_len - 16, 16, mut, pack_len - 16, NULL, 0);
            CHECK(swx_pack_load(mut, pack_len, &bad) != SWX_OK && bad == NULL);
        }
        /* 配对码 open 侧 native 长度门(批G-2):超 SWX_DSG_PAIR_TEXT_MAX
         *  入口即拒 */
        CHECK(swx_disguise_open_pair(p, "x", SWX_DSG_PAIR_TEXT_MAX + 1,
                                     mut, 33) == SWX_E_LEN);
        /* 门4: 包名长度边界(批H-1,审计二轮 P1 实证 name[32] 越界;
         *  缓冲区已扩 name[SWX_PACK_NAME_MAX+1],容量驱动门)——31/32/
         *  64 字节名重摘要后可载,65 拒。manifest 里有名后空格空间,
         *  zh 名 13B+manifest 后续字节足够 65B 名覆盖 */
        {
            size_t pack_off = 0;
            for (size_t i = 0; i + 5 < pack_len - 16; i++) {
                if (memcmp(mut + i, "pack=", 5) == 0) {
                    pack_off = i + 5;
                    break;
                }
            }
            CHECK(pack_off > 0);
            CHECK(pack_off + 66 < pack_len - 16);   /* 65 名+空格 房间 */
            static const size_t lens[] = { 31, 32, 64, 65 };
            for (size_t t = 0; t < 4; t++) {
                size_t n = lens[t];
                memcpy(mut, pack, pack_len);
                memset(mut + pack_off, 'a', n);
                mut[pack_off + n] = ' ';            /* 名终止空格 */
                crypto_generichash(mut + pack_len - 16, 16, mut, pack_len - 16, NULL, 0);
                if (n <= SWX_PACK_NAME_MAX) {
                    CHECK2(swx_pack_load(mut, pack_len, &bad) == SWX_OK && bad != NULL);
                    if (bad != NULL) {
                        /* 名经 API 读(swx_pack 对测试是 opaque):n 字节 'a' */
                        const char *nm = swx_pack_name(bad);
                        CHECK2(strlen(nm) == n && nm[0] == 'a');
                        swx_pack_free(bad);
                    }
                } else {
                    CHECK2(swx_pack_load(mut, pack_len, &bad) != SWX_OK && bad == NULL);
                }
                bad = NULL;
            }
        }
        /* 门5: wlen 值域(批H-1)——头部 offset 15 置 0 重摘要必拒
         *  (合法 8/14;词条级 wlen 超限由 fuzz 阶段2 结构变异覆盖) */
        memcpy(mut, pack, pack_len);
        mut[15] = 0;
        crypto_generichash(mut + pack_len - 16, 16, mut, pack_len - 16, NULL, 0);
        CHECK(swx_pack_load(mut, pack_len, &bad) != SWX_OK && bad == NULL);
        /* 门6: wlen=1(批I-1,审计三轮 P1 写入前门的定向覆盖):zh 词表
         *  含 2+ 码点词(多字词),wlen=1 时首个多码点词在码点写入前
         *  即拒(批H-1 版本在词末才查,超长词码点已越界写完——审计
         *  ASan 构造 V=2/wlen=32/词 32+34 实证容量 65 写 66) */
        memcpy(mut, pack, pack_len);
        mut[15] = 1;
        crypto_generichash(mut + pack_len - 16, 16, mut, pack_len - 16, NULL, 0);
        CHECK(swx_pack_load(mut, pack_len, &bad) != SWX_OK && bad == NULL);
        /* 门7: Bidi 隔离控制符显式(批I-3,审计三轮建议):词[6]=…
         *  (E2 80 A6)替换 U+2066 LRI(E2 81 A6,3B 等长,序位保持:
         *  词[5] E2 80 9D < E2 81 A6 < 词[7] E3 80 81)——黑名单域拒 */
        {
            uint32_t V6 = (uint32_t) pack[8] | ((uint32_t) pack[9] << 8);
            size_t blob_off6 = 24 + (size_t) V6 + 4u * ((size_t) V6 + 1);
            uint32_t w6 = (uint32_t) pack[24 + V6 + 24] |
                          ((uint32_t) pack[25 + V6 + 24] << 8) |
                          ((uint32_t) pack[26 + V6 + 24] << 16) |
                          ((uint32_t) pack[27 + V6 + 24] << 24);   /* woff[6] */
            CHECK(pack[blob_off6 + w6] == 0xE2 && pack[blob_off6 + w6 + 1] == 0x80 &&
                  pack[blob_off6 + w6 + 2] == 0xA6);
            memcpy(mut, pack, pack_len);
            mut[blob_off6 + w6 + 1] = 0x81;    /* … → U+2066 LRI */
            crypto_generichash(mut + pack_len - 16, 16, mut, pack_len - 16, NULL, 0);
            CHECK(swx_pack_load(mut, pack_len, &bad) != SWX_OK && bad == NULL);
        }
        /* 门8: mini 恶意包原始复现(批J-3,审计四轮永久用例):
         *  ①词0=32/词1=34 码点(词1>wlen=32)→ 写入前门拒(批H-1
         *  版本先写完才拒=ASan 越界实证);②两词各恰 32 码点 →
         *  n_cp=64=V×wlen 恰满容量,合法加载(名/组结构全验证) */
        {
            size_t mini_len = 0;
            uint8_t *mini = make_mini_pack(32, 34, &mini_len);
            swx_pack *mp = NULL;
            CHECK(mini != NULL);
            CHECK(swx_pack_load(mini, mini_len, &mp) != SWX_OK && mp == NULL);
            free(mini);
            mini = make_mini_pack(32, 32, &mini_len);
            CHECK(mini != NULL);
            CHECK(swx_pack_load(mini, mini_len, &mp) == SWX_OK && mp != NULL);
            if (mp != NULL) {
                CHECK(strcmp(swx_pack_name(mp), "mini") == 0);
                swx_pack_free(mp);
            }
            free(mini);
        }
        free(mut);
    }

    /* ---- 随机帧往返(CSPRNG 填充, 自然长度) ----
     * 尺寸梯度: 66B 起的最小帧到 3066B 满帧; 每个往返的字节精确相等
     * 隐式验证贪心切分一致性(见文件头注释)。 */
    for (int i = 0; i < 120; i++) {
        size_t fl = 66 + (size_t) (t_next() % 3001);
        for (size_t j = 0; j < fl; j++) {
            frame[j] = (uint8_t) t_next();
        }
        ret = swx_disguise_seal(p, frame, fl, words_for(fl), NULL,
                                text, sizeof text, &tlen);
        CHECK2(ret == SWX_OK);
        if (ret != SWX_OK) {
            break;
        }
        CHECK2(tlen > 0 && tlen < sizeof text);
        ret = swx_disguise_open(p, text, tlen, back, sizeof back, &flen);
        CHECK2(ret == SWX_OK);
        if (ret != SWX_OK) {
            break;
        }
        CHECK2(flen == fl && memcmp(back, frame, fl) == 0);
        if (failures > 8) {
            return 1;
        }
    }
    CHECK(failures == 0);

    /* ---- 确定性 seed 向量 ---- */
    {
        uint8_t seed[16], seed2[16];
        char text2[4096];
        size_t t2;
        for (int i = 0; i < 16; i++) {
            seed[i] = (uint8_t) (i * 7 + 1);
            seed2[i] = (uint8_t) (i * 7 + 2);
        }
        for (int i = 0; i < 66; i++) {
            frame[i] = (uint8_t) (i * 11 + 3);
        }
        CHECK(swx_disguise_seal(p, frame, 66, words_for(66), seed,
                                text, sizeof text, &tlen) == SWX_OK);
        CHECK(swx_disguise_seal(p, frame, 66, words_for(66), seed,
                                text2, sizeof text2, &t2) == SWX_OK);
        CHECK(tlen == t2 && memcmp(text, text2, tlen) == 0);   /* 同 seed 恒等 */
        CHECK(swx_disguise_seal(p, frame, 66, words_for(66), seed2,
                                text2, sizeof text2, &t2) == SWX_OK);
        CHECK(tlen != t2 || memcmp(text, text2, tlen) != 0);  /* 异 seed 相异 */
        CHECK(swx_disguise_open(p, text, tlen, back, sizeof back, &flen) == SWX_OK);
        CHECK(flen == 66 && memcmp(back, frame, 66) == 0);     /* seed 模式同样往返 */
    }

    /* ---- 充盈词数声明(批B' 口径): N 为发送方意图值,产满即精确
     * 停止——下界=声明词数(每词至少 1 字),上界四倍(词长方差观测
     * 余量,与 JniSmoke 充盈段同款);流完整性由自检重试兜底 ---- */
    {
        uint32_t target = 1200;
        for (int i = 0; i < 600; i++) {
            frame[i] = (uint8_t) (i * 5 + 1);
        }
        CHECK(swx_disguise_seal(p, frame, 600, target, NULL,
                                text, sizeof text, &tlen) == SWX_OK);
        {
            size_t cps = count_cps(text, tlen);
            CHECK(cps >= target && cps <= target * 4);
        }
        CHECK(swx_disguise_open(p, text, tlen, back, sizeof back, &flen) == SWX_OK);
        CHECK(flen == 600 && memcmp(back, frame, 600) == 0);
    }

    /* ---- 首词分布(盐效果;真机实测发现的回归钉) ----
     * 同一帧多次 CSPRNG seal,首码点必须铺开(修复前:流头前置钉死码窗,
     * 首词恒为 unigram CDF ~63% 处的同一个词,片片以"来"开头)。 */
    {
        uint32_t seen[12];
        uint32_t distinct = 0;
        for (int i = 0; i < 12; i++) {
            CHECK(swx_disguise_seal(p, frame, 66, words_for(66), NULL,
                                    text, sizeof text, &tlen) == SWX_OK);
            const uint8_t *t = (const uint8_t *) text;
            uint32_t cp = t[0] < 0x80 ? t[0]
                : ((uint32_t) (t[0] & 0x0F) << 12) |
                  ((uint32_t) (t[1] & 0x3F) << 6) | (t[2] & 0x3F);
            uint32_t j;
            for (j = 0; j < distinct; j++) {
                if (seen[j] == cp) break;
            }
            if (j == distinct && distinct < 12) {
                seen[distinct++] = cp;
            }
        }
        CHECK(distinct >= 4);    /* 12 次 unigram 抽样 ≥4 个不同首词
                                    (点质量假象下 distinct ≈ 1~2,必红) */
    }

    /* ---- 配对码族: 32B 邀请 / 64B 回复, 充盈 extra_chars ---- */
    {
        uint8_t inv[32], rep[64], got[64];
        for (int i = 0; i < 64; i++) {
            rep[i] = (uint8_t) (i * 13 + 7);
        }
        memcpy(inv, rep, sizeof inv);
        CHECK(swx_disguise_seal_pair(p, inv, 32, 40, NULL,
                                     text, sizeof text, &tlen) == SWX_OK);
        CHECK(count_cps(text, tlen) >= 63 + 8);   /* (32*8)/5+12+8 = 71 下界 */
        CHECK(swx_disguise_open_pair(p, text, tlen, got, 32) == SWX_OK);
        CHECK(memcmp(got, inv, 32) == 0);
        CHECK(swx_disguise_seal_pair(p, rep, 64, 40, NULL,
                                     text, sizeof text, &tlen) == SWX_OK);
        CHECK(swx_disguise_open_pair(p, text, tlen, got, 64) == SWX_OK);
        CHECK(memcmp(got, rep, 64) == 0);
        /* 定性: 配对文本不是 base64 字符集的形态(全中文) */
        CHECK(tlen >= 4 * 3);
    }

    /* ---- 错误面: E_ARG / E_FORMAT ---- */
    {
        swx_pack *q = NULL;
        for (int i = 0; i < 66; i++) {
            frame[i] = (uint8_t) i;
        }
        CHECK(swx_disguise_seal(NULL, frame, 66, words_for(66), NULL, text,
                               sizeof text, &tlen) == SWX_E_ARG);
        CHECK(swx_disguise_seal(p, frame, 0x10000, words_for(66), NULL, text,
                               sizeof text, &tlen) == SWX_E_ARG);
        CHECK(swx_disguise_seal(p, frame, 66, 0, NULL, text,
                               sizeof text, &tlen) == SWX_E_ARG);   /* 批B': 0 声明非法 */
        CHECK(swx_disguise_open(p, "你好", 6, back, sizeof back, &flen)
              == SWX_E_FORMAT);   /* 半角/陌生字符: 全串校验如实失败 */
        CHECK(swx_disguise_open(p, "，。", 6, back, sizeof back, &flen)
              != SWX_OK);         /* 词内符号无法解出合法流(容许 E_FORMAT) */
        /* 输入长度上限(三方审计四十八轮 P4):1MiB 之上入口即拒
         * E_LEN 不入解码管线;恰在上限的输入照常进解码,由格式
         * 校验如实拒绝(门是排他语义非全拒) */
        {
            uint8_t *big = (uint8_t *) malloc(SWX_DSG_TEXT_MAX + 2);
            CHECK(big != NULL);
            memset(big, 'x', SWX_DSG_TEXT_MAX + 1);
            CHECK(swx_disguise_open(p, (const char *) big, SWX_DSG_TEXT_MAX + 1,
                                    back, sizeof back, &flen) == SWX_E_LEN);
            CHECK(swx_disguise_open(p, (const char *) big, SWX_DSG_TEXT_MAX,
                                    back, sizeof back, &flen) != SWX_E_LEN);
            free(big);
        }
        CHECK(swx_pack_load(pack, pack_len, &q) == SWX_OK);
        swx_pack_free(q);
    }

    swx_pack_free(p);
    free(pack);

    /* 恶意前缀词典性能回归(批DD 二十二轮 P2,审计实测 13.4s 的
     * 场景):30k 词区间/点洞交错包 + 20 字符输入——插入排序版
     * (无缓存)在该结构上 O(n²)/词;归并排序+上下文缓存后必须
     * 亚秒级。返回值不设限(审计原话:即使最终 SWX_E_FORMAT,CPU
     * 已消耗——用例锁的是耗时不是结果);clock 供 CI 慢机留 5x
     * 余量(本机实测基准见台账) */
    {
        size_t evil_len, fl = 0;
        uint8_t *evil = make_evil_pack(&evil_len);
        swx_pack *ep = NULL;
        uint8_t frame[256];
        double secs;
        if (evil == NULL) {
            fprintf(stderr, "test_disguise: evil pack alloc failed\n");
            return 1;
        }
        {
            int lret = swx_pack_load(evil, evil_len, &ep);
            CHECK(lret == SWX_OK && ep != NULL);
        }
        {
            clock_t t0 = clock();
            (void) swx_disguise_open(ep,
                "a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!"
                "a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!a!"
                "a!a!a!a!a!a!a!a!a!a!", 100,
                frame, sizeof frame, &fl);
            secs = (double) (clock() - t0) / CLOCKS_PER_SEC;
        }
        printf("test_disguise: evil-pack decode %.3fs\n", secs);
        /* 阈值 0.5s:正常(归并+缓存)亚 0.1s;单回退(排序或缓存任一
         * 失效)时 'a' 前缀的重构建实测 1.3s 级(审计 30k 词场景的
         * 单次构建开销),双回退(审计原状)同输入 13s+——三个数量
         * 级的边界;输入 100 字符而非审计的 20,双回退放大到分钟级
         * 令 CI 超时也可见 */
        CHECK2(secs < 0.5);
        swx_pack_free(ep);
        free(evil);
    }

    /* 恶意语言包 II(批EE 二十三轮 SWX-AUDIT-01,审计复现的 0.457s
     * 场景):evil2 构造 7,500 互不相邻区间(evil1 白盒实测仅 1 个
     * 合并区间,勘误入册——字典序连续后缀的余段区间全重叠)+100k
     * 字符输入——hset_mass_before/ctx_decode 段间行走二分修复后
     * 必须亚秒(线性扫描版该结构实测秒级);结构断言在 test_evil_ctx
     * 白盒,二者配合=结构对+耗时对,缺一即退化可见 */
    {
        size_t e2_len, fl = 0;
        uint8_t *e2 = make_evil_pack2(&e2_len);
        swx_pack *ep2 = NULL;
        uint8_t *big;
        double secs;
        if (e2 == NULL) {
            fprintf(stderr, "test_disguise: evil2 pack alloc failed\n");
            return 1;
        }
        CHECK(swx_pack_load(e2, e2_len, &ep2) == SWX_OK && ep2 != NULL);
        big = (uint8_t *) malloc(100001);
        if (big == NULL) {
            swx_pack_free(ep2);
            free(e2);
            return 1;
        }
        memset(big, 'z', 100000);
        big[100000] = '!';
        {
            clock_t t0 = clock();
            (void) swx_disguise_open(ep2, (const char *) big, 100000,
                                      frame, sizeof frame, &fl);
            secs = (double) (clock() - t0) / CLOCKS_PER_SEC;
        }
        free(big);
        printf("test_disguise: evil2-pack decode %.3fs\n", secs);
        CHECK2(secs < 0.5);
        swx_pack_free(ep2);
        free(e2);
    }

    /* 交替前缀击穿(批FF 二十四轮 SWX-AUDIT-NEW-02,审计 evilalt 实测
     * 10000 token 交替 22.071s):x/z 各 7500 扩展词,"xz"交替每 token
     * 缓存 miss 全量重建——批GG 双槽 LRU(save 槽保存上一前缀完整上下
     * 文,x/z 交替恒命中)后 20000 token 仅 2 次构建,毫秒级;k>=3 前缀
     * 穿透由 4M 计算预算兜底(见 evil3 用例),超限响亮 SWX_E_LEN */
    {
        size_t ea_len, fl = 0;
        uint8_t *ea = make_evil_alt(&ea_len);
        swx_pack *epa = NULL;
        uint8_t *alt;
        double secs;
        int rret;
        if (ea == NULL) {
            fprintf(stderr, "test_disguise: evilalt alloc failed\n");
            return 1;
        }
        {
            int lr = swx_pack_load(ea, ea_len, &epa);
            if (lr != SWX_OK) {
                printf("evilalt load ret=%d len=%zu\n", lr, ea_len);
            }
            CHECK(lr == SWX_OK && epa != NULL);
        }
        alt = (uint8_t *) malloc(20001);
        if (alt == NULL) {
            swx_pack_free(epa);
            free(ea);
            return 1;
        }
        for (int q = 0; q < 10000; q++) {
            alt[2 * q] = 'x';
            alt[2 * q + 1] = 'z';
        }
        {
            clock_t t0 = clock();
            rret = swx_disguise_open(epa, (const char *) alt, 20000,
                                      frame, sizeof frame, &fl);
            secs = (double) (clock() - t0) / CLOCKS_PER_SEC;
        }
        free(alt);
        printf("test_disguise: evilalt decode %.3fs ret=%d\n", secs, rret);
        /* 双槽恒命中后格式门正常拒绝 xz 乱文(旧 SWX_E_LEN 预算触顶路径
         * 已被双槽消化,预算兜底责任移交 evil3 多前缀用例) */
        CHECK2(rret == SWX_E_FORMAT);
        /* 双槽 LRU 生效证据:旧单槽实测 0.606s,双槽恒命中后毫秒级 */
        CHECK2(secs < 1.0);
        swx_pack_free(epa);
        free(ea);
    }

    /* 三前缀穿透(批GG 二十五轮双槽 LRU 对照):轮换周期 3 > 槽位
     * 2,xyz 交替恒 miss 全量重建——证明缓存不是无限防线,4M 计算
     * 预算(预扣式)在 ~400 token(~9998 词/重建)处触顶响亮拒绝;
     * 单槽时代审计线性场景 22s 同源,本用例为预算兜底的活体证据 */
    {
        size_t e3_len, fl = 0;
        uint8_t *e3 = make_evil_multi3(&e3_len);
        swx_pack *ep3 = NULL;
        uint8_t *xyz;
        double secs;
        int rret;
        if (e3 == NULL) {
            fprintf(stderr, "test_disguise: evil3 alloc failed\n");
            return 1;
        }
        {
            int lr = swx_pack_load(e3, e3_len, &ep3);
            CHECK(lr == SWX_OK && ep3 != NULL);
        }
        xyz = (uint8_t *) malloc(6001);
        if (xyz == NULL) {
            swx_pack_free(ep3);
            free(e3);
            return 1;
        }
        for (int q = 0; q < 2000; q++) {
            xyz[3 * q] = 'x';
            xyz[3 * q + 1] = 'y';
            xyz[3 * q + 2] = 'z';
        }
        {
            clock_t t0 = clock();
            rret = swx_disguise_open(ep3, (const char *) xyz, 6000,
                                      frame, sizeof frame, &fl);
            secs = (double) (clock() - t0) / CLOCKS_PER_SEC;
        }
        free(xyz);
        printf("test_disguise: evil3 decode %.3fs ret=%d\n", secs, rret);
        CHECK2(rret == SWX_E_LEN);
        /* 预算触顶于 ~200 次重建(~0.13s 实测),阈值 1s 充分余量 */
        CHECK2(secs < 1.0);
        swx_pack_free(ep3);
        free(e3);
    }

    /* 点洞风暴(批HH 二十六轮,审计 mhole 复刻):三前缀各 9989 个
     * 32B 长词+28 个 'A'×k 真前缀词——旧词数口径预算只计 9989/
     * 构建,漏计每词内部 30 次 find_exact+28 次点洞(审计实测单次
     * Native 调用 12.006s);批HH 工作量计量(词字节+查询+点洞,
     * 12M units)在 ~19 次构建触顶响亮拒绝;位图消重令每 build
     * 点洞 279k→28。xyz 轮换穿透双槽与 evil3 同源 */
    {
        size_t eh_len, fl = 0;
        uint8_t *eh = make_evil_holes(&eh_len);
        swx_pack *eph = NULL;
        uint8_t *holes;
        double secs;
        int rret;
        if (eh == NULL) {
            fprintf(stderr, "test_disguise: evilholes alloc failed\n");
            return 1;
        }
        {
            int lr = swx_pack_load(eh, eh_len, &eph);
            CHECK(lr == SWX_OK && eph != NULL);
        }
        holes = (uint8_t *) malloc(1501);
        if (holes == NULL) {
            swx_pack_free(eph);
            free(eh);
            return 1;
        }
        for (int q = 0; q < 500; q++) {
            holes[3 * q] = 'x';
            holes[3 * q + 1] = 'y';
            holes[3 * q + 2] = 'z';
        }
        {
            clock_t t0 = clock();
            rret = swx_disguise_open(eph, (const char *) holes, 1500,
                                      frame, sizeof frame, &fl);
            secs = (double) (clock() - t0) / CLOCKS_PER_SEC;
        }
        free(holes);
        printf("test_disguise: evilholes decode %.3fs ret=%d\n", secs, rret);
        CHECK2(rret == SWX_E_LEN);
        /* 计量触顶于 ~19 次构建(~627k units/构建);审计 12s 场景
         * 的活体压降证据,阈值 1s 防慢机误报 */
        CHECK2(secs < 1.0);
        swx_pack_free(eph);
        free(eh);
    }

    if (failures != 0) {
        fprintf(stderr, "test_disguise: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_disguise: ALL PASSED\n");
    return 0;
}
