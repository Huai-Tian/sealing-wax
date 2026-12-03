/* cal_density.c — 密度毫位校准实测工具(批C',1.1.1)。
 * 口径(2026-12 所有者裁决):空格计入密文长度——H_mb 的字数语义 =
 * 显示字符(含空格),长度混淆目标 T 是线上片的显示长度。统计 N 帧
 * 随机长度 seal 的 Σ((flen+14)×8)/Σ(显示字符)×1000,即 ptCap 两条
 * 公式(T×H_mb/8000 与词数预算 T×H_mb/HW_mb)直接消费的口径。
 * en/ru 空格显示层令显示口径密度 ≈ 词字符口径 ×0.82(空格摊薄,
 * 标点贴靠回血),故 en/ru 用显示口径实测值覆写构包(与 zh 5880 同
 * 工序——zh 无空格,显示=词字符,5880 即显示口径实测)。
 * 用法: cal_density <pack.bin> [帧数] [dump]
 * 构建后手动跑(host ctest 只构建不注册测试):本工具产出构表工序
 * 的校准输入,不是回归测试。dump(任一非空参)= 打印前 3 帧生成
 * 文本(母语观感抽查,构表侧工序)。
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "swx_disguise.h"

static uint64_t xs_state;
static uint64_t xs_next(void)
{
    xs_state ^= xs_state << 13;
    xs_state ^= xs_state >> 7;
    xs_state ^= xs_state << 17;
    return xs_state;
}

static size_t utf8_len(const uint8_t *b, size_t n)
{
    size_t c = 0, i = 0;
    while (i < n) {
        uint8_t lead = b[i];
        size_t w = 1;
        if ((lead & 0xE0) == 0xC0) {
            w = 2;
        } else if ((lead & 0xF0) == 0xE0) {
            w = 3;
        } else if ((lead & 0xF8) == 0xF0) {
            w = 4;
        }
        if (i + w > n) {
            break;    /* 截断尾(合法流不该发生,防御) */
        }
        i += w;
        c++;
    }
    return c;
}

int main(int argc, char **argv)
{
    FILE *fh;
    long fsize;
    uint8_t *data;
    swx_pack *p = NULL;
    uint16_t h_mb = 0, hw_mb = 0;
    int n_frames = argc > 2 ? atoi(argv[2]) : 300;
    int dump = argc > 3;               /* dump 模式: 打印前 3 帧文本 */
    uint64_t bits = 0, chars = 0;
    double h_cal;
    char *text;
    size_t text_cap = 64 * 1024;
    uint8_t fr[2048];

    if (argc < 2) {
        fprintf(stderr, "usage: %s <pack.bin> [frames]\n", argv[0]);
        return 2;
    }
    fh = fopen(argv[1], "rb");
    if (fh == NULL) {
        perror(argv[1]);
        return 2;
    }
    fseek(fh, 0, SEEK_END);
    fsize = ftell(fh);
    fseek(fh, 0, SEEK_SET);
    data = (uint8_t *) malloc((size_t) fsize);
    if (data == NULL || fread(data, 1, (size_t) fsize, fh) != (size_t) fsize) {
        fprintf(stderr, "read failed\n");
        return 2;
    }
    fclose(fh);
    if (swx_pack_load(data, (size_t) fsize, &p) != SWX_OK) {
        fprintf(stderr, "pack load failed\n");
        return 1;
    }
    if (swx_pack_density(p, &h_mb, &hw_mb) != SWX_OK || hw_mb == 0) {
        fprintf(stderr, "density read failed\n");
        return 1;
    }
    text = (char *) malloc(text_cap);
    if (text == NULL) {
        return 1;
    }
    xs_state = 0x9E3779B97F4A7C15ULL;   /* 固定种子:可复现实测 */
    for (int i = 0; i < n_frames; i++) {
        size_t flen = 64 + (size_t) (xs_next() % 1900);
        size_t tlen = 0, rlen = 0;
        uint32_t words;
        int ret;
        for (size_t k = 0; k < flen; k++) {
            fr[k] = (uint8_t) xs_next();
        }
        /* 词数预算(批B',JNI sealTextDisguised 同式):流消费需求+16 词
         * 余量,低估由 seal wrapper 自检重试兜底(words++ 单调收敛)。 */
        words = (uint32_t) ((uint64_t) (14 + flen) * 8 * 1000 / hw_mb) + 16;
        ret = swx_disguise_seal(p, fr, flen, words, NULL,
                                text, text_cap, &tlen);
        if (ret != SWX_OK) {
            fprintf(stderr, "frame %d (flen=%zu) seal failed: %d\n", i, flen, ret);
            return 1;
        }
        /* 往返闭环(批C'):含空格文本经 tokenize 跳空格→词数校验→
         * 重编码还原帧,字节精确相等(空格显示层双向) */
        {
            static uint8_t back[2048];
            if (swx_disguise_open(p, text, tlen, back, sizeof back, &rlen)
                != SWX_OK || rlen != flen || memcmp(back, fr, flen) != 0) {
                fprintf(stderr, "frame %d roundtrip FAILED\n", i);
                return 1;
            }
        }
        bits += (uint64_t) (flen + 14) * 8;
        chars += utf8_len((const uint8_t *) text, tlen);
        if (dump && i < 3) {
            printf("--- frame %d (flen=%zu) ---\n%s\n", i, flen, text);
        }
    }
    if (chars == 0) {
        fprintf(stderr, "no output\n");
        return 1;
    }
    h_cal = 1000.0 * (double) bits / (double) chars;
    printf("pack=%s frames=%d\n", swx_pack_name(p), n_frames);
    printf("pack H_mb=%u (in-pack) HW_mb=%u (in-pack)\n", h_mb, hw_mb);
    printf("calibrated H_mb = %.0f  (ratio to in-pack = %.3f)\n",
           h_cal, h_cal / (double) h_mb);
    printf("hint: rebuild with pack_build.py argv[5] = %.0f\n", h_cal);

    free(text);
    free(data);
    swx_pack_free(p);
    return 0;
}
