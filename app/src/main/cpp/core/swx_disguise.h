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
#ifndef SWX_DISGUISE_H
#define SWX_DISGUISE_H

#include "swx_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 密文语种伪装(§16,2.1-draft):词元 bigram 算术编码。
 * 语言包是纯公开数据(零密钥);本模块只做形态变换,不含任何安全主张。
 * 贪心一致性:发送端逐上下文禁用"与上一词拼接可成词典词(或处于其
 * 路径上)"的词,使无空格输出被接收端贪心最长匹配唯一切分(§16.2)。
 */

typedef struct swx_pack swx_pack;

/* 校验魔数/版本/摘要后加载;失败返回 SWX_E_IO / SWX_E_UNSUPPORTED。 */
int swx_pack_load(const uint8_t *data, size_t len, swx_pack **out);
void swx_pack_free(swx_pack *p);

/* 流头里的包标识(u8) */
uint8_t swx_pack_id(const swx_pack *p);

/* 包密度(批A' v3,1.1.1):模型信息密度毫位(bit×1000)读出,供调用方
 * 分片预算——H_mb = bit/字(字数预算,替换 Kotlin 侧 5.88 硬编码),
 * HW_mb = bit/词(词数预算,流头 words 声明链路用)。失败(p=NULL)
 * 返回 SWX_E_ARG。值域校验在加载期(500..30000 毫位 = 0.5..30 bit)。 */
int swx_pack_density(const swx_pack *p, uint16_t *h_mb, uint16_t *hw_mb);

/* ---- 多语种路由(§16.3/16.4,2026-11 语种扩展路线) ----
 * 包名取自 manifest 的 pack= 字段(如 "zh-simplified");认领区段表 = 词表全部
 * 码点排序去重后的连续段合并(接收端首字选路判据,收录互斥由构表保证,
 * 运行时重叠时逐包试解如实失败)。 */

/* manifest 里的包名(静态缓冲,短名安全截断;无 manifest 项时为 "") */
const char *swx_pack_name(const swx_pack *p);

/* 认领区段数([lo,hi) 对,码点升序) */
size_t swx_pack_block_count(const swx_pack *p);

/* 第 i 个区段边界 */
int swx_pack_block_at(const swx_pack *p, size_t i, uint32_t *lo, uint32_t *hi);

/* 首字路由:码点 cp 是否落在本包认领区段内(0/1) */
int swx_pack_claims_cp(const swx_pack *p, uint32_t cp);

/* 词的 unigram 出场率(0~1,SU 归一;屏蔽词分档预警的标尺,§16.6)。
 * 词不在表内返回 -1.0。重掷失效性由屏蔽集合总出场率决定(工程口径
 * 近似:unigram 侧,~(1-q)^N 条消息干净)。 */
double swx_pack_word_mass(const swx_pack *p, const char *word);

/* 发送端:数据帧字节 → 伪装文本(UTF-8 汉字流)。
 * target_chars: 0 = 自然长度;> 0 = 充盈到目标字数(下限语义,上界 =
 * PIN_SLACK 拖延尾巴——终止条件是"字数达标 AND 密文消费完毕+8B 余量",
 * 余量保证重编码流完整覆盖帧长(提前停 = 永久 E_FORMAT,不可删),幸运流
 * 可多产数词,典型 ≤1 词、尾部 ≤十余字,详见 wire-spec §13.5)。
 * seed: NULL = CSPRNG 填充;非 NULL = 确定性填充(测试与向量用)。 */
int swx_disguise_seal(const swx_pack *p, const uint8_t *frame, size_t frame_len,
                      uint32_t target_chars, const uint8_t seed[16],
                      char *text_out, size_t text_cap, size_t *text_len);

/* 接收端:伪装文本 → 数据帧字节(贪心切分 + 重编码 + 流头解析)。
 * 输入文本长度上限 SWX_DSG_TEXT_MAX(三方审计四十八轮 P4):超长
 * 输入在解码管线之前入口即拒 SWX_E_LEN,不依赖调用方限额(UI 粘贴
 * 上限 100k);1MiB = UI 上限的十倍量级余量,合法产物(分片 T 级
 * 充盈)远在其下。 */
#define SWX_DSG_TEXT_MAX ((1u << 20))
int swx_disguise_open(const swx_pack *p, const char *text, size_t text_len,
                      uint8_t *frame_out, size_t frame_cap, size_t *frame_len);

/* 配对码族:定长载荷(邀请 32B / 回复 64B)→ 伪装文本。
 * extra_chars: 充盈字数上限(实际附加 = 均匀 [8, extra_chars])。 */
int swx_disguise_seal_pair(const swx_pack *p, const uint8_t *payload,
                           size_t payload_len, uint32_t extra_chars,
                           const uint8_t seed[16],
                           char *text_out, size_t text_cap, size_t *text_len);
int swx_disguise_open_pair(const swx_pack *p, const char *text, size_t text_len,
                           uint8_t *payload_out, size_t expect_len);

#ifdef __cplusplus
}
#endif

#endif /* SWX_DISGUISE_H */
