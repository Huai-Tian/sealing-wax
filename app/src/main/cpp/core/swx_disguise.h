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

/* 发送端:数据帧字节 → 伪装文本(UTF-8 汉字流)。
 * target_chars: 0 = 自然长度;> 0 = 充盈到目标字数(上浮不超过一个词长)。
 * seed: NULL = CSPRNG 填充;非 NULL = 确定性填充(测试与向量用)。 */
int swx_disguise_seal(const swx_pack *p, const uint8_t *frame, size_t frame_len,
                      uint32_t target_chars, const uint8_t seed[16],
                      char *text_out, size_t text_cap, size_t *text_len);

/* 接收端:伪装文本 → 数据帧字节(贪心切分 + 重编码 + 流头解析)。 */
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
