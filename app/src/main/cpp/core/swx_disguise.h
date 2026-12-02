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

/* 校验魔数/版本/摘要后加载;失败返回 SWX_E_IO / SWX_E_UNSUPPORTED;
 * 整包超 16MiB(审计批G-2)返回 SWX_E_LEN(内容不触碰)。格式门(批G-2):
 * 包名仅 [A-Za-z0-9._-] ≤64 字节,词条码点拒绝非 BMP/空白/控制/格式
 * 类——越界整包拒,保护 JNI Modified-UTF-8 边界与行解析一致性。
 * 整包字节上限 SWX_PACK_MAX_BYTES(审计批G-2):超限 SWX_E_LEN 且
 * 内容不触碰——V=30000/K≤64 合法包理论上界 ≈9.6MB,内置实包
 * 2.4-3.4MB;Kotlin 读取层同值门双保险。
 * 批H-1 格式不变量:包名 ≤SWX_PACK_NAME_MAX(64,结构体容量与门
 * 同源);词条码点上限 wlen(头 offset 15)≤SWX_PACK_WLEN_MAX(32,
 * 构表 8/14,超限拒——防超长词条与内存放大);词表 V≤
 * SWX_PACK_V_MAX(30000,构表约定)。 */
#define SWX_PACK_MAX_BYTES (16u * 1024u * 1024u)
#define SWX_PACK_NAME_MAX 64
#define SWX_PACK_WLEN_MAX 32
#define SWX_PACK_V_MAX 30000u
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
 * declared_words(批B',1.1.1 流头 words 声明):发送方意图产出的总词数,
 * 必 >0——编码器产满声明词数即精确停止;caller 预算从包密度毫位对
 * 派生(流字节×8×1000/HW_mb 与 T×H_mb/HW_mb 取大,+余量;预算偏小
 * 无碍——wrapper 层流完整性自检逐词重试兜底,流没编完则 words++
 * 重跑,上限 16 次防病态)。头声明与产出词数精确相等是接收端
 * 非规范化校验的根基(四十一轮锚点收口:追加词必令词数超声明,
 * 多一词少一词都拒,根治外衣形态二义性;字数入流头有"编码前
 * 未知"的结构死结,词数是事前意图值故可行)。
 * seed: NULL = CSPRNG 填充;非 NULL = 确定性填充(测试与向量用)。 */
int swx_disguise_seal(const swx_pack *p, const uint8_t *frame, size_t frame_len,
                      uint32_t declared_words, const uint8_t seed[16],
                      char *text_out, size_t text_cap, size_t *text_len);

/* 接收端:伪装文本 → 数据帧字节(贪心切分 + 重编码 + 流头解析)。
 * 词数校验(批B'):文本 tokenize 词数必须与流头声明 words u16 精确
 * 相等,不等 = E_FORMAT(防追加/非规范化;配对码族由 expectLen 定长
 * 校验天然免疫,仅数据片族需要)。
 * 输入文本长度上限 SWX_DSG_TEXT_MAX(三方审计四十八轮 P4):超长
 * 输入在解码管线之前入口即拒 SWX_E_LEN,不依赖调用方限额(UI 粘贴
 * 上限 100k);1MiB = UI 上限的十倍量级余量,合法产物(分片 T 级
 * 充盈)远在其下。 */
#define SWX_DSG_TEXT_MAX ((1u << 20))
int swx_disguise_open(const swx_pack *p, const char *text, size_t text_len,
                      uint8_t *frame_out, size_t frame_cap, size_t *frame_len);

/* 配对码族:定长载荷(邀请 32B / 回复 64B)→ 伪装文本。
 * extra_chars: 充盈字数上限(实际附加 = 均匀 [8, extra_chars])。
 * open 侧输入上限 SWX_DSG_PAIR_TEXT_MAX(4096,审计批G-2):native
 * 层独立于调用方(Kotlin 1024 守卫)的入口截断,超限 SWX_E_LEN。 */
int swx_disguise_seal_pair(const swx_pack *p, const uint8_t *payload,
                           size_t payload_len, uint32_t extra_chars,
                           const uint8_t seed[16],
                           char *text_out, size_t text_cap, size_t *text_len);
#define SWX_DSG_PAIR_TEXT_MAX 4096
int swx_disguise_open_pair(const swx_pack *p, const char *text, size_t text_len,
                           uint8_t *payload_out, size_t expect_len);

#ifdef __cplusplus
}
#endif

#endif /* SWX_DISGUISE_H */
