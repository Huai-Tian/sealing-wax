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
package sealing.wax.bridge

/**
 * Thin facade over the native protocol core (libwax.so). Handles are opaque
 * longs; all payload arguments are wire bytes (base64 strings, frame bytes)
 * or opaque state blobs — never interpreted key material.
 *
 * Failures throw [IllegalStateException] whose message is the SWX error
 * name (e.g. "SWX_E_CRYPTO", "SWX_E_REPLAY"); map them to user-facing
 * strings at the UI layer. [openText] returns null when a piece was
 * accepted but the logical message is still incomplete.
 */
object WaxNative {
    init {
        System.loadLibrary("wax")
    }

    /** Creates a session with a fresh keypair + salt. */
    external fun createSession(asInviter: Boolean): Long

    /** Wipes all key material in place and releases the guarded allocation. */
    external fun freeSession(h: Long)

    /** SWX_ROLE_INVITER = 1, SWX_ROLE_RESPONDER = 2, 0 when dead. */
    external fun sessionRole(h: Long): Int

    /** Invite code (base64, 44 chars): 32B headerless SPAKE2 share, blinded
     *  by the 暗号. The 暗号 never crosses the wire. */
    external fun invite(h: Long, secret: ByteArray): String

    /** 公共会话 (§5): invite with the private scalar derived deterministically
     *  from seedB64 (64B) instead of a fresh CSPRNG draw — the same
     *  (seed, 暗号) reproduces a byte-identical static invite code every
     *  arming. Identical upstream pipeline (spake2 integration change #5);
     *  the seed is 64B CSPRNG output captured once at gate creation and
     *  never derived from the 暗号 (§8). Seed travels as raw bytes
     *  (三十九轮: no immutable-String detour of the long-term gate seed). */
    external fun inviteSeeded(h: Long, secret: ByteArray, seed: ByteArray): String

    /** Consumes the invite with the SAME 暗号, returns the reply code
     *  (base64, 88 chars): 32B share || 32B HKDF confirm. */
    external fun reply(h: Long, inviteB64: String, secret: ByteArray): String

    /** Consumes the reply; verifies the confirm — a mismatched 暗号
     *  throws SWX_E_CRYPTO here. Established afterwards. */
    external fun finish(h: Long, replyB64: String)

    /** 9 decimal digits (3-3-3 grouping is a UI concern). */
    external fun sas(h: Long): String

    /** Sender-side length confusion; thresholdB64 ∈ {500, 1000, 2000, 4000}. */
    external fun setPadding(h: Long, enabled: Boolean, thresholdB64: Int)

    /** [sendNext, recvHwm]. */
    external fun counters(h: Long): LongArray

    /** Encrypts to base64 pieces (each ≤ 4000 chars), in order. */
    external fun sealText(h: Long, pt: ByteArray): Array<String>

    /** Decrypts one pasted piece; null = accepted, message incomplete. */
    external fun openText(h: Long, pieceB64: String): ByteArray?

    /** Opaque established-state blob (goes into the Tink envelope). */
    external fun exportState(h: Long): ByteArray

    /** Restores a session; counters come from the 16B platform file. */
    external fun importState(blob: ByteArray, sendNext: Long, recvHwm: Long): Long

    /** Role-flipped copy of a state blob (checksum fixed): import it as a
     * mirror session to decrypt this side's own history frames. */
    external fun flipStateRole(blob: ByteArray): ByteArray

    /** Begins streaming file sealing; meta is encrypted in the first chunk. */
    external fun fileSealBegin(h: Long, meta: ByteArray, fileSize: Long): Long

    /** File-byte capacity of the next chunk. */
    external fun fileChunkRoom(se: Long): Int

    /** Seals the next chunk (feed exactly fileChunkRoom bytes). */
    external fun fileSealChunk(se: Long, data: ByteArray): ByteArray

    external fun fileSealDone(se: Long): Boolean

    external fun fileSealFree(se: Long)

    /** Decrypts one FILE frame; final-chunk padding is trimmed upstream. */
    external fun openFileFrame(h: Long, wire: ByteArray): ByteArray

    /** 16B fingerprint of the last sealed/opened logical message. */
    external fun lastFp(h: Long): ByteArray

    /** [counter, chunkIndex, totalChunks] of the last frame. */
    external fun lastFrame(h: Long): LongArray
    external fun reasmState(h: Long): LongArray

    /** Streaming BLAKE2b-256 over the whole .swx (ledger hash, §7). */
    external fun hashCreate(): Long

    external fun hashUpdate(h: Long, data: ByteArray, offset: Int, len: Int)

    external fun hashFinal(h: Long): ByteArray

    external fun hashFree(h: Long)

    /** 密文伪装 (§16): 加载公开语言包(zh-simplified.bin, APK assets 内置件,
     *  零密钥零安全语义)。句柄非密码学对象, 失败照常抛错误名。 */
    external fun packLoad(data: ByteArray): Long

    external fun packFree(p: Long)

    /** 流头里的包标识低 8 位(校验/展示用)。 */
    external fun packId(p: Long): Int

    /** 包密度毫位对(批A' v3): [H_mb, HW_mb] = [bit/字, bit/词]×1000。
     *  H 供 disguisePtCap 分片字数预算(替换旧 5.88 硬编码,按包读取);
     *  HW 备用(流头 words 声明链路)。加载期值域校验已拒异常包。 */
    external fun packDensity(p: Long): LongArray

    /** 发送端: 数据帧字节 → 伪装中文文本。declaredWords = 0 按包密度
     *  自动预算(流消费需求 + 16 词余量); > 0 充盈到声明词数(发送方
     *  意图值,产满即精确停止;流未编完由 seal 自检重试 words++ 兜底,
     *  口径见 wire-spec §13.5)。
     *  seed = null 时 CSPRNG 充盈; 16B 时确定性输出(测试与向量用)。 */
    external fun disguiseSeal(p: Long, frame: ByteArray, declaredWords: Int,
                              seed: ByteArray?): String

    /** 接收端伪装解码统一走 [disguiseFrame](原 disguiseOpen 与其实现逐字节
     *  相同,应用只走 disguiseFrame,重复导出面已移除,见开发期残留清点)。 */

    /** 配对码族: 定长载荷(邀请 32B / 回复 64B)→ 伪装文本;
     *  extraChars = 充盈字数上限(实际附加 = 均匀 [8, extraChars])。 */
    external fun disguiseSealPair(p: Long, payload: ByteArray, extraChars: Int,
                                  seed: ByteArray?): String

    /** 配对码族接收端: 伪装文本 → 定长载荷(expectLen = 32 / 64)。 */
    external fun disguiseOpenPair(p: Long, text: String, expectLen: Int): ByteArray

    /** 批次 C 出站: 明文 → 逐片伪装文本(顺序即分片序)。
     *  targetChars = 线上片字符长 T(padding 开启时传阈值,充盈到≥T,
     *  上界=拖延尾巴见 wire-spec §13.5;0 = 自然长度); ptCap = 显式
     *  分片明文目标 T×H/8−66(0 = 默认分片)。 */
    external fun sealTextDisguised(h: Long, pt: ByteArray, p: Long,
                                   targetChars: Int, ptCap: Int): Array<String>

    /** 伪装文本片 → 帧字节(首字选路归调用方,本函数纯解码)。 */
    external fun disguiseFrame(p: Long, text: String): ByteArray

    /** 帧字节 → 明文(null = 片已收、逻辑消息未完;伪装路径收片用)。 */
    external fun openFrame(h: Long, wire: ByteArray): ByteArray?

    /** manifest 包名(如 "zh-simplified";多语种设置屏与路由用)。 */
    external fun packName(p: Long): String

    /** 首字认领判定: 码点 cp 是否落在包的认领区段(§16.3 首字选路)。 */
    external fun packClaimsCodepoint(p: Long, cp: Int): Boolean

    /** 词的 unigram 出场率(0~1;-1 = 词不在表内)。屏蔽词分档预警标尺:
     *  屏蔽集合总出场率 q 决定重掷失效性(消息干净概率随 ~(1-q)^词数 衰减)。 */
    external fun packWordMass(p: Long, word: String): Double
}
